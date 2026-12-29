#!/usr/bin/env python3
"""Inspect sub2api traffic-audit records and extract prompts, requests, responses, and media.

Supports BOTH local disk (/opt/sub2api/logs/traffic-audit) AND S3-compatible backups
created by tools/log-backup (Backblaze B2, Cloudflare R2, AWS S3, Tencent COS, MinIO),
using pure Python 3 standard library (zero pip packages required).

Examples:
  # Local + automatic S3 fallback (reads /opt/log-backup/.env if provided)
  python3 extract-traffic-audit-media.py req_4c181a49644343eeb34e3013b123e2ee \\
    --time "2026/12/23 17:03:29" --env /opt/log-backup/.env

  # Local only, exact hour YYYYMMDDHH
  python3 extract-traffic-audit-media.py req_4c181a49644343eeb34e3013b123e2ee --hour 2026122317

  # S3 backup only (e.g. from an admin workstation, no gateway disk needed)
  python3 extract-traffic-audit-media.py req_4c181a49644343eeb34e3013b123e2ee \\
    --time "2026/12/23 17:03:29" --source s3 --env /opt/log-backup/.env

  # List matching local & S3 hourly files without downloading
  python3 extract-traffic-audit-media.py --list --time "2026/12/23 17:03:29" --env /opt/log-backup/.env
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import email.parser
import email.policy
import glob
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

REF_RE = re.compile(r"\[?dedup base64: \d+ bytes, sha256=([0-9a-f]{64})\]?")
B64_SCAN_RE = re.compile(r"[A-Za-z0-9+/_-]{1024,}={0,2}")
DATA_URI_RE = re.compile(
    r"data:([A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+)(?:;[^;,]+)*;base64,([A-Za-z0-9+/=_-]+)"
)
RAW_B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]{256,}$")
AUDIT_FILENAME_RE = re.compile(
    r"^traffic-audit-.+-(\d{10})(?:\.(\d+))?\.jsonl(?:\.(zst|gz))?$"
)


# ---------------------------------------------------------------------------
# .env loader (compatible with tools/log-backup/.env)
# ---------------------------------------------------------------------------

def load_env_file(path: str) -> dict[str, str]:
    values: dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as f:
        for line_no, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export "):]
            if "=" not in line:
                raise ValueError(f"{path}:{line_no}: expected KEY=VALUE")
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            values[key] = val
    return values


def resolve_settings(env_path: str) -> dict[str, str]:
    settings: dict[str, str] = {}
    if env_path:
        if not os.path.isfile(env_path):
            sys.exit(f"Env file not found: {env_path}")
        settings.update(load_env_file(env_path))
    # OS environment variables take precedence over .env file (same as log-backup)
    for key in (
        "LOG_DIR",
        "S3_ENDPOINT",
        "S3_REGION",
        "S3_BUCKET",
        "S3_ACCESS_KEY_ID",
        "S3_SECRET_ACCESS_KEY",
        "S3_PREFIX",
        "S3_BUCKET_LOOKUP",
    ):
        if key in os.environ and os.environ[key] != "":
            settings[key] = os.environ[key]
    return settings


# ---------------------------------------------------------------------------
# Pure-stdlib S3 SigV4 client (ListObjectsV2 + streaming GetObject)
# ---------------------------------------------------------------------------

def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_signing_key(secret_key: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


def _strip_xml_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


class S3Client:
    def __init__(
        self,
        endpoint: str,
        region: str,
        bucket: str,
        access_key: str,
        secret_key: str,
        prefix: str = "",
        bucket_lookup: str = "auto",
        timeout: int = 60,
    ):
        ep = endpoint.strip()
        if "://" not in ep:
            ep = "https://" + ep
        parsed = urllib.parse.urlparse(ep)
        if not parsed.netloc or parsed.scheme not in ("http", "https"):
            raise ValueError(f"Invalid S3_ENDPOINT: {endpoint!r}")
        self.scheme = parsed.scheme
        self.host = parsed.netloc
        self.region = (region or "").strip() or "us-east-1"
        self.bucket = bucket.strip()
        self.access_key = access_key.strip()
        self.secret_key = secret_key.strip()
        self.prefix = prefix.strip("/")
        self.bucket_lookup = (bucket_lookup or "auto").strip().lower()
        self.timeout = timeout

    @classmethod
    def from_settings(cls, settings: dict[str, str], prefix_override: str = "") -> S3Client | None:
        required = ("S3_ENDPOINT", "S3_BUCKET", "S3_ACCESS_KEY_ID", "S3_SECRET_ACCESS_KEY")
        if not all(settings.get(k) for k in required):
            return None
        prefix = prefix_override if prefix_override != "" else settings.get("S3_PREFIX", "")
        return cls(
            endpoint=settings["S3_ENDPOINT"],
            region=settings.get("S3_REGION", ""),
            bucket=settings["S3_BUCKET"],
            access_key=settings["S3_ACCESS_KEY_ID"],
            secret_key=settings["S3_SECRET_ACCESS_KEY"],
            prefix=prefix,
            bucket_lookup=settings.get("S3_BUCKET_LOOKUP", "auto"),
        )

    def _use_dns_style(self) -> bool:
        if self.bucket_lookup == "dns":
            return True
        if self.bucket_lookup == "path":
            return False
        # auto: virtual-hosted style for well-known cloud S3 endpoints when bucket has no dots
        host_only = self.host.split(":", 1)[0].lower()
        if "." not in self.bucket and host_only.endswith(
            (".amazonaws.com", ".myqcloud.com", ".aliyuncs.com")
        ):
            return True
        return False

    def _build_request(self, key: str = "", query: dict[str, str] | None = None) -> urllib.request.Request:
        if self._use_dns_style():
            req_host = f"{self.bucket}.{self.host}"
            raw_path = "/" + key.lstrip("/") if key else "/"
        else:
            req_host = self.host
            raw_path = f"/{self.bucket}/{key.lstrip('/')}" if key else f"/{self.bucket}"

        canonical_uri = urllib.parse.quote(raw_path, safe="/-_.~")
        query_items = sorted((query or {}).items())
        canonical_qs = "&".join(
            f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
            for k, v in query_items
        )

        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")

        canonical_headers = (
            f"host:{req_host}\n"
            f"x-amz-content-sha256:{EMPTY_SHA256}\n"
            f"x-amz-date:{amz_date}\n"
        )
        signed_headers = "host;x-amz-content-sha256;x-amz-date"
        canonical_request = "\n".join(
            ("GET", canonical_uri, canonical_qs, canonical_headers, signed_headers, EMPTY_SHA256)
        )
        credential_scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join(
            (
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            )
        )
        signing_key = _sigv4_signing_key(self.secret_key, date_stamp, self.region, "s3")
        signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        auth_header = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )

        url = f"{self.scheme}://{req_host}{canonical_uri}"
        if canonical_qs:
            url += "?" + canonical_qs

        req = urllib.request.Request(url, method="GET")
        req.add_header("Host", req_host)
        req.add_header("x-amz-date", amz_date)
        req.add_header("x-amz-content-sha256", EMPTY_SHA256)
        req.add_header("Authorization", auth_header)
        return req

    def list_objects(self, prefix: str) -> list[tuple[str, int]]:
        results: list[tuple[str, int]] = []
        token = ""
        while True:
            query = {"list-type": "2", "max-keys": "1000"}
            if prefix:
                query["prefix"] = prefix
            if token:
                query["continuation-token"] = token
            req = self._build_request("", query)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    xml_bytes = resp.read()
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:400]
                raise RuntimeError(f"S3 ListObjectsV2 failed (HTTP {e.code}): {detail}") from e

            root = ET.fromstring(xml_bytes)
            is_truncated = False
            next_token = ""
            for child in root:
                tag = _strip_xml_ns(child.tag)
                if tag == "Contents":
                    key, size = "", 0
                    for sub in child:
                        stag = _strip_xml_ns(sub.tag)
                        if stag == "Key" and sub.text:
                            key = sub.text
                        elif stag == "Size" and sub.text:
                            size = int(sub.text)
                    if key:
                        results.append((key, size))
                elif tag == "IsTruncated" and child.text:
                    is_truncated = child.text.lower() == "true"
                elif tag == "NextContinuationToken" and child.text:
                    next_token = child.text
            if not is_truncated or not next_token:
                break
            token = next_token
        return results

    def open_object(self, key: str):
        req = self._build_request(key)
        try:
            return urllib.request.urlopen(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:400]
            raise RuntimeError(f"S3 GetObject {key!r} failed (HTTP {e.code}): {detail}") from e


# ---------------------------------------------------------------------------
# Unified streaming reader for local files and S3 objects
# ---------------------------------------------------------------------------

@dataclass
class AuditSource:
    kind: str  # "local" or "s3"
    location: str  # local path or s3://bucket/key
    name: str  # basename (e.g. traffic-audit-node-2026122317.jsonl.zst)
    size: int
    s3_client: S3Client | None = None
    s3_key: str = ""

    def open_lines(self):
        if self.kind == "local":
            yield from _iter_local_lines(self.location)
            return
        assert self.s3_client is not None
        yield from _iter_s3_lines(self.s3_client, self.s3_key, self.name)


def _decoder_cmd(filename: str) -> list[str] | None:
    if filename.endswith(".zst"):
        if not shutil.which("zstd"):
            raise RuntimeError(f"zstd CLI not found in PATH; cannot decompress {filename}")
        return ["zstd", "-dc"]
    if filename.endswith(".gz"):
        if shutil.which("pigz"):
            return ["pigz", "-dc"]
        if shutil.which("gzip"):
            return ["gzip", "-dc"]
    return None


def _iter_local_lines(path: str):
    cmd = _decoder_cmd(path)
    if cmd is not None:
        proc = subprocess.Popen(cmd + [path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                yield line
        finally:
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.poll() is None:
                proc.terminate()
            proc.wait()
        return

    if path.endswith(".gz"):
        with gzip.open(path, "rb") as f:
            for line in f:
                yield line
        return

    with open(path, "rb") as f:
        for line in f:
            yield line


def _iter_s3_lines(client: S3Client, key: str, filename: str):
    resp = client.open_object(key)
    cmd = _decoder_cmd(filename)

    if cmd is not None:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        stop_event = threading.Event()
        feed_error: list[Exception] = []

        def feeder():
            try:
                assert proc.stdin is not None
                while not stop_event.is_set():
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    proc.stdin.write(chunk)
            except (BrokenPipeError, OSError):
                pass
            except Exception as exc:
                if not stop_event.is_set():
                    feed_error.append(exc)
            finally:
                try:
                    if proc.stdin is not None:
                        proc.stdin.close()
                except OSError:
                    pass
                try:
                    resp.close()
                except Exception:
                    pass

        thread = threading.Thread(target=feeder, daemon=True)
        thread.start()
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                yield line
        finally:
            stop_event.set()
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.poll() is None:
                proc.terminate()
            proc.wait()
            try:
                resp.close()
            except Exception:
                pass
            thread.join(timeout=5)
        if feed_error:
            raise feed_error[0]
        return

    try:
        if filename.endswith(".gz"):
            with gzip.GzipFile(fileobj=resp, mode="rb") as gf:
                for line in gf:
                    yield line
        else:
            for line in resp:
                yield line
    finally:
        try:
            resp.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Time window & source discovery
# ---------------------------------------------------------------------------

def parse_ui_time_to_hours(time_str: str, ui_tz_offset_hours: int) -> list[str]:
    norm = time_str.strip().replace("/", "-").replace("T", " ")
    dt = None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d %H", "%Y%m%d%H"):
        try:
            dt = datetime.strptime(norm, fmt)
            break
        except ValueError:
            continue
    if dt is None:
        raise ValueError(
            f"Unsupported --time format: {time_str!r} (expected e.g. '2026/12/23 17:03:29' or '2026122317')"
        )

    hours = [dt.strftime("%Y%m%d%H")]
    ui_tz = timezone(timedelta(hours=ui_tz_offset_hours))
    utc_hour = dt.replace(tzinfo=ui_tz).astimezone(timezone.utc).strftime("%Y%m%d%H")
    if utc_hour not in hours:
        hours.append(utc_hour)
    if dt.minute <= 1:
        prev_h = (dt - timedelta(hours=1)).strftime("%Y%m%d%H")
        if prev_h not in hours:
            hours.append(prev_h)
    elif dt.minute >= 59:
        next_h = (dt + timedelta(hours=1)).strftime("%Y%m%d%H")
        if next_h not in hours:
            hours.append(next_h)
    return hours


def resolve_target_hours(args: argparse.Namespace) -> list[str] | None:
    if args.file:
        return []
    if args.hour:
        h = args.hour.strip()
        if not re.fullmatch(r"\d{10}", h):
            sys.exit(f"--hour must be 10 digits YYYYMMDDHH, got: {h!r}")
        return [h]
    if args.time:
        return parse_ui_time_to_hours(args.time, args.ui_tz)
    if args.all:
        return None
    sys.exit(
        "Refusing to scan all audit files without a time scope (daily logs can be tens of GB).\n"
        "Pass one of:\n"
        '  --time "2026/12/23 17:03:29"  (recommended: paste timestamp from UI)\n'
        "  --hour 2026122317             (exact hour YYYYMMDDHH)\n"
        "  --file /path/to/file.jsonl.zst\n"
        "  --all                         (explicitly scan all files)"
    )


def discover_local_sources(audit_dir: str, hours: list[str] | None, exact_file: str) -> list[AuditSource]:
    if exact_file:
        if not os.path.isfile(exact_file):
            sys.exit(f"File not found: {exact_file}")
        return [
            AuditSource(
                kind="local",
                location=exact_file,
                name=os.path.basename(exact_file),
                size=os.path.getsize(exact_file),
            )
        ]

    if not audit_dir or not os.path.isdir(audit_dir):
        return []

    patterns: list[str] = []
    if hours is None:
        patterns.append(os.path.join(audit_dir, "*.jsonl*"))
    else:
        for h in hours:
            patterns.append(os.path.join(audit_dir, f"*-{h}.jsonl*"))
            patterns.append(os.path.join(audit_dir, f"*-{h}.*.jsonl*"))

    seen = set()
    sources: list[AuditSource] = []
    for pat in patterns:
        for path in sorted(glob.glob(pat)):
            if path in seen or path.endswith((".compressing", ".tmp")) or not os.path.isfile(path):
                continue
            seen.add(path)
            sources.append(
                AuditSource(
                    kind="local",
                    location=path,
                    name=os.path.basename(path),
                    size=os.path.getsize(path),
                )
            )
    return sources


def discover_s3_sources(client: S3Client, hours: list[str] | None) -> list[AuditSource]:
    # log-backup uploads to "<S3_PREFIX>/traffic-audit/traffic-audit-<node>-<YYYYMMDDHH>...";
    # try "<prefix>/traffic-audit/" first, and fall back to "<prefix>/" (supports multi-node prefixes).
    base_prefix = f"{client.prefix}/traffic-audit/" if client.prefix else "traffic-audit/"
    objects = client.list_objects(base_prefix)
    if not objects and client.prefix:
        objects = client.list_objects(client.prefix + "/")
    elif not objects:
        objects = client.list_objects("")

    hour_rank = {h: idx for idx, h in enumerate(hours)} if hours is not None else None
    matched: list[tuple[int, str, AuditSource]] = []
    for key, size in objects:
        name = key.rsplit("/", 1)[-1]
        m = AUDIT_FILENAME_RE.match(name)
        if not m:
            continue
        file_hour = m.group(1)
        if hour_rank is not None and file_hour not in hour_rank:
            continue
        rank = hour_rank[file_hour] if hour_rank is not None else 0
        src = AuditSource(
            kind="s3",
            location=f"s3://{client.bucket}/{key}",
            name=name,
            size=size,
            s3_client=client,
            s3_key=key,
        )
        matched.append((rank, key, src))

    matched.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in matched]


# ---------------------------------------------------------------------------
# Per-file lossless base64 dedup resolution
# ---------------------------------------------------------------------------

def collect_dedup_blobs(source: AuditSource, max_line_no: int, need_hashes: set[str]) -> dict[str, str]:
    blob_map: dict[str, str] = {}
    remaining = set(need_hashes)
    print(f"Resolving {len(remaining)} deduplicated base64 blob(s) from {source.name}...", flush=True)
    for idx, raw_line in enumerate(source.open_lines()):
        if idx > max_line_no or not remaining:
            break
        try:
            rec = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        bodies = [
            (rec.get("client_request") or {}).get("body"),
            (rec.get("client_response") or {}).get("body"),
        ]
        for call in rec.get("upstream_calls") or []:
            bodies.append(call.get("request_body"))
            bodies.append(call.get("response_body"))
        for body in bodies:
            if not body or not body.get("text"):
                continue
            text = body["text"]
            if body.get("encoding") == "base64":
                digest = hashlib.sha256(text.encode()).hexdigest()
                if digest in remaining:
                    blob_map[digest] = text
                    remaining.discard(digest)
            else:
                for match in B64_SCAN_RE.findall(text):
                    digest = hashlib.sha256(match.encode()).hexdigest()
                    if digest in remaining:
                        blob_map[digest] = match
                        remaining.discard(digest)
    return blob_map


def resolve_body(body: dict | None, blob_map: dict[str, str]) -> dict | None:
    if not body:
        return None
    if body.get("encoding") == "base64" and not body.get("text") and body.get("omitted"):
        m = REF_RE.search(body["omitted"])
        if m and m.group(1) in blob_map:
            return dict(body, text=blob_map[m.group(1)], omitted="")
    if body.get("text"):
        resolved = REF_RE.sub(lambda m: blob_map.get(m.group(1), m.group(0)), body["text"])
        return dict(body, text=resolved)
    return body


# ---------------------------------------------------------------------------
# Media extraction + prompt/request/response inspection
# ---------------------------------------------------------------------------

def guess_ext(data: bytes) -> str:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return "mp4"
    if data.startswith(b"ID3") or data.startswith(b"\xff\xfb"):
        return "mp3"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    return "bin"


def safe_token(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", s).strip("_") or "item"


def decode_b64(s: str) -> bytes | None:
    s = s.replace("\\/", "/")
    padded = s + "=" * (-len(s) % 4)
    try:
        return base64.b64decode(padded, validate=False)
    except Exception:
        return None


def _save_media_bytes(
    data: bytes, filename_hint: str, media_dir: str, saved: list[tuple[str, int, str]]
) -> str:
    ext = guess_ext(data)
    base = safe_token(filename_hint)
    if ext != "bin" and not base.lower().endswith(f".{ext}"):
        base = f"{base}.{ext}"
    out_path = os.path.join(media_dir, base)
    # Avoid overwriting if same hint appears twice
    if os.path.exists(out_path):
        stem, dot, suf = base.rpartition(".")
        n = 2
        while os.path.exists(out_path):
            cand = f"{stem}_{n}.{suf}" if dot else f"{base}_{n}"
            out_path = os.path.join(media_dir, cand)
            n += 1
    with open(out_path, "wb") as f:
        f.write(data)
    rel = f"media/{os.path.basename(out_path)}"
    saved.append((rel, len(data), ext))
    return rel


def sanitize_and_extract_body(
    prefix: str,
    headers: dict,
    body: dict,
    media_dir: str,
    saved: list[tuple[str, int, str]],
) -> tuple[object | None, str, list[tuple[str, str]]]:
    """Extract media into media_dir, return (parsed_obj_or_None, clean_text, form_fields)."""
    text = body.get("text") or ""
    if not text:
        return None, f"(omitted: {body.get('omitted') or 'empty'})", []

    ct = next((v for k, v in (headers or {}).items() if k.lower() == "content-type"), "")
    is_b64_body = body.get("encoding") == "base64"

    # Case 1: multipart/form-data (e.g. /v1/images/edits)
    if "multipart/form-data" in ct.lower():
        raw = base64.b64decode(text) if is_b64_body else text.encode("utf-8", "surrogateescape")
        msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(
            f"Content-Type: {ct}\r\nMIME-Version: 1.0\r\n\r\n".encode() + raw
        )
        form_obj: dict[str, object] = {}
        form_fields: list[tuple[str, str]] = []
        for i, part in enumerate(msg.iter_parts(), 1):
            name = part.get_param("name", header="content-disposition") or f"part{i}"
            fname = part.get_filename()
            payload = part.get_payload(decode=True) or b""
            ext = guess_ext(payload)
            if ext != "bin" or fname or "image" in name.lower() or "mask" in name.lower():
                rel = _save_media_bytes(payload, f"{prefix}_{i:02d}_{name}_{fname or 'img'}", media_dir, saved)
                entry = f"[saved: {rel} ({len(payload) / 1024:.1f} KiB, {ext})]"
            else:
                entry = payload.decode("utf-8", "replace")
                form_fields.append((name, entry))
            if name in form_obj:
                prev = form_obj[name]
                if isinstance(prev, list):
                    prev.append(entry)
                else:
                    form_obj[name] = [prev, entry]
            else:
                form_obj[name] = entry
        return form_obj, json.dumps(form_obj, ensure_ascii=False, indent=2), form_fields

    # Case 2: raw binary Body (encoding == "base64")
    if is_b64_body:
        raw = decode_b64(text)
        if raw:
            rel = _save_media_bytes(raw, f"{prefix}_body", media_dir, saved)
            placeholder = f"[saved: {rel} ({len(raw) / 1024:.1f} KiB, {guess_ext(raw)})]"
            return None, placeholder, []
        return None, text, []

    # Case 3: JSON body (recursively extract media & replace huge base64 with local file pointers)
    idx = 0

    def transform(val, key="img"):
        nonlocal idx
        if isinstance(val, dict):
            return {k: transform(v, k) for k, v in val.items()}
        if isinstance(val, list):
            return [transform(item, key) for item in val]
        if isinstance(val, str):
            def repl_uri(m: re.Match) -> str:
                nonlocal idx
                mime, b64_str = m.group(1), m.group(2)
                raw = decode_b64(b64_str)
                if raw and guess_ext(raw) != "bin":
                    idx += 1
                    rel = _save_media_bytes(raw, f"{prefix}_{idx:02d}_{key}", media_dir, saved)
                    return f"data:{mime};base64,[saved: {rel} ({len(raw) / 1024:.1f} KiB)]"
                return m.group(0)

            replaced, n_sub = DATA_URI_RE.subn(repl_uri, val)
            if n_sub > 0:
                return replaced
            if RAW_B64_RE.match(val):
                raw = decode_b64(val)
                if raw and guess_ext(raw) != "bin":
                    idx += 1
                    rel = _save_media_bytes(raw, f"{prefix}_{idx:02d}_{key}", media_dir, saved)
                    return f"[saved: {rel} ({len(raw) / 1024:.1f} KiB, {guess_ext(raw)})]"
        return val

    try:
        parsed = json.loads(text)
        cleaned = transform(parsed)
        return cleaned, json.dumps(cleaned, ensure_ascii=False, indent=2), []
    except json.JSONDecodeError:
        # SSE or plain text
        def repl_sse_uri(m: re.Match) -> str:
            nonlocal idx
            mime, b64_str = m.group(1), m.group(2)
            raw = decode_b64(b64_str)
            if raw and guess_ext(raw) != "bin":
                idx += 1
                rel = _save_media_bytes(raw, f"{prefix}_{idx:02d}_sse", media_dir, saved)
                return f"data:{mime};base64,[saved: {rel} ({len(raw) / 1024:.1f} KiB)]"
            return m.group(0)

        cleaned_text = DATA_URI_RE.sub(repl_sse_uri, text)
        return None, cleaned_text, []


def _extract_content_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                itype = item.get("type", "")
                if isinstance(item.get("text"), str):
                    parts.append(item["text"])
                elif isinstance(item.get("thinking"), str):
                    parts.append(f"[thinking]\n{item['thinking']}")
                elif itype in ("image_url", "input_image"):
                    url = item.get("image_url")
                    if isinstance(url, dict):
                        url = url.get("url", "")
                    parts.append(f"[image: {str(url)[:180]}]")
                elif itype == "image" and isinstance(item.get("source"), dict):
                    src = item["source"]
                    parts.append(f"[image: {src.get('media_type', '')} {str(src.get('data', ''))[:120]}]")
                elif itype == "tool_use":
                    parts.append(f"[tool_use {item.get('name')}]: {json.dumps(item.get('input'), ensure_ascii=False)}")
                elif itype == "tool_result":
                    parts.append(f"[tool_result]: {_extract_content_text(item.get('content'))}")
        return "\n".join(p for p in parts if p)
    return ""


def extract_prompts(parsed_obj: object | None, form_fields: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Return a list of (section_label, text) prompts extracted across OpenAI/Anthropic/Gemini."""
    prompts: list[tuple[str, str]] = []

    if form_fields:
        for name, val in form_fields:
            prompts.append((f"form.{name}", val))
        return prompts

    if not isinstance(parsed_obj, dict):
        return prompts

    # Images / audio / embeddings style top-level prompt
    if isinstance(parsed_obj.get("prompt"), str) and parsed_obj["prompt"].strip():
        prompts.append(("prompt", parsed_obj["prompt"]))

    # OpenAI /responses instructions
    if isinstance(parsed_obj.get("instructions"), str) and parsed_obj["instructions"].strip():
        prompts.append(("instructions", parsed_obj["instructions"]))

    # Anthropic top-level system
    if "system" in parsed_obj:
        sys_txt = _extract_content_text(parsed_obj["system"])
        if sys_txt.strip():
            prompts.append(("system", sys_txt))

    # Gemini systemInstruction
    if isinstance(parsed_obj.get("systemInstruction"), dict):
        parts = parsed_obj["systemInstruction"].get("parts") or []
        txt = _extract_content_text(parts)
        if txt.strip():
            prompts.append(("systemInstruction", txt))

    # OpenAI /chat/completions & Anthropic /v1/messages
    if isinstance(parsed_obj.get("messages"), list):
        for i, msg in enumerate(parsed_obj["messages"], 1):
            if not isinstance(msg, dict):
                continue
            role = msg.get("role", "message")
            txt = _extract_content_text(msg.get("content"))
            if not txt and msg.get("tool_calls"):
                txt = json.dumps(msg["tool_calls"], ensure_ascii=False)
            if txt.strip():
                prompts.append((f"messages[{i}] ({role})", txt))

    # OpenAI /responses input
    inp = parsed_obj.get("input")
    if isinstance(inp, str) and inp.strip():
        prompts.append(("input", inp))
    elif isinstance(inp, list):
        for i, item in enumerate(inp, 1):
            if not isinstance(item, dict):
                continue
            itype = item.get("type", "item")
            role = item.get("role", "")
            label = f"input[{i}] ({role or itype})"
            if itype == "reasoning":
                summary = _extract_content_text(item.get("summary"))
                if summary.strip():
                    prompts.append((f"input[{i}] (reasoning.summary)", summary))
            elif itype == "function_call":
                prompts.append((f"input[{i}] (function_call:{item.get('name')})", str(item.get("arguments", ""))))
            elif itype == "function_call_output":
                prompts.append((f"input[{i}] (function_call_output)", str(item.get("output", ""))))
            else:
                txt = _extract_content_text(item.get("content"))
                if txt.strip():
                    prompts.append((label, txt))

    # Gemini contents
    if isinstance(parsed_obj.get("contents"), list):
        for i, item in enumerate(parsed_obj["contents"], 1):
            if not isinstance(item, dict):
                continue
            role = item.get("role", "user")
            txt = _extract_content_text(item.get("parts"))
            if txt.strip():
                prompts.append((f"contents[{i}] ({role})", txt))

    return prompts


def extract_response_text(parsed_obj: object | None, raw_text: str) -> str:
    """Reconstruct readable assistant output or error summary from JSON or SSE response."""
    if isinstance(parsed_obj, dict):
        if "error" in parsed_obj:
            return json.dumps(parsed_obj["error"], ensure_ascii=False, indent=2)
        if isinstance(parsed_obj.get("choices"), list):
            chunks = []
            for ch in parsed_obj["choices"]:
                if isinstance(ch, dict) and isinstance(ch.get("message"), dict):
                    t = _extract_content_text(ch["message"].get("content"))
                    if t:
                        chunks.append(t)
            if chunks:
                return "\n\n".join(chunks)
        if isinstance(parsed_obj.get("content"), list):
            t = _extract_content_text(parsed_obj["content"])
            if t:
                return t
        if isinstance(parsed_obj.get("output"), list):
            chunks = []
            for item in parsed_obj["output"]:
                if isinstance(item, dict):
                    t = _extract_content_text(item.get("content"))
                    if t:
                        chunks.append(t)
            if chunks:
                return "\n\n".join(chunks)
        if isinstance(parsed_obj.get("candidates"), list):
            chunks = []
            for cand in parsed_obj["candidates"]:
                if isinstance(cand, dict) and isinstance(cand.get("content"), dict):
                    t = _extract_content_text(cand["content"].get("parts"))
                    if t:
                        chunks.append(t)
            if chunks:
                return "\n\n".join(chunks)
        return raw_text[:4000]

    # Parse SSE stream
    deltas: list[str] = []
    thinking: list[str] = []
    for line in raw_text.splitlines():
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if not payload or payload == "[DONE]":
            continue
        try:
            ev = json.loads(payload)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        etype = ev.get("type", "")
        # OpenAI /responses SSE
        if etype == "response.output_text.delta" and isinstance(ev.get("delta"), str):
            deltas.append(ev["delta"])
        elif etype == "response.reasoning_summary_text.delta" and isinstance(ev.get("delta"), str):
            thinking.append(ev["delta"])
        # Anthropic SSE
        elif etype == "content_block_delta" and isinstance(ev.get("delta"), dict):
            d = ev["delta"]
            if isinstance(d.get("text"), str):
                deltas.append(d["text"])
            elif isinstance(d.get("thinking"), str):
                thinking.append(d["thinking"])
        # OpenAI /chat/completions SSE
        elif isinstance(ev.get("choices"), list):
            for ch in ev["choices"]:
                if isinstance(ch, dict) and isinstance(ch.get("delta"), dict):
                    d = ch["delta"]
                    if isinstance(d.get("content"), str):
                        deltas.append(d["content"])
                    if isinstance(d.get("reasoning_content"), str):
                        thinking.append(d["reasoning_content"])
        # Gemini SSE
        elif isinstance(ev.get("candidates"), list):
            for cand in ev["candidates"]:
                if isinstance(cand, dict) and isinstance(cand.get("content"), dict):
                    t = _extract_content_text(cand["content"].get("parts"))
                    if t:
                        deltas.append(t)

    out_parts = []
    if thinking:
        out_parts.append("[Reasoning / Thinking]\n" + "".join(thinking))
    if deltas:
        out_parts.append("[Assistant Output]\n" + "".join(deltas))
    if out_parts:
        return "\n\n".join(out_parts)
    return raw_text[:4000]


def export_record(
    source: AuditSource,
    line_no: int,
    rec: dict,
    out_dir: str,
    keep_raw_base64: bool = False,
):
    os.makedirs(out_dir, exist_ok=True)
    media_dir = os.path.join(out_dir, "media")
    os.makedirs(media_dir, exist_ok=True)

    need_hashes = set(REF_RE.findall(json.dumps(rec)))
    blob_map = collect_dedup_blobs(source, line_no, need_hashes) if need_hashes else {}

    saved_media: list[tuple[str, int, str]] = []
    all_prompts: list[tuple[str, str]] = []
    call_reports: list[dict] = []
    clean_record = json.loads(json.dumps(rec))

    def process_exchange_body(
        prefix: str, headers: dict, body: dict | None, target_body_slot: dict | None
    ) -> tuple[object | None, str, list[tuple[str, str]]]:
        resolved = resolve_body(body, blob_map)
        if not resolved:
            return None, "", []
        parsed, clean_text, form_fields = sanitize_and_extract_body(
            prefix, headers, resolved, media_dir, saved_media
        )
        if target_body_slot is not None and not keep_raw_base64 and resolved.get("text"):
            target_body_slot["text"] = clean_text if len(clean_text) <= 200_000 else clean_text[:200_000] + "\n...[truncated in record.json; see request/response file]"
            if resolved.get("omitted") == "":
                target_body_slot.pop("omitted", None)
        return parsed, clean_text, form_fields

    calls = rec.get("upstream_calls") or []
    clean_calls = clean_record.get("upstream_calls") or []
    got_request_prompts = False

    for ci, call in enumerate(calls, 1):
        clean_call = clean_calls[ci - 1]
        req_parsed, req_clean, req_form = process_exchange_body(
            f"req_call{ci}",
            call.get("request_headers") or {},
            call.get("request_body"),
            clean_call.get("request_body"),
        )
        if req_clean:
            req_ext = "json" if req_parsed is not None else "txt"
            req_file = f"request_call{ci}.{req_ext}"
            with open(os.path.join(out_dir, req_file), "w", encoding="utf-8") as f:
                f.write(req_clean)
        else:
            req_file = ""

        prompts = extract_prompts(req_parsed, req_form)
        if prompts and not got_request_prompts:
            all_prompts.extend(prompts)
            got_request_prompts = True

        resp_parsed, resp_clean, _ = process_exchange_body(
            f"resp_call{ci}",
            call.get("response_headers") or {},
            call.get("response_body"),
            clean_call.get("response_body"),
        )
        if resp_clean:
            resp_ext = "json" if resp_parsed is not None else "txt"
            resp_file = f"response_call{ci}.{resp_ext}"
            with open(os.path.join(out_dir, resp_file), "w", encoding="utf-8") as f:
                f.write(resp_clean)
            resp_text = extract_response_text(resp_parsed, resp_clean)
            if resp_ext == "txt" and resp_text and resp_text != resp_clean[:4000]:
                with open(os.path.join(out_dir, f"response_call{ci}_text.txt"), "w", encoding="utf-8") as f:
                    f.write(resp_text)
        else:
            resp_file = ""
            resp_text = call.get("error") or ""

        call_reports.append(
            {
                "attempt": call.get("attempt", ci),
                "account": f"{call.get('account_name') or '-'} (id={call.get('account_id') or '-'}, {call.get('account_platform') or '-'}/{call.get('account_type') or '-'})",
                "upstream_model": call.get("upstream_model") or "-",
                "method": call.get("method") or "",
                "url": call.get("url") or "",
                "status": call.get("status") or 0,
                "duration_ms": call.get("duration_ms") or 0,
                "error": call.get("error") or "",
                "req_file": req_file,
                "resp_file": resp_file,
                "resp_text": resp_text,
            }
        )

    # Fallback to client_request / client_response when no upstream body was recorded
    client_req = rec.get("client_request") or {}
    client_resp = rec.get("client_response") or {}
    if not got_request_prompts and (client_req.get("body") or {}).get("text"):
        cr_parsed, cr_clean, cr_form = process_exchange_body(
            "req_client",
            client_req.get("headers") or {},
            client_req.get("body"),
            (clean_record.get("client_request") or {}).get("body"),
        )
        if cr_clean:
            ext = "json" if cr_parsed is not None else "txt"
            with open(os.path.join(out_dir, f"request_client.{ext}"), "w", encoding="utf-8") as f:
                f.write(cr_clean)
        all_prompts.extend(extract_prompts(cr_parsed, cr_form))

    client_resp_text = ""
    if (client_resp.get("body") or {}).get("text"):
        cresp_parsed, cresp_clean, _ = process_exchange_body(
            "resp_client",
            client_resp.get("headers") or {},
            client_resp.get("body"),
            (clean_record.get("client_response") or {}).get("body"),
        )
        if cresp_clean:
            ext = "json" if cresp_parsed is not None else "txt"
            with open(os.path.join(out_dir, f"response_client.{ext}"), "w", encoding="utf-8") as f:
                f.write(cresp_clean)
            client_resp_text = extract_response_text(cresp_parsed, cresp_clean)

    # Remove empty media dir if no media was extracted
    if not saved_media:
        try:
            os.rmdir(media_dir)
        except OSError:
            pass

    # Write prompts.txt
    prompts_path = os.path.join(out_dir, "prompts.txt")
    with open(prompts_path, "w", encoding="utf-8") as f:
        if all_prompts:
            for label, content in all_prompts:
                f.write(f"===== {label} =====\n{content}\n\n")
        else:
            f.write("(No structured prompt fields detected; inspect request_*.json / record.json)\n")

    # Write record.json
    record_path = os.path.join(out_dir, "record.json")
    with open(record_path, "w", encoding="utf-8") as f:
        json.dump(clean_record, f, ensure_ascii=False, indent=2)

    # Write human-readable report.md
    report_lines = [
        "# Traffic Audit Record Report",
        "",
        "## Overview",
        "",
        f"- **Source**: `{source.location}` (line {line_no + 1})",
        f"- **Time**: `{rec.get('time')}` (start: `{rec.get('start_time')}`, duration: `{rec.get('duration_ms')} ms`)",
        f"- **Node**: `{rec.get('node')}`",
        f"- **Request ID**: `{rec.get('request_id') or '-'}` (client: `{rec.get('client_request_id') or '-'}`)",
        f"- **Upstream Request IDs**: `{', '.join(rec.get('upstream_request_ids') or []) or '-'}`",
        f"- **User**: `{rec.get('user_email') or '-'}` / `{rec.get('username') or '-'}` (id=`{rec.get('user_id') or '-'}`)",
        f"- **API Key**: `{rec.get('api_key_name') or '-'}` (`{rec.get('api_key_masked') or '-'}`, id=`{rec.get('api_key_id') or '-'}`)",
        f"- **Group / Platform**: `{rec.get('group_name') or '-'}` (id=`{rec.get('group_id')}`) / `{rec.get('platform') or '-'}`",
        f"- **Client IP**: `{rec.get('client_ip') or '-'}`",
        f"- **Endpoint**: `{rec.get('method')} {rec.get('path')}`",
        f"- **Model / Status**: `{rec.get('model') or '-'}` / HTTP `{rec.get('status')}`",
        "",
    ]

    if saved_media:
        report_lines.extend(["## Extracted Media", ""])
        for rel, size, ext in saved_media:
            report_lines.append(f"- `{rel}` ({size / 1024:.1f} KiB, `{ext}`)")
        report_lines.append("")

    report_lines.extend(["## Prompts / Input", ""])
    if all_prompts:
        for label, content in all_prompts:
            report_lines.extend([f"### {label}", "", "```text", content, "```", ""])
    else:
        report_lines.extend(["*(No structured prompt fields detected)*", ""])

    report_lines.extend(["## Upstream Calls & Responses", ""])
    for cr in call_reports:
        report_lines.extend(
            [
                f"### Attempt {cr['attempt']} — HTTP {cr['status']} ({cr['duration_ms']} ms)",
                f"- **Account**: {cr['account']}",
                f"- **Upstream Model**: `{cr['upstream_model']}`",
                f"- **URL**: `{cr['method']} {cr['url']}`",
            ]
        )
        if cr["error"]:
            report_lines.append(f"- **Error**: `{cr['error']}`")
        if cr["req_file"]:
            report_lines.append(f"- **Request Body**: `{cr['req_file']}`")
        if cr["resp_file"]:
            report_lines.append(f"- **Response Body**: `{cr['resp_file']}`")
        if cr["resp_text"]:
            report_lines.extend(["", "```text", cr["resp_text"][:8000], "```"])
        report_lines.append("")

    if not call_reports and client_resp_text:
        report_lines.extend(["### Client Response (no upstream call)", "", "```text", client_resp_text[:8000], "```", ""])

    report_path = os.path.join(out_dir, "report.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(report_lines))

    # Print crisp terminal summary
    print(f"\nFound in : {source.location} (line {line_no + 1})")
    print(f"Time     : {rec.get('time')} ({rec.get('duration_ms')} ms)")
    print(f"User     : {rec.get('user_email') or rec.get('username') or '-'} (key={rec.get('api_key_name') or '-'}, ip={rec.get('client_ip') or '-'})")
    print(f"Endpoint : {rec.get('method')} {rec.get('path')} | model={rec.get('model') or '-'} | status={rec.get('status')}")
    if rec.get("upstream_request_ids"):
        print(f"UpReqID  : {', '.join(rec['upstream_request_ids'])}")

    if all_prompts:
        print("\n--- Prompt Summary ---")
        for label, content in all_prompts[:6]:
            snippet = content.strip()
            if len(snippet) > 600:
                snippet = snippet[:600] + f" ... ({len(content)} chars total)"
            print(f"[{label}]\n{snippet}\n")

    last_resp = call_reports[-1]["resp_text"] if call_reports else client_resp_text
    if last_resp:
        print("--- Response / Error Summary ---")
        snippet = last_resp.strip()
        if len(snippet) > 800:
            snippet = snippet[:800] + f" ... ({len(last_resp)} chars total)"
        print(snippet)

    print(f"\nExported bundle: {out_dir}")
    print(f"  report.md   : {report_path}")
    print(f"  prompts.txt : {prompts_path}")
    print(f"  record.json : {record_path}")
    if saved_media:
        print("  media/      :")
        for rel, size, ext in saved_media:
            print(f"    - {os.path.join(out_dir, rel)} ({size / 1024:.1f} KiB, {ext})")
    else:
        print("  media/      : (none)")


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Search & extract prompts, requests, responses, and media from sub2api traffic-audit (local + S3)."
    )
    parser.add_argument("query", nargs="?", default="", help="Request ID (e.g. req_4c181a...) or unique substring (optional when --user is set)")
    parser.add_argument("--list", action="store_true", help="List matching local and/or S3 audit files and exit")
    parser.add_argument("--source", choices=("auto", "local", "s3"), default="auto", help="Where to search (default: auto = local first, then S3)")
    parser.add_argument("--env", default="", help="Path to log-backup .env file (reads LOG_DIR & S3_* settings)")
    parser.add_argument("--dir", default="", help="Local traffic-audit directory (default: $LOG_DIR/traffic-audit or /opt/sub2api/logs/traffic-audit)")
    parser.add_argument("--s3-prefix", default="", help="Override S3_PREFIX when searching S3 (e.g. 'sub2api' to search across all nodes)")
    parser.add_argument("--time", default="", help="Timestamp from admin UI (e.g. '2026/12/23 17:03:29'); checks that hour (+ UTC fallback)")
    parser.add_argument("--hour", default="", help="Exact 10-digit hour YYYYMMDDHH (strictly scans only that hour)")
    parser.add_argument("--file", default="", help="Exact local audit file path to scan")
    parser.add_argument("--user", default="", help="Filter by user_email or username substring (case-insensitive)")
    parser.add_argument("--window", type=int, default=0, help="Only match records within +/- N seconds of --time (e.g. --window 60)")
    parser.add_argument("--ui-tz", type=int, default=8, help="Timezone offset of --time in hours (default: +8)")
    parser.add_argument("--all", action="store_true", help="Explicitly allow scanning all files without --time/--hour")
    parser.add_argument("--all-matches", action="store_true", help="Export every matching record (into match_01/, match_02/, ...)")
    parser.add_argument("--out", default="", help="Output directory (default: /tmp/audit-<query>)")
    parser.add_argument("--keep-raw-base64", action="store_true", help="Keep full raw base64 inside record.json instead of media/ references")
    args = parser.parse_args()

    if not args.list and not args.query and not args.user:
        parser.error("query or --user is required unless --list is set")

    settings = resolve_settings(args.env)
    audit_dir = args.dir
    if not audit_dir:
        if settings.get("LOG_DIR"):
            audit_dir = os.path.join(settings["LOG_DIR"], "traffic-audit")
        else:
            audit_dir = "/opt/sub2api/logs/traffic-audit"

    s3_client = S3Client.from_settings(settings, prefix_override=args.s3_prefix)
    if args.source == "s3" and s3_client is None:
        sys.exit("S3 settings missing. Pass --env /opt/log-backup/.env or set S3_ENDPOINT/S3_BUCKET/S3_ACCESS_KEY_ID/S3_SECRET_ACCESS_KEY.")

    hours = resolve_target_hours(args)
    sources: list[AuditSource] = []

    if args.source in ("auto", "local"):
        sources.extend(discover_local_sources(audit_dir, hours, args.file))
    if not args.file and args.source in ("auto", "s3") and s3_client is not None:
        sources.extend(discover_s3_sources(s3_client, hours))

    if args.list:
        if not sources:
            print("No matching audit files found.")
            return
        print(f"Matched {len(sources)} file(s):")
        for src in sources:
            print(f"  [{src.kind:5s}] {src.size / (1024 * 1024):7.1f} MiB  {src.location}")
        return

    if not sources:
        sys.exit(f"No matching audit files found (local={audit_dir}, s3={'enabled' if s3_client else 'disabled'})")

    out_root = args.out or f"/tmp/audit-{safe_token(args.query or args.user)[:24]}"
    needle = args.query.encode("utf-8") if args.query else b""
    user_filter = args.user.strip().lower()
    user_bytes = user_filter.encode("utf-8") if user_filter else b""

    target_ts = None
    if args.window > 0 and args.time:
        norm = args.time.strip().replace("/", "-").replace("T", " ")
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
            try:
                dt = datetime.strptime(norm, fmt).replace(tzinfo=timezone(timedelta(hours=args.ui_tz)))
                target_ts = dt.timestamp()
                break
            except ValueError:
                continue

    matches = 0
    for src in sources:
        size_mb = src.size / (1024 * 1024)
        print(f"Scanning [{src.kind}] {src.location} ({size_mb:.1f} MiB)...", flush=True)
        for idx, raw_line in enumerate(src.open_lines()):
            if needle and needle not in raw_line:
                continue
            if user_bytes and user_bytes not in raw_line.lower():
                continue
            rec = json.loads(raw_line)
            if user_filter:
                rec_user = f"{rec.get('user_email') or ''} {rec.get('username') or ''}".lower()
                if user_filter not in rec_user:
                    continue
            if target_ts is not None and rec.get("time"):
                try:
                    rec_ts = datetime.fromisoformat(rec["time"].replace("Z", "+00:00")).timestamp()
                    if abs(rec_ts - target_ts) > args.window:
                        continue
                except ValueError:
                    pass
            matches += 1
            target_dir = os.path.join(out_root, f"match_{matches:02d}") if args.all_matches else out_root
            export_record(src, idx, rec, target_dir, keep_raw_base64=args.keep_raw_base64)
            if not args.all_matches:
                return
        if matches > 0 and not args.all_matches:
            return

    if matches == 0:
        sys.exit(f"Not found: query={args.query!r} user={args.user!r} across {len(sources)} file(s)")


if __name__ == "__main__":
    main()
