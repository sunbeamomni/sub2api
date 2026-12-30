package trafficaudit

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// BuildContextBundleFilename builds a safe ASCII zip filename for downloading
// a risk-control audit context bundle.
func BuildContextBundleFilename(logID int64, requestID string) string {
	safeReq := sanitizeBundleFilenamePart(requestID)
	if safeReq != "" {
		return fmt.Sprintf("risk-context-log-%d-%s.zip", logID, safeReq)
	}
	return fmt.Sprintf("risk-context-log-%d.zip", logID)
}

func sanitizeBundleFilenamePart(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			_, _ = b.WriteRune(r)
			if b.Len() >= 48 {
				break
			}
		}
	}
	return b.String()
}

// WriteContextZipFromRaw builds a complete, untruncated ZIP evidence bundle
// (report.md, prompts.txt, request.json/txt, response.txt, record.json, and
// lossless media/* files) from a persisted SavedContextRecord.
func WriteContextZipFromRaw(w io.Writer, logID int64, saved *SavedContextRecord) error {
	if saved == nil {
		return fmt.Errorf("missing saved raw context record")
	}
	recCopy := saved.Record
	fullView, rawMedia := extractContextFromRecord("", saved.SourceFile, saved.LineNumber, saved.MatchedBy, &recCopy, true)
	return writeContextZipBundle(w, logID, fullView, rawMedia, &saved.Record, true)
}

// WriteContextZipFromView builds a ZIP evidence bundle from a cached preview
// ContextView (graceful fallback for snapshots created before raw archives
// existed).
func WriteContextZipFromView(w io.Writer, logID int64, view *ContextView) error {
	if view == nil {
		return fmt.Errorf("missing context view")
	}
	rawMedia := make(map[string][]byte)
	for _, m := range view.Media {
		if m.DataURI == "" {
			continue
		}
		if idx := strings.Index(m.DataURI, ";base64,"); idx >= 0 {
			if decoded, ok := decodeBase64Flexible(m.DataURI[idx+len(";base64,"):]); ok && len(decoded) > 0 {
				rawMedia[m.ID] = decoded
			}
		}
	}
	return writeContextZipBundle(w, logID, view, rawMedia, nil, false)
}

func writeContextZipBundle(
	w io.Writer,
	logID int64,
	view *ContextView,
	rawMedia map[string][]byte,
	rawRecord *Record,
	isFullArchive bool,
) error {
	zw := zip.NewWriter(w)

	// Build deterministic media filenames under media/.
	mediaFiles := make(map[string]string, len(view.Media))
	for i, m := range view.Media {
		if len(rawMedia[m.ID]) == 0 {
			continue
		}
		mediaFiles[m.ID] = fmt.Sprintf("media/%02d_%s_%s", i+1, sanitizeBundleMediaRole(m.Role), buildExportMediaName(m))
	}

	// 1. report.md — human-readable full audit report.
	if err := writeZipEntry(zw, "report.md", []byte(renderContextReportMarkdown(logID, view, mediaFiles, isFullArchive))); err != nil {
		_ = zw.Close()
		return err
	}

	// 2. prompts.txt — plain text multi-turn prompt/conversation dump.
	if err := writeZipEntry(zw, "prompts.txt", []byte(renderContextPromptsText(view, mediaFiles))); err != nil {
		_ = zw.Close()
		return err
	}

	// 3. request.json (or request.txt if not valid JSON).
	if strings.TrimSpace(view.RawRequestJSON) != "" {
		reqName := "request.json"
		if !json.Valid([]byte(view.RawRequestJSON)) {
			reqName = "request.txt"
		}
		if err := writeZipEntry(zw, reqName, []byte(view.RawRequestJSON)); err != nil {
			_ = zw.Close()
			return err
		}
	}

	// 4. response.txt — full upstream/client response text.
	if respText := renderContextResponsesText(view); strings.TrimSpace(respText) != "" {
		if err := writeZipEntry(zw, "response.txt", []byte(respText)); err != nil {
			_ = zw.Close()
			return err
		}
	}

	// 5. record.json (full raw record when available) or context.json (preview fallback).
	if rawRecord != nil {
		if rawJSON, err := json.MarshalIndent(rawRecord, "", "  "); err == nil {
			if err := writeZipEntry(zw, "record.json", rawJSON); err != nil {
				_ = zw.Close()
				return err
			}
		}
	} else {
		viewNoDataURI := *view
		if len(view.Media) > 0 {
			cleanMedia := make([]ContextMedia, len(view.Media))
			for i, m := range view.Media {
				cm := m
				if path, ok := mediaFiles[m.ID]; ok {
					cm.DataURI = ""
					cm.Omitted = "exported to " + path
				}
				cleanMedia[i] = cm
			}
			viewNoDataURI.Media = cleanMedia
		}
		if ctxJSON, err := json.MarshalIndent(&viewNoDataURI, "", "  "); err == nil {
			if err := writeZipEntry(zw, "context.json", ctxJSON); err != nil {
				_ = zw.Close()
				return err
			}
		}
	}

	// 6. media/* — all lossless extracted original images & binary attachments.
	for _, m := range view.Media {
		path, ok := mediaFiles[m.ID]
		if !ok {
			continue
		}
		if err := writeZipEntry(zw, path, rawMedia[m.ID]); err != nil {
			_ = zw.Close()
			return err
		}
	}

	return zw.Close()
}

func writeZipEntry(zw *zip.Writer, name string, data []byte) error {
	f, err := zw.Create(name)
	if err != nil {
		return fmt.Errorf("create zip entry %s: %w", name, err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write zip entry %s: %w", name, err)
	}
	return nil
}

func sanitizeBundleMediaRole(role string) string {
	s := sanitizeBundleFilenamePart(strings.ToLower(role))
	if s == "" {
		return "media"
	}
	return s
}

func buildExportMediaName(m ContextMedia) string {
	ext := mimeToExtension(m.MimeType)
	base := sanitizeBundleFilenamePart(strings.TrimSuffix(m.Name, "."+ext))
	if base == "" {
		base = sanitizeBundleFilenamePart(m.ID)
	}
	if base == "" {
		base = "file"
	}
	return base + "." + ext
}

func mimeToExtension(mimeType string) string {
	switch strings.ToLower(strings.TrimSpace(mimeType)) {
	case "image/png":
		return "png"
	case "image/jpeg", "image/jpg":
		return "jpg"
	case "image/webp":
		return "webp"
	case "image/gif":
		return "gif"
	case "application/pdf":
		return "pdf"
	default:
		if idx := strings.IndexByte(mimeType, '/'); idx >= 0 {
			sub := sanitizeBundleFilenamePart(mimeType[idx+1:])
			if sub != "" {
				return sub
			}
		}
		return "bin"
	}
}

func renderContextReportMarkdown(logID int64, view *ContextView, mediaFiles map[string]string, isFullArchive bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Risk Control Audit Context (Log #%d)\n\n", logID)
	if !isFullArchive {
		_, _ = b.WriteString("> Note: Generated from cached UI preview snapshot. Click Reload in Admin UI (while the hourly traffic-audit file is still on disk) to upgrade to an untruncated raw archive.\n\n")
	}

	_, _ = b.WriteString("## Metadata\n\n")
	writeKV := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			fmt.Fprintf(&b, "- **%s**: `%s`\n", k, v)
		}
	}
	writeKV("Request ID", view.RequestID)
	writeKV("Client Request ID", view.ClientRequestID)
	if len(view.UpstreamRequestIDs) > 0 {
		writeKV("Upstream Request IDs", strings.Join(view.UpstreamRequestIDs, ", "))
	}
	writeKV("Time", view.Time)
	if view.DurationMs > 0 {
		writeKV("Duration", fmt.Sprintf("%d ms", view.DurationMs))
	}
	writeKV("User Email", view.UserEmail)
	writeKV("Username", view.Username)
	writeKV("Client IP", view.ClientIP)
	if view.APIKeyName != "" || view.APIKeyMasked != "" {
		writeKV("API Key", strings.TrimSpace(view.APIKeyName+" "+view.APIKeyMasked))
	}
	writeKV("Group / Platform", strings.TrimSpace(view.GroupName+" / "+view.Platform))
	writeKV("Endpoint", strings.TrimSpace(view.Method+" "+view.Path))
	writeKV("Model", view.Model)
	if view.Status > 0 {
		writeKV("HTTP Status", fmt.Sprintf("%d", view.Status))
	}
	writeKV("Matched By", view.MatchedBy)
	if view.SourceFile != "" {
		writeKV("Source File", fmt.Sprintf("%s:%d", view.SourceFile, view.LineNumber))
	}
	writeKV("Node", view.Node)

	if len(view.Media) > 0 {
		_, _ = b.WriteString("\n## Extracted Media\n\n")
		for _, m := range view.Media {
			path := mediaFiles[m.ID]
			if path == "" {
				path = m.Omitted
			}
			fmt.Fprintf(&b, "- `%s` (%s, %s, %d bytes) -> `%s`\n", m.ID, m.Role, m.MimeType, m.SizeBytes, path)
		}
	}

	_, _ = b.WriteString("\n## Conversation / Prompts\n\n")
	if len(view.Messages) == 0 {
		_, _ = b.WriteString("_(No structured messages detected; inspect `request.json` / `record.json`.)_\n")
	} else {
		for i, msg := range view.Messages {
			header := msg.Role
			if msg.Label != "" && msg.Label != msg.Role {
				header += " (" + msg.Label + ")"
			}
			fmt.Fprintf(&b, "### #%d [%s]\n\n", i+1, header)
			if len(msg.MediaIDs) > 0 {
				var refs []string
				for _, mid := range msg.MediaIDs {
					if path, ok := mediaFiles[mid]; ok {
						refs = append(refs, fmt.Sprintf("%s -> %s", mid, path))
					} else {
						refs = append(refs, mid)
					}
				}
				fmt.Fprintf(&b, "Media: %s\n\n", strings.Join(refs, ", "))
			}
			if msg.Text != "" {
				_, _ = b.WriteString("```text\n")
				_, _ = b.WriteString(msg.Text)
				if !strings.HasSuffix(msg.Text, "\n") {
					_ = b.WriteByte('\n')
				}
				_, _ = b.WriteString("```\n\n")
			}
		}
	}

	if len(view.UpstreamCalls) > 0 {
		_, _ = b.WriteString("## Upstream Calls\n\n")
		for _, uc := range view.UpstreamCalls {
			fmt.Fprintf(&b, "### Attempt #%d — HTTP %d (%d ms)\n\n", uc.Attempt, uc.Status, uc.DurationMs)
			writeKV("URL", strings.TrimSpace(uc.Method+" "+uc.URL))
			writeKV("Account", strings.TrimSpace(uc.AccountName+" ("+uc.AccountPlatform+")"))
			writeKV("Upstream Model", uc.UpstreamModel)
			writeKV("Error", uc.Error)
			if uc.ResponseText != "" {
				_, _ = b.WriteString("\n```text\n")
				_, _ = b.WriteString(uc.ResponseText)
				if !strings.HasSuffix(uc.ResponseText, "\n") {
					_ = b.WriteByte('\n')
				}
				_, _ = b.WriteString("```\n\n")
			}
		}
	}

	return b.String()
}

func renderContextPromptsText(view *ContextView, mediaFiles map[string]string) string {
	var b strings.Builder
	for i, msg := range view.Messages {
		header := msg.Role
		if msg.Label != "" && msg.Label != msg.Role {
			header += " / " + msg.Label
		}
		fmt.Fprintf(&b, "===== #%d [%s] =====\n", i+1, header)
		if len(msg.MediaIDs) > 0 {
			var refs []string
			for _, mid := range msg.MediaIDs {
				if path, ok := mediaFiles[mid]; ok {
					refs = append(refs, fmt.Sprintf("%s (%s)", mid, path))
				} else {
					refs = append(refs, mid)
				}
			}
			fmt.Fprintf(&b, "[Media: %s]\n", strings.Join(refs, ", "))
		}
		if msg.Text != "" {
			_, _ = b.WriteString(msg.Text)
			if !strings.HasSuffix(msg.Text, "\n") {
				_ = b.WriteByte('\n')
			}
		}
		_ = b.WriteByte('\n')
	}
	return b.String()
}

func renderContextResponsesText(view *ContextView) string {
	var b strings.Builder
	for _, uc := range view.UpstreamCalls {
		fmt.Fprintf(&b, "===== Upstream Attempt #%d | HTTP %d | %d ms | %s %s =====\n",
			uc.Attempt, uc.Status, uc.DurationMs, uc.Method, uc.URL)
		if uc.Error != "" {
			fmt.Fprintf(&b, "Error: %s\n", uc.Error)
		}
		if uc.ResponseText != "" {
			_, _ = b.WriteString(uc.ResponseText)
			if !strings.HasSuffix(uc.ResponseText, "\n") {
				_ = b.WriteByte('\n')
			}
		}
		_ = b.WriteByte('\n')
	}
	if strings.TrimSpace(view.RawResponseText) != "" {
		_, _ = b.WriteString("===== Raw Response =====\n")
		_, _ = b.WriteString(view.RawResponseText)
		if !strings.HasSuffix(view.RawResponseText, "\n") {
			_ = b.WriteByte('\n')
		}
	}
	return b.String()
}
