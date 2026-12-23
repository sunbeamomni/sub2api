package trafficaudit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	// minEncryptedContentLen skips empty or tiny non-payload values for
	// OpenAI reasoning encrypted_content fields.
	minEncryptedContentLen = 64

	// minDataURIBase64Len is the minimum base64 payload size inside an explicit
	// "data:<mime>;base64,<payload>" URI to participate in per-file dedup.
	minDataURIBase64Len = 1024

	// minRawBase64Len is the minimum length of a standalone base64 JSON string
	// (or binary Body with Encoding=="base64") to participate in per-file dedup.
	minRawBase64Len = 4096

	// maxBase64DedupEntries caps per-file dedup map size (~6 MiB worst case).
	maxBase64DedupEntries = 100_000

	// maxDataURIPrefixLen bounds how far into a "data:" string we scan for ";base64,".
	maxDataURIPrefixLen = 128

	omittedEncryptedContentPrefix = "[omitted encrypted_content: "
)

var base64CharTable = func() [256]bool {
	var t [256]bool
	for c := byte('A'); c <= 'Z'; c++ {
		t[c] = true
	}
	for c := byte('a'); c <= 'z'; c++ {
		t[c] = true
	}
	for c := byte('0'); c <= '9'; c++ {
		t[c] = true
	}
	t['+'] = true
	t['/'] = true
	t['-'] = true
	t['_'] = true
	return t
}()

var dataURIHeaderTable = func() [256]bool {
	var t [256]bool
	for c := byte('A'); c <= 'Z'; c++ {
		t[c] = true
	}
	for c := byte('a'); c <= 'z'; c++ {
		t[c] = true
	}
	for c := byte('0'); c <= '9'; c++ {
		t[c] = true
	}
	for _, c := range []byte{'.', '+', '-', '_', '/', ';', '=', ',', '\\'} {
		t[c] = true
	}
	return t
}()

// base64DedupSet tracks SHA-256 digests of large base64 payloads already
// written in full inside the currently active .jsonl file. It is reset on
// every hourly or size-based file rotation so every archive remains 100%
// self-contained and losslessly reconstructible.
type base64DedupSet struct {
	hashes map[[32]byte]struct{}
}

func (s *base64DedupSet) has(sum [32]byte) bool {
	if s == nil || len(s.hashes) == 0 {
		return false
	}
	_, ok := s.hashes[sum]
	return ok
}

func (s *base64DedupSet) size() int {
	if s == nil {
		return 0
	}
	return len(s.hashes)
}

func (s *base64DedupSet) commit(pending map[[32]byte]struct{}) {
	if s == nil || len(pending) == 0 {
		return
	}
	for sum := range pending {
		if len(s.hashes) >= maxBase64DedupEntries {
			return
		}
		if s.hashes == nil {
			s.hashes = make(map[[32]byte]struct{}, len(pending))
		}
		s.hashes[sum] = struct{}{}
	}
}

func (s *base64DedupSet) reset() {
	if s != nil {
		s.hashes = nil
	}
}

// cloneRecordForCompaction returns a shallow copy of rec with fresh Body
// structs so trial compaction (used when MaxFileBytes may force rotation)
// never mutates the caller's Record before the target file is finalized.
func cloneRecordForCompaction(rec *Record) *Record {
	cp := *rec
	if rec.ClientRequest.Body != nil {
		b := *rec.ClientRequest.Body
		cp.ClientRequest.Body = &b
	}
	if rec.ClientResponse.Body != nil {
		b := *rec.ClientResponse.Body
		cp.ClientResponse.Body = &b
	}
	if len(rec.UpstreamCalls) > 0 {
		cp.UpstreamCalls = make([]UpstreamRecord, len(rec.UpstreamCalls))
		for i := range rec.UpstreamCalls {
			cp.UpstreamCalls[i] = rec.UpstreamCalls[i]
			if rec.UpstreamCalls[i].RequestBody != nil {
				b := *rec.UpstreamCalls[i].RequestBody
				cp.UpstreamCalls[i].RequestBody = &b
			}
			if rec.UpstreamCalls[i].ResponseBody != nil {
				b := *rec.UpstreamCalls[i].ResponseBody
				cp.UpstreamCalls[i].ResponseBody = &b
			}
		}
	}
	return &cp
}

// compactRecord summarizes undecryptable OpenAI encrypted_content fields and
// deduplicates repeated large base64 payloads against seen within the current
// file. Fields are visited in exact JSON serialization order so the first
// occurrence in any file (and within any single line) is always stored verbatim
// before any dedup reference.
//
// Newly observed base64 digests are recorded into the returned pending set
// rather than mutating seen directly; callers commit pending into seen only
// after the compacted record is written to the active file.
func compactRecord(rec *Record, seen *base64DedupSet) map[[32]byte]struct{} {
	if rec == nil {
		return nil
	}
	var pending map[[32]byte]struct{}
	compactBody(rec.ClientRequest.Body, seen, &pending)
	compactBody(rec.ClientResponse.Body, seen, &pending)
	for i := range rec.UpstreamCalls {
		compactBody(rec.UpstreamCalls[i].RequestBody, seen, &pending)
		compactBody(rec.UpstreamCalls[i].ResponseBody, seen, &pending)
	}
	return pending
}

func compactBody(body *Body, seen *base64DedupSet, pending *map[[32]byte]struct{}) {
	if body == nil || body.Omitted != "" || body.Text == "" {
		return
	}
	if body.Encoding == "base64" {
		if len(body.Text) < minRawBase64Len {
			return
		}
		sum := sha256.Sum256([]byte(body.Text))
		if isBase64Seen(sum, seen, *pending) {
			body.Omitted = fmt.Sprintf("dedup base64: %d bytes, sha256=%x", len(body.Text), sum)
			body.Text = ""
			return
		}
		recordBase64Pending(sum, seen, pending)
		return
	}
	if compacted, changed := compactJSONOrSSE(body.Text, seen, pending); changed {
		body.Text = compacted
	}
}

func isBase64Seen(sum [32]byte, seen *base64DedupSet, pending map[[32]byte]struct{}) bool {
	if seen.has(sum) {
		return true
	}
	if len(pending) > 0 {
		_, ok := pending[sum]
		return ok
	}
	return false
}

func recordBase64Pending(sum [32]byte, seen *base64DedupSet, pending *map[[32]byte]struct{}) {
	if seen.size()+len(*pending) >= maxBase64DedupEntries {
		return
	}
	if *pending == nil {
		*pending = make(map[[32]byte]struct{})
	}
	(*pending)[sum] = struct{}{}
}

// compactJSONOrSSE performs a single-pass scan over JSON objects and SSE
// "data: {...}" streams without reordering keys or allocating when no payload
// matches. It summarizes "encrypted_content" string values and deduplicates
// large inline base64 payloads (both data URIs and raw base64 strings) within
// the active file.
func compactJSONOrSSE(s string, seen *base64DedupSet, pending *map[[32]byte]struct{}) (string, bool) {
	if len(s) < minEncryptedContentLen {
		return s, false
	}

	var out strings.Builder
	lastEmit := 0
	changed := false

	emitReplacement := func(start, end int, replacement string) {
		if !changed {
			out.Grow(len(s) / 2)
			changed = true
		}
		_, _ = out.WriteString(s[lastEmit:start])
		_, _ = out.WriteString(replacement)
		lastEmit = end
	}

	for i := 0; i < len(s); {
		if s[i] != '"' {
			i++
			continue
		}
		tokEnd, hasEscape, ok := scanJSONString(s, i)
		if !ok {
			i = tokEnd
			continue
		}
		rawToken := s[i+1 : tokEnd]
		afterTok := skipJSONSpaces(s, tokEnd+1)

		// If this string is a JSON object key followed by ':', inspect its value.
		if afterTok < len(s) && s[afterTok] == ':' {
			valPos := skipJSONSpaces(s, afterTok+1)
			if valPos < len(s) && s[valPos] == '"' {
				valEnd, valHasEscape, valOK := scanJSONString(s, valPos)
				if !valOK {
					i = valEnd
					continue
				}
				isEncryptedKey := !hasEscape && rawToken == "encrypted_content"
				processJSONStringValue(s, valPos, valEnd, valHasEscape, isEncryptedKey, seen, pending, emitReplacement)
				i = valEnd + 1
				continue
			}
			i = valPos
			continue
		}

		// Standalone string value (e.g. inside an array).
		processJSONStringValue(s, i, tokEnd, hasEscape, false, seen, pending, emitReplacement)
		i = tokEnd + 1
	}

	if !changed {
		return s, false
	}
	_, _ = out.WriteString(s[lastEmit:])
	return out.String(), true
}

// scanJSONString scans a JSON string starting at s[start] == '"'.
// On success, returns (closingQuoteIndex, hasEscape, true).
// If an unescaped newline or EOF is encountered first, returns (nextIndex, false, false).
func scanJSONString(s string, start int) (end int, hasEscape bool, ok bool) {
	j := start + 1
	for j < len(s) {
		c := s[j]
		if c == '"' {
			return j, hasEscape, true
		}
		if c == '\\' {
			hasEscape = true
			j += 2
			continue
		}
		if c == '\n' || c == '\r' {
			return j + 1, false, false
		}
		j++
	}
	return len(s), false, false
}

func skipJSONSpaces(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func processJSONStringValue(
	s string,
	quoteStart, quoteEnd int,
	hasEscape bool,
	isEncryptedContent bool,
	seen *base64DedupSet,
	pending *map[[32]byte]struct{},
	emit func(start, end int, replacement string),
) {
	valStart := quoteStart + 1
	rawVal := s[valStart:quoteEnd]

	if isEncryptedContent {
		if len(rawVal) < minEncryptedContentLen || strings.HasPrefix(rawVal, omittedEncryptedContentPrefix) {
			return
		}
		valLen, sum, valid := encryptedContentDigest(s[quoteStart:quoteEnd+1], rawVal, hasEscape)
		if !valid {
			return
		}
		emit(valStart, quoteEnd, fmt.Sprintf("[omitted encrypted_content: %d bytes, sha256=%x]", valLen, sum))
		return
	}

	// Case 1: explicit "data:<mime>;base64,<payload>" URI.
	if len(rawVal) >= minDataURIBase64Len+len("data:;base64,") && strings.HasPrefix(rawVal, "data:") {
		if payloadRel, ok := findDataURIBase64Offset(rawVal); ok {
			payload := rawVal[payloadRel:]
			payloadHasEscape := hasEscape && strings.IndexByte(payload, '\\') >= 0
			unescaped, payloadLen, valid := parseBase64Payload(payload, payloadHasEscape)
			if valid && payloadLen >= minDataURIBase64Len {
				sum := digestBase64(payload, unescaped)
				if isBase64Seen(sum, seen, *pending) {
					emit(valStart+payloadRel, quoteEnd, fmt.Sprintf("[dedup base64: %d bytes, sha256=%x]", payloadLen, sum))
				} else {
					recordBase64Pending(sum, seen, pending)
				}
				return
			}
		}
	}

	// Case 2: standalone raw base64 string value (Anthropic/Gemini/OpenAI b64_json/audio/file_data).
	if len(rawVal) < minRawBase64Len {
		return
	}
	unescaped, payloadLen, valid := parseBase64Payload(rawVal, hasEscape)
	if !valid || payloadLen < minRawBase64Len {
		return
	}
	sum := digestBase64(rawVal, unescaped)
	if isBase64Seen(sum, seen, *pending) {
		emit(valStart, quoteEnd, fmt.Sprintf("[dedup base64: %d bytes, sha256=%x]", payloadLen, sum))
		return
	}
	recordBase64Pending(sum, seen, pending)
}

func encryptedContentDigest(quoted, rawVal string, hasEscape bool) (int, [32]byte, bool) {
	if !hasEscape {
		return len(rawVal), sha256.Sum256([]byte(rawVal)), true
	}
	var unescaped string
	if err := json.Unmarshal([]byte(quoted), &unescaped); err == nil {
		if len(unescaped) < minEncryptedContentLen || strings.HasPrefix(unescaped, omittedEncryptedContentPrefix) {
			return 0, [32]byte{}, false
		}
		return len(unescaped), sha256.Sum256([]byte(unescaped)), true
	}
	return len(rawVal), sha256.Sum256([]byte(rawVal)), true
}

func findDataURIBase64Offset(rawVal string) (int, bool) {
	limit := min(len(rawVal), maxDataURIPrefixLen)
	idx := strings.Index(rawVal[:limit], ";base64,")
	if idx < len("data:") {
		return 0, false
	}
	header := rawVal[len("data:"):idx]
	for i := 0; i < len(header); i++ {
		c := header[i]
		if !dataURIHeaderTable[c] {
			return 0, false
		}
		if c == '\\' {
			if i+1 >= len(header) || header[i+1] != '/' {
				return 0, false
			}
			i++
		}
	}
	return idx + len(";base64,"), true
}

// parseBase64Payload validates that raw is continuous standard or URL-safe
// base64 (optionally with JSON-escaped "\/" when hasEscape is true).
// When !hasEscape, unescaped is returned as nil so callers hash raw without copying.
func parseBase64Payload(raw string, hasEscape bool) (unescaped []byte, payloadLen int, ok bool) {
	if !hasEscape {
		n := len(raw)
		if n == 0 || n%4 == 1 {
			return nil, 0, false
		}
		pad := 0
		for pad < 2 && pad < n && raw[n-1-pad] == '=' {
			pad++
		}
		if pad > 0 && n%4 != 0 {
			return nil, 0, false
		}
		bodyEnd := n - pad
		for i := 0; i < bodyEnd; i++ {
			if !base64CharTable[raw[i]] {
				return nil, 0, false
			}
		}
		return nil, n, true
	}

	// Slow path: allow only JSON-escaped "\/" inside base64 strings.
	escapes := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' {
			if i+1 >= len(raw) || raw[i+1] != '/' {
				return nil, 0, false
			}
			escapes++
			i++
		}
	}
	n := len(raw) - escapes
	if n == 0 || n%4 == 1 {
		return nil, 0, false
	}
	buf := make([]byte, 0, n)
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' {
			buf = append(buf, '/')
			i++
			continue
		}
		buf = append(buf, raw[i])
	}
	pad := 0
	for pad < 2 && pad < n && buf[n-1-pad] == '=' {
		pad++
	}
	if pad > 0 && n%4 != 0 {
		return nil, 0, false
	}
	bodyEnd := n - pad
	for i := 0; i < bodyEnd; i++ {
		if !base64CharTable[buf[i]] {
			return nil, 0, false
		}
	}
	return buf, n, true
}

func digestBase64(raw string, unescaped []byte) [32]byte {
	if unescaped != nil {
		return sha256.Sum256(unescaped)
	}
	return sha256.Sum256([]byte(raw))
}
