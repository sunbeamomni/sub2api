package trafficaudit

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	ContextStatusReady    = "ready"
	ContextStatusPending  = "pending"
	ContextStatusNotFound = "not_found"
	ContextStatusFailed   = "failed"

	maxContextMessages    = 200
	maxMessageTextRunes   = 32_000
	maxTotalMessageRunes  = 256_000
	maxRawRequestRunes    = 200_000
	maxRawResponseRunes   = 100_000
	maxMediaPreviewCount  = 10
	maxMediaPreviewBytes  = 8 << 20 // 8 MiB raw image cap for inline data URI preview
	fuzzyMatchWindow      = 120 * time.Second
	fuzzyOnlyTightWindow  = 15 * time.Second
	minDistinctSnippetLen = 18
)

var (
	lookupDedupRefRe    = regexp.MustCompile(`\[?dedup base64: \d+ bytes, sha256=([0-9a-f]{64})\]?`)
	lookupB64ScanRe     = regexp.MustCompile(`[A-Za-z0-9+/_-]+={0,2}`)
	lookupDataURIRe     = regexp.MustCompile(`data:([A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+)(?:;[^;,]+)*;base64,([A-Za-z0-9+/=_-]+)`)
	lookupUpstreamReqRe = regexp.MustCompile(`upstream_request_id=([A-Za-z0-9._-]+)|\b(req_[0-9a-fA-F]{16,})\b`)
)

// LookupQuery describes a moderation or audit event whose full traffic audit
// context should be located on disk.
type LookupQuery struct {
	CreatedAt    time.Time
	RequestID    string
	UserEmail    string
	Endpoint     string
	Model        string
	InputExcerpt string
	ErrorDetail  string
}

// ContextView is the structured, UI-ready view of a matched traffic audit
// record, including full multi-turn prompts, extracted media previews, and
// upstream response/error details.
type ContextView struct {
	Found              bool                  `json:"found"`
	Available          bool                  `json:"available"`
	StatusState        string                `json:"status_state,omitempty"` // "ready" | "pending" | "not_found" | "failed"
	Cached             bool                  `json:"cached,omitempty"`
	CachedAt           string                `json:"cached_at,omitempty"`
	HasFullArchive     bool                  `json:"has_full_archive,omitempty"`
	AuditDir           string                `json:"audit_dir,omitempty"`
	Message            string                `json:"message,omitempty"`
	MatchedBy          string                `json:"matched_by,omitempty"` // "request_id" | "upstream_request_id" | "fuzzy"
	SourceFile         string                `json:"source_file,omitempty"`
	LineNumber         int                   `json:"line_number,omitempty"`
	Node               string                `json:"node,omitempty"`
	Time               string                `json:"time,omitempty"`
	StartTime          string                `json:"start_time,omitempty"`
	DurationMs         int64                 `json:"duration_ms,omitempty"`
	RequestID          string                `json:"request_id,omitempty"`
	ClientRequestID    string                `json:"client_request_id,omitempty"`
	UpstreamRequestIDs []string              `json:"upstream_request_ids,omitempty"`
	UserEmail          string                `json:"user_email,omitempty"`
	Username           string                `json:"username,omitempty"`
	APIKeyName         string                `json:"api_key_name,omitempty"`
	APIKeyMasked       string                `json:"api_key_masked,omitempty"`
	GroupName          string                `json:"group_name,omitempty"`
	Platform           string                `json:"platform,omitempty"`
	ClientIP           string                `json:"client_ip,omitempty"`
	Method             string                `json:"method,omitempty"`
	Path               string                `json:"path,omitempty"`
	Model              string                `json:"model,omitempty"`
	Status             int                   `json:"status,omitempty"`
	Messages           []ContextMessage      `json:"messages,omitempty"`
	Media              []ContextMedia        `json:"media,omitempty"`
	UpstreamCalls      []ContextUpstreamCall `json:"upstream_calls,omitempty"`
	RawRequestJSON     string                `json:"raw_request_json,omitempty"`
	RawResponseText    string                `json:"raw_response_text,omitempty"`
	Truncated          bool                  `json:"truncated,omitempty"`
}

// ContextMessage represents one extracted prompt/context turn or form field.
type ContextMessage struct {
	Role      string   `json:"role"`
	Label     string   `json:"label,omitempty"`
	Text      string   `json:"text,omitempty"`
	MediaIDs  []string `json:"media_ids,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
}

// ContextMedia represents an image or binary attachment extracted from a
// request or response body.
type ContextMedia struct {
	ID        string `json:"id"`
	Role      string `json:"role"` // "request" | "response"
	Name      string `json:"name"`
	MimeType  string `json:"mime_type"`
	SizeBytes int    `json:"size_bytes"`
	DataURI   string `json:"data_uri,omitempty"`
	Omitted   string `json:"omitted,omitempty"`
}

// ContextUpstreamCall summarizes one upstream attempt and its reconstructed
// response or error body.
type ContextUpstreamCall struct {
	Attempt         int    `json:"attempt"`
	AccountID       int64  `json:"account_id,omitempty"`
	AccountName     string `json:"account_name,omitempty"`
	AccountPlatform string `json:"account_platform,omitempty"`
	UpstreamModel   string `json:"upstream_model,omitempty"`
	Method          string `json:"method"`
	URL             string `json:"url"`
	Status          int    `json:"status,omitempty"`
	DurationMs      int64  `json:"duration_ms"`
	Error           string `json:"error,omitempty"`
	ResponseText    string `json:"response_text,omitempty"`
}

// LookupContextResult holds both the UI-trimmed ContextView and, when a record
// was matched, the untruncated SavedContextRecord (with deduped base64 blobs
// already restored) for lossless full-bundle ZIP downloads.
type LookupContextResult struct {
	View *ContextView
	Raw  *SavedContextRecord
}

// LookupContext searches the exact hourly traffic-audit files matching
// query.CreatedAt inside auditDir (falling back to CurrentStatus().AuditDir if
// auditDir is empty) and builds a structured ContextView for the matched record.
func LookupContext(ctx context.Context, auditDir string, query LookupQuery) (*ContextView, error) {
	res, err := LookupContextWithRecord(ctx, auditDir, query)
	if err != nil {
		return nil, err
	}
	return res.View, nil
}

// LookupContextWithRecord performs the same lookup as LookupContext and also
// returns the untruncated restored Record so callers can persist it alongside
// the UI preview snapshot.
func LookupContextWithRecord(ctx context.Context, auditDir string, query LookupQuery) (*LookupContextResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	auditDir, ok := ResolveAuditDir(auditDir)
	if !ok {
		return &LookupContextResult{
			View: &ContextView{
				Available:   false,
				Found:       false,
				StatusState: ContextStatusNotFound,
				Message:     "traffic audit directory is not configured on this node",
			},
		}, nil
	}

	if query.CreatedAt.IsZero() {
		return &LookupContextResult{
			View: &ContextView{
				Available:   true,
				AuditDir:    auditDir,
				Found:       false,
				StatusState: ContextStatusNotFound,
				Message:     "missing event timestamp for hourly lookup",
			},
		}, nil
	}

	candidates := findCandidateHourFiles(auditDir, query.CreatedAt)
	if len(candidates) == 0 {
		return &LookupContextResult{
			View: &ContextView{
				Available:   true,
				AuditDir:    auditDir,
				Found:       false,
				StatusState: ContextStatusNotFound,
				Message:     "no local traffic audit file found for this hour (may not be enabled at that time or already archived to S3)",
			},
		}, nil
	}

	exactIDs := collectLookupExactIDs(query)
	snippets := collectLookupSnippets(query)
	errorKeywords := collectLookupErrorKeywords(query.ErrorDetail)

	type candidateHit struct {
		path      string
		lineNo    int
		rec       Record
		matchedBy string
		score     int
		delta     time.Duration
	}

	// Pass 1: fast byte-level exact ID scan (zero JSON unmarshalling for non-matching lines).
	if len(exactIDs) > 0 {
		exactNeedles := make([][]byte, len(exactIDs))
		for i, id := range exactIDs {
			exactNeedles[i] = []byte(id.value)
		}
		for _, path := range candidates {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			var exactHit *candidateHit
			err := scanAuditFileLines(ctx, path, func(lineNo int, line []byte) (bool, error) {
				for i, id := range exactIDs {
					if bytes.Contains(line, exactNeedles[i]) {
						var rec Record
						if json.Unmarshal(line, &rec) == nil && recordMatchesExactID(&rec, id.value) {
							exactHit = &candidateHit{
								path:      path,
								lineNo:    lineNo,
								rec:       rec,
								matchedBy: id.kind,
							}
							return false, nil
						}
					}
				}
				return true, nil
			})
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return nil, err
				}
				continue
			}
			if exactHit != nil {
				return buildLookupResult(ctx, auditDir, exactHit.path, exactHit.lineNo, exactHit.matchedBy, &exactHit.rec)
			}
		}
	}

	// Pass 2: fuzzy fallback within the same hour (for historical records without request_id).
	var bestFuzzy *candidateHit
	for _, path := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		err := scanAuditFileLines(ctx, path, func(lineNo int, line []byte) (bool, error) {
			if !lineMatchesFuzzyPrefilter(line, query, errorKeywords, snippets) {
				return true, nil
			}
			var rec Record
			if err := json.Unmarshal(line, &rec); err != nil {
				return true, nil
			}
			score, delta, ok := scoreFuzzyMatch(&rec, query, errorKeywords, snippets)
			if !ok {
				return true, nil
			}
			if bestFuzzy == nil || score > bestFuzzy.score || (score == bestFuzzy.score && delta < bestFuzzy.delta) {
				hit := candidateHit{
					path:      path,
					lineNo:    lineNo,
					rec:       rec,
					matchedBy: "fuzzy",
					score:     score,
					delta:     delta,
				}
				bestFuzzy = &hit
			}
			return true, nil
		})
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			continue
		}
	}

	if bestFuzzy != nil {
		return buildLookupResult(ctx, auditDir, bestFuzzy.path, bestFuzzy.lineNo, bestFuzzy.matchedBy, &bestFuzzy.rec)
	}

	return &LookupContextResult{
		View: &ContextView{
			Available:   true,
			AuditDir:    auditDir,
			Found:       false,
			StatusState: ContextStatusNotFound,
			Message:     "no matching record found in local hourly traffic audit files",
		},
	}, nil
}

type lookupExactID struct {
	kind  string
	value string
}

func collectLookupExactIDs(query LookupQuery) []lookupExactID {
	var out []lookupExactID
	seen := make(map[string]struct{})
	add := func(kind, val string) {
		val = strings.TrimSpace(val)
		if len(val) < 6 {
			return
		}
		if _, dup := seen[val]; dup {
			return
		}
		seen[val] = struct{}{}
		out = append(out, lookupExactID{kind: kind, value: val})
	}
	if query.RequestID != "" {
		add("request_id", query.RequestID)
	}
	if query.ErrorDetail != "" {
		for _, m := range lookupUpstreamReqRe.FindAllStringSubmatch(query.ErrorDetail, -1) {
			if m[1] != "" {
				add("upstream_request_id", m[1])
			}
			if m[2] != "" {
				add("upstream_request_id", m[2])
			}
		}
	}
	return out
}

func collectLookupErrorKeywords(errDetail string) []string {
	lower := strings.ToLower(errDetail)
	var keywords []string
	for _, kw := range []string{"cyber_policy", "moderation_blocked", "safety_violations", "claude_safeguard", "content_policy_violation"} {
		if strings.Contains(lower, kw) {
			keywords = append(keywords, kw)
		}
	}
	return keywords
}

func collectLookupSnippets(query LookupQuery) []string {
	var out []string
	for _, line := range strings.Split(query.InputExcerpt, "\n") {
		line = strings.TrimSpace(line)
		if len(line) < minDistinctSnippetLen || strings.HasPrefix(line, "[Tool Output]") {
			continue
		}
		// Avoid quotes and backslashes so raw JSON byte matching works reliably.
		if strings.ContainsAny(line, "\"\\\r\t") {
			for _, seg := range strings.FieldsFunc(line, func(r rune) bool {
				return r == '"' || r == '\\' || r == '\r' || r == '\t'
			}) {
				seg = strings.TrimSpace(seg)
				if len(seg) >= minDistinctSnippetLen {
					if len(seg) > 64 {
						seg = trimUTF8Bytes(seg, 64)
					}
					out = append(out, seg)
					break
				}
			}
		} else {
			if len(line) > 64 {
				line = trimUTF8Bytes(line, 64)
			}
			out = append(out, line)
		}
		if len(out) >= 3 {
			break
		}
	}
	return out
}

func trimUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	// Step back until valid UTF-8 boundary.
	for maxBytes > 0 && (s[maxBytes]&0xc0) == 0x80 {
		maxBytes--
	}
	return s[:maxBytes]
}

func findCandidateHourFiles(auditDir string, createdAt time.Time) []string {
	localT := createdAt.In(time.Local)
	hourOrder := []string{localT.Format(hourLayout)}
	addHour := func(h string) {
		if !slices.Contains(hourOrder, h) {
			hourOrder = append(hourOrder, h)
		}
	}
	if localT.Minute() <= 2 {
		addHour(localT.Add(-time.Hour).Format(hourLayout))
	} else if localT.Minute() >= 58 {
		addHour(localT.Add(time.Hour).Format(hourLayout))
	}
	utcT := createdAt.UTC()
	addHour(utcT.Format(hourLayout))
	if utcT.Minute() <= 2 {
		addHour(utcT.Add(-time.Hour).Format(hourLayout))
	} else if utcT.Minute() >= 58 {
		addHour(utcT.Add(time.Hour).Format(hourLayout))
	}

	entries, err := os.ReadDir(auditDir)
	if err != nil {
		return nil
	}

	rank := make(map[string]int, len(hourOrder))
	for i, h := range hourOrder {
		rank[h] = i
	}

	type fileCand struct {
		path string
		rank int
		part int
		name string
	}
	var matched []fileCand
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		af, ok := parseFileName(name)
		if !ok || af.ext == compressingExt {
			continue
		}
		r, wanted := rank[af.hour]
		if !wanted {
			continue
		}
		matched = append(matched, fileCand{
			path: filepath.Join(auditDir, name),
			rank: r,
			part: af.part,
			name: name,
		})
	}
	sort.Slice(matched, func(i, j int) bool {
		if matched[i].rank != matched[j].rank {
			return matched[i].rank < matched[j].rank
		}
		if matched[i].part != matched[j].part {
			return matched[i].part < matched[j].part
		}
		return matched[i].name < matched[j].name
	})

	paths := make([]string, len(matched))
	for i, m := range matched {
		paths[i] = m.path
	}
	return paths
}

func scanAuditFileLines(ctx context.Context, path string, fn func(lineNo int, line []byte) (bool, error)) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	var reader io.Reader = file
	switch {
	case strings.HasSuffix(path, zstdExt):
		zr, err := zstd.NewReader(file)
		if err != nil {
			return err
		}
		defer zr.Close()
		reader = zr
	case strings.HasSuffix(path, legacyGzipExt):
		gr, err := gzip.NewReader(file)
		if err != nil {
			return err
		}
		defer func() { _ = gr.Close() }()
		reader = gr
	}

	br := bufio.NewReaderSize(reader, 256*1024)
	for lineNo := 1; ; lineNo++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, readErr := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			keepGoing, cbErr := fn(lineNo, trimmed)
			if cbErr != nil {
				return cbErr
			}
			if !keepGoing {
				return nil
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func recordMatchesExactID(rec *Record, id string) bool {
	if rec.RequestID == id || rec.ClientRequestID == id {
		return true
	}
	if slices.Contains(rec.UpstreamRequestIDs, id) {
		return true
	}
	for k, v := range rec.ClientResponse.Headers {
		if strings.EqualFold(k, "X-Request-Id") && strings.TrimSpace(v) == id {
			return true
		}
	}
	for _, call := range rec.UpstreamCalls {
		for _, v := range call.ResponseHeaders {
			if strings.Contains(v, id) {
				return true
			}
		}
		if call.ResponseBody != nil && strings.Contains(call.ResponseBody.Text, id) {
			return true
		}
	}
	return false
}

func lineMatchesFuzzyPrefilter(line []byte, query LookupQuery, errorKeywords, snippets []string) bool {
	if email := strings.TrimSpace(query.UserEmail); email != "" {
		if !bytes.Contains(line, []byte(email)) {
			return false
		}
	}
	if ep := endpointCoreSuffix(query.Endpoint); ep != "" {
		if !bytes.Contains(line, []byte(ep)) {
			return false
		}
	}
	if len(errorKeywords) > 0 || len(snippets) > 0 {
		for _, kw := range errorKeywords {
			if bytes.Contains(line, []byte(kw)) {
				return true
			}
		}
		for _, sn := range snippets {
			if bytes.Contains(line, []byte(sn)) {
				return true
			}
		}
		// Allow email+endpoint+time tight matches when excerpt was redacted or multipart.
		return strings.TrimSpace(query.UserEmail) != ""
	}
	return true
}

func endpointCoreSuffix(endpoint string) string {
	ep := strings.TrimSpace(endpoint)
	if idx := strings.IndexByte(ep, '?'); idx >= 0 {
		ep = ep[:idx]
	}
	ep = strings.TrimPrefix(ep, "/v1")
	ep = strings.TrimPrefix(ep, "/openai")
	return ep
}

func scoreFuzzyMatch(rec *Record, query LookupQuery, errorKeywords, snippets []string) (int, time.Duration, bool) {
	recTime, err := time.Parse(time.RFC3339Nano, rec.Time)
	if err != nil {
		return 0, 0, false
	}
	delta := recTime.Sub(query.CreatedAt)
	if delta < 0 {
		delta = -delta
	}
	if delta > fuzzyMatchWindow {
		return 0, 0, false
	}
	if email := strings.TrimSpace(query.UserEmail); email != "" && rec.UserEmail != "" && !strings.EqualFold(email, rec.UserEmail) {
		return 0, 0, false
	}
	if ep := endpointCoreSuffix(query.Endpoint); ep != "" {
		recPath := endpointCoreSuffix(rec.Path)
		if !strings.HasSuffix(recPath, ep) && !strings.HasSuffix(ep, recPath) {
			return 0, 0, false
		}
	}

	score := 0
	var combinedReq, combinedResp strings.Builder
	if rec.ClientRequest.Body != nil {
		_, _ = combinedReq.WriteString(rec.ClientRequest.Body.Text)
	}
	if rec.ClientResponse.Body != nil {
		_, _ = combinedResp.WriteString(rec.ClientResponse.Body.Text)
	}
	for _, call := range rec.UpstreamCalls {
		if call.RequestBody != nil {
			_, _ = combinedReq.WriteString(call.RequestBody.Text)
		}
		if call.ResponseBody != nil {
			_, _ = combinedResp.WriteString(call.ResponseBody.Text)
		}
	}
	reqAll := combinedReq.String()
	respAll := combinedResp.String()

	for _, kw := range errorKeywords {
		if strings.Contains(respAll, kw) {
			score += 100
			break
		}
	}
	for _, sn := range snippets {
		if strings.Contains(reqAll, sn) {
			score += 60
			break
		}
	}
	if query.Model != "" && strings.EqualFold(strings.TrimSpace(query.Model), strings.TrimSpace(rec.Model)) {
		score += 20
	}

	if score >= 60 {
		return score, delta, true
	}
	// Without a content/error hit, only match if very close in time with matching user & endpoint.
	if delta <= fuzzyOnlyTightWindow && query.UserEmail != "" && query.Endpoint != "" {
		return score + 10, delta, true
	}
	return 0, 0, false
}

// ---------------------------------------------------------------------------
// Dedup base64 restoration + structured context extraction
// ---------------------------------------------------------------------------

func buildLookupResult(ctx context.Context, auditDir, filePath string, lineNo int, matchedBy string, rec *Record) (*LookupContextResult, error) {
	needHashes := collectNeededDedupHashes(rec)
	if len(needHashes) > 0 {
		blobs, err := collectDedupBlobsFromFile(ctx, filePath, lineNo, needHashes)
		if err != nil {
			return nil, err
		}
		restoreRecordDedupBlobs(rec, blobs)
	}

	sourceBase := filepath.Base(filePath)
	view, _ := extractContextFromRecord(auditDir, sourceBase, lineNo, matchedBy, rec, false)
	view.StatusState = ContextStatusReady
	raw := &SavedContextRecord{
		MatchedBy:  matchedBy,
		SourceFile: sourceBase,
		LineNumber: lineNo,
		Record:     *rec,
	}
	return &LookupContextResult{View: view, Raw: raw}, nil
}

func extractContextFromRecord(auditDir, sourceFile string, lineNo int, matchedBy string, rec *Record, unlimited bool) (*ContextView, map[string][]byte) {
	view := &ContextView{
		Found:              true,
		Available:          true,
		StatusState:        ContextStatusReady,
		AuditDir:           auditDir,
		MatchedBy:          matchedBy,
		SourceFile:         sourceFile,
		LineNumber:         lineNo,
		Node:               rec.Node,
		Time:               rec.Time,
		StartTime:          rec.StartTime,
		DurationMs:         rec.DurationMs,
		RequestID:          rec.RequestID,
		ClientRequestID:    rec.ClientRequestID,
		UpstreamRequestIDs: rec.UpstreamRequestIDs,
		UserEmail:          rec.UserEmail,
		Username:           rec.Username,
		APIKeyName:         rec.APIKeyName,
		APIKeyMasked:       rec.APIKeyMasked,
		GroupName:          rec.GroupName,
		Platform:           rec.Platform,
		ClientIP:           rec.ClientIP,
		Method:             rec.Method,
		Path:               rec.Path,
		Model:              rec.Model,
		Status:             rec.Status,
	}

	extractor := &contextExtractor{
		view:      view,
		unlimited: unlimited,
	}
	if unlimited {
		extractor.rawMedia = make(map[string][]byte)
	}

	// Pick the primary request body: prefer last upstream call with a request body,
	// else fall back to client_request.body (for pre-upstream rejections).
	var reqHeaders map[string]string
	var reqBody *Body
	for i := len(rec.UpstreamCalls) - 1; i >= 0; i-- {
		if b := rec.UpstreamCalls[i].RequestBody; b != nil && b.Text != "" {
			reqHeaders = rec.UpstreamCalls[i].RequestHeaders
			reqBody = b
			break
		}
	}
	if reqBody == nil && rec.ClientRequest.Body != nil && rec.ClientRequest.Body.Text != "" {
		reqHeaders = rec.ClientRequest.Headers
		reqBody = rec.ClientRequest.Body
	}
	if reqBody != nil {
		extractor.extractRequest(reqHeaders, reqBody)
	}

	// Extract upstream calls and responses.
	var lastRespRaw string
	for _, call := range rec.UpstreamCalls {
		uc := ContextUpstreamCall{
			Attempt:         call.Attempt,
			AccountID:       call.AccountID,
			AccountName:     call.AccountName,
			AccountPlatform: call.AccountPlatform,
			UpstreamModel:   call.UpstreamModel,
			Method:          call.Method,
			URL:             call.URL,
			Status:          call.Status,
			DurationMs:      call.DurationMs,
			Error:           call.Error,
		}
		if call.ResponseBody != nil && call.ResponseBody.Text != "" {
			respClean, respSummary := extractor.extractResponse(call.ResponseHeaders, call.ResponseBody)
			uc.ResponseText = respSummary
			lastRespRaw = respClean
		}
		view.UpstreamCalls = append(view.UpstreamCalls, uc)
	}

	if lastRespRaw == "" && rec.ClientResponse.Body != nil && rec.ClientResponse.Body.Text != "" {
		respClean, _ := extractor.extractResponse(rec.ClientResponse.Headers, rec.ClientResponse.Body)
		lastRespRaw = respClean
	}
	if lastRespRaw != "" {
		if unlimited {
			view.RawResponseText = lastRespRaw
		} else {
			rawTrimmed, cut := trimRunesFlag(lastRespRaw, maxRawResponseRunes)
			view.RawResponseText = rawTrimmed
			if cut {
				view.Truncated = true
			}
		}
	}

	return view, extractor.rawMedia
}

func collectNeededDedupHashes(rec *Record) map[string]struct{} {
	need := make(map[string]struct{})
	scanBody := func(b *Body) {
		if b == nil {
			return
		}
		if b.Omitted != "" {
			for _, m := range lookupDedupRefRe.FindAllStringSubmatch(b.Omitted, -1) {
				need[m[1]] = struct{}{}
			}
		}
		if b.Text != "" && strings.Contains(b.Text, "dedup base64:") {
			for _, m := range lookupDedupRefRe.FindAllStringSubmatch(b.Text, -1) {
				need[m[1]] = struct{}{}
			}
		}
	}
	scanBody(rec.ClientRequest.Body)
	scanBody(rec.ClientResponse.Body)
	for i := range rec.UpstreamCalls {
		scanBody(rec.UpstreamCalls[i].RequestBody)
		scanBody(rec.UpstreamCalls[i].ResponseBody)
	}
	return need
}

func collectDedupBlobsFromFile(ctx context.Context, path string, maxLineNo int, need map[string]struct{}) (map[string]string, error) {
	remaining := make(map[string]struct{}, len(need))
	for h := range need {
		remaining[h] = struct{}{}
	}
	found := make(map[string]string, len(need))

	checkText := func(b *Body) {
		if b == nil || b.Text == "" {
			return
		}
		if b.Encoding == "base64" {
			sum := fmt.Sprintf("%x", sha256.Sum256([]byte(b.Text)))
			if _, ok := remaining[sum]; ok {
				found[sum] = b.Text
				delete(remaining, sum)
			}
			return
		}
		for _, m := range lookupB64ScanRe.FindAllString(b.Text, -1) {
			if len(m) < minDataURIBase64Len {
				continue
			}
			sum := fmt.Sprintf("%x", sha256.Sum256([]byte(m)))
			if _, ok := remaining[sum]; ok {
				found[sum] = m
				delete(remaining, sum)
				if len(remaining) == 0 {
					return
				}
			}
		}
	}

	err := scanAuditFileLines(ctx, path, func(lineNo int, line []byte) (bool, error) {
		if lineNo > maxLineNo || len(remaining) == 0 {
			return false, nil
		}
		var r Record
		if json.Unmarshal(line, &r) != nil {
			return true, nil
		}
		checkText(r.ClientRequest.Body)
		checkText(r.ClientResponse.Body)
		for i := range r.UpstreamCalls {
			checkText(r.UpstreamCalls[i].RequestBody)
			checkText(r.UpstreamCalls[i].ResponseBody)
		}
		return len(remaining) > 0, nil
	})
	return found, err
}

func restoreRecordDedupBlobs(rec *Record, blobs map[string]string) {
	if len(blobs) == 0 {
		return
	}
	restoreBody := func(b *Body) {
		if b == nil {
			return
		}
		if b.Encoding == "base64" && b.Text == "" && b.Omitted != "" {
			if m := lookupDedupRefRe.FindStringSubmatch(b.Omitted); m != nil {
				if orig, ok := blobs[m[1]]; ok {
					b.Text = orig
					b.Omitted = ""
				}
			}
			return
		}
		if b.Text != "" && strings.Contains(b.Text, "dedup base64:") {
			b.Text = lookupDedupRefRe.ReplaceAllStringFunc(b.Text, func(match string) string {
				m := lookupDedupRefRe.FindStringSubmatch(match)
				if m != nil {
					if orig, ok := blobs[m[1]]; ok {
						return orig
					}
				}
				return match
			})
		}
	}
	restoreBody(rec.ClientRequest.Body)
	restoreBody(rec.ClientResponse.Body)
	for i := range rec.UpstreamCalls {
		restoreBody(rec.UpstreamCalls[i].RequestBody)
		restoreBody(rec.UpstreamCalls[i].ResponseBody)
	}
}

type contextExtractor struct {
	view          *ContextView
	unlimited     bool
	totalRunes    int
	previewCount  int
	mediaByDigest map[string]string
	rawMedia      map[string][]byte
}

func (e *contextExtractor) addMessage(role, label, text string, mediaIDs []string) {
	text = strings.TrimSpace(text)
	if text == "" && len(mediaIDs) == 0 {
		return
	}
	truncated := false
	if !e.unlimited {
		if len(e.view.Messages) >= maxContextMessages {
			e.view.Truncated = true
			return
		}
		if text != "" {
			var cut bool
			text, cut = trimRunesFlag(text, maxMessageTextRunes)
			if cut {
				truncated = true
				e.view.Truncated = true
			}
			remaining := maxTotalMessageRunes - e.totalRunes
			if remaining <= 0 {
				e.view.Truncated = true
				return
			}
			if runeLen := len([]rune(text)); runeLen > remaining {
				text, _ = trimRunesFlag(text, remaining)
				truncated = true
				e.view.Truncated = true
			}
			e.totalRunes += len([]rune(text))
		}
	}
	e.view.Messages = append(e.view.Messages, ContextMessage{
		Role:      role,
		Label:     label,
		Text:      text,
		MediaIDs:  mediaIDs,
		Truncated: truncated,
	})
}

func (e *contextExtractor) addMedia(role, name, hintMime string, raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	mimeType := sniffMediaMime(raw, hintMime)
	if mimeType == "" {
		return ""
	}
	digestKey := fmt.Sprintf("%s:%x", role, sha256.Sum256(raw))
	if e.mediaByDigest != nil {
		if existing, ok := e.mediaByDigest[digestKey]; ok {
			return existing
		}
	} else {
		e.mediaByDigest = make(map[string]string)
	}

	id := fmt.Sprintf("media-%d", len(e.view.Media)+1)
	item := ContextMedia{
		ID:        id,
		Role:      role,
		Name:      name,
		MimeType:  mimeType,
		SizeBytes: len(raw),
	}
	if e.unlimited {
		if e.rawMedia == nil {
			e.rawMedia = make(map[string][]byte)
		}
		e.rawMedia[id] = slices.Clone(raw)
	} else if strings.HasPrefix(mimeType, "image/") {
		switch {
		case len(raw) > maxMediaPreviewBytes:
			item.Omitted = fmt.Sprintf("image exceeds %d MiB preview limit", maxMediaPreviewBytes>>20)
		case e.previewCount >= maxMediaPreviewCount:
			item.Omitted = fmt.Sprintf("exceeded max %d inline image previews", maxMediaPreviewCount)
		default:
			item.DataURI = "data:" + mimeType + ";base64," + base64.StdEncoding.EncodeToString(raw)
			e.previewCount++
		}
	} else {
		item.Omitted = "non-image binary attachment"
	}

	e.view.Media = append(e.view.Media, item)
	e.mediaByDigest[digestKey] = id
	return id
}

func (e *contextExtractor) extractRequest(headers map[string]string, body *Body) {
	ct := headerValueFold(headers, "Content-Type")
	if strings.Contains(strings.ToLower(ct), "multipart/form-data") {
		e.extractMultipartRequest(ct, body)
		return
	}
	if body.Encoding == "base64" {
		if raw, err := base64.StdEncoding.DecodeString(body.Text); err == nil {
			if id := e.addMedia("request", "request_body", ct, raw); id != "" {
				e.addMessage("request", "binary", "", []string{id})
				e.view.RawRequestJSON = fmt.Sprintf(`{"binary_media": %q, "size_bytes": %d}`, id, len(raw))
				return
			}
		}
		e.view.RawRequestJSON = fmt.Sprintf(`{"encoding":"base64","size":%d}`, body.Size)
		return
	}

	var parsed any
	if err := json.Unmarshal([]byte(body.Text), &parsed); err != nil {
		if e.unlimited {
			e.view.RawRequestJSON = body.Text
		} else {
			raw, cut := trimRunesFlag(body.Text, maxRawRequestRunes)
			e.view.RawRequestJSON = raw
			if cut {
				e.view.Truncated = true
			}
		}
		return
	}

	sanitized := e.sanitizeJSONMedia(parsed, "request", "image")
	if root, ok := sanitized.(map[string]any); ok {
		e.extractStructuredRequestMessages(root)
	}
	if pretty, err := json.MarshalIndent(sanitized, "", "  "); err == nil {
		if e.unlimited {
			e.view.RawRequestJSON = string(pretty)
		} else {
			raw, cut := trimRunesFlag(string(pretty), maxRawRequestRunes)
			e.view.RawRequestJSON = raw
			if cut {
				e.view.Truncated = true
			}
		}
	}
}

func (e *contextExtractor) extractMultipartRequest(contentType string, body *Body) {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil || params["boundary"] == "" {
		return
	}
	var raw []byte
	if body.Encoding == "base64" {
		raw, err = base64.StdEncoding.DecodeString(body.Text)
		if err != nil {
			return
		}
	} else {
		raw = []byte(body.Text)
	}

	mr := multipart.NewReader(bytes.NewReader(raw), params["boundary"])
	summaryObj := make(map[string]any)
	for partIdx := 1; ; partIdx++ {
		part, nextErr := mr.NextPart()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			break
		}
		payload, readErr := io.ReadAll(io.LimitReader(part, 32<<20))
		_ = part.Close()
		if readErr != nil {
			continue
		}
		name := part.FormName()
		if name == "" {
			name = fmt.Sprintf("part_%d", partIdx)
		}
		fname := part.FileName()
		partCT := part.Header.Get("Content-Type")
		sniffed := sniffMediaMime(payload, partCT)
		if sniffed != "" || fname != "" || strings.Contains(strings.ToLower(name), "image") || strings.Contains(strings.ToLower(name), "mask") {
			displayName := name
			if fname != "" {
				displayName = fmt.Sprintf("%s (%s)", name, fname)
			}
			id := e.addMedia("request", displayName, partCT, payload)
			if id != "" {
				e.addMessage("form", displayName, "", []string{id})
				appendFormSummary(summaryObj, name, fmt.Sprintf("[media: %s (%d bytes)]", id, len(payload)))
			}
		} else {
			val := string(payload)
			e.addMessage("form", name, val, nil)
			appendFormSummary(summaryObj, name, val)
		}
	}
	if pretty, err := json.MarshalIndent(summaryObj, "", "  "); err == nil {
		rawJSON, cut := trimRunesFlag(string(pretty), maxRawRequestRunes)
		e.view.RawRequestJSON = rawJSON
		if cut {
			e.view.Truncated = true
		}
	}
}

func appendFormSummary(m map[string]any, key string, val any) {
	if existing, ok := m[key]; ok {
		if arr, isArr := existing.([]any); isArr {
			m[key] = append(arr, val)
		} else {
			m[key] = []any{existing, val}
		}
		return
	}
	m[key] = val
}

func (e *contextExtractor) sanitizeJSONMedia(val any, role, keyHint string) any {
	switch v := val.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		// Check explicit Anthropic/Gemini inline base64 objects for accurate mime hint.
		hintMime := ""
		if mt, ok := v["media_type"].(string); ok {
			hintMime = mt
		} else if mt, ok := v["mimeType"].(string); ok {
			hintMime = mt
		} else if mt, ok := v["mime_type"].(string); ok {
			hintMime = mt
		}
		for k, child := range v {
			if (k == "data" || k == "b64_json") && hintMime != "" {
				if s, isStr := child.(string); isStr && len(s) >= 256 {
					if raw, ok := decodeBase64Flexible(s); ok {
						if id := e.addMedia(role, k, hintMime, raw); id != "" {
							out[k] = fmt.Sprintf("[media:%s (%d bytes, %s)]", id, len(raw), sniffMediaMime(raw, hintMime))
							continue
						}
					}
				}
			}
			out[k] = e.sanitizeJSONMedia(child, role, k)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = e.sanitizeJSONMedia(item, role, keyHint)
		}
		return out
	case string:
		if strings.Contains(v, "data:") && strings.Contains(v, ";base64,") {
			return lookupDataURIRe.ReplaceAllStringFunc(v, func(match string) string {
				m := lookupDataURIRe.FindStringSubmatch(match)
				if m == nil {
					return match
				}
				raw, ok := decodeBase64Flexible(m[2])
				if !ok {
					return match
				}
				id := e.addMedia(role, keyHint, m[1], raw)
				if id == "" {
					return match
				}
				return fmt.Sprintf("[media:%s (%d bytes, %s)]", id, len(raw), m[1])
			})
		}
		if len(v) >= 256 && isLikelyMediaBase64String(v) {
			if raw, ok := decodeBase64Flexible(v); ok {
				if mimeType := sniffMediaMime(raw, ""); mimeType != "" {
					if id := e.addMedia(role, keyHint, mimeType, raw); id != "" {
						return fmt.Sprintf("[media:%s (%d bytes, %s)]", id, len(raw), mimeType)
					}
				}
			}
		}
		return v
	default:
		return val
	}
}

func (e *contextExtractor) extractStructuredRequestMessages(root map[string]any) {
	if prompt, ok := root["prompt"].(string); ok && strings.TrimSpace(prompt) != "" {
		e.addMessage("prompt", "prompt", prompt, nil)
	}
	if instr, ok := root["instructions"].(string); ok && strings.TrimSpace(instr) != "" {
		e.addMessage("instructions", "instructions", instr, nil)
	}
	if sys, exists := root["system"]; exists {
		text, mediaIDs := extractContentParts(sys)
		e.addMessage("system", "system", text, mediaIDs)
	}
	if sysInstr, ok := root["systemInstruction"].(map[string]any); ok {
		text, mediaIDs := extractContentParts(sysInstr["parts"])
		e.addMessage("system", "systemInstruction", text, mediaIDs)
	}

	// OpenAI /chat/completions & Anthropic /v1/messages
	if msgs, ok := root["messages"].([]any); ok {
		for _, item := range msgs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			role, _ := m["role"].(string)
			if role == "" {
				role = "message"
			}
			text, mediaIDs := extractContentParts(m["content"])
			if tc, hasTC := m["tool_calls"]; hasTC && tc != nil {
				if rawTC, err := json.MarshalIndent(tc, "", "  "); err == nil {
					if text != "" {
						text += "\n"
					}
					text += "[tool_calls]\n" + string(rawTC)
				}
			}
			e.addMessage(role, "", text, mediaIDs)
		}
	}

	// OpenAI /responses input
	switch inp := root["input"].(type) {
	case string:
		e.addMessage("user", "input", inp, nil)
	case []any:
		for _, item := range inp {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			itype, _ := m["type"].(string)
			role, _ := m["role"].(string)
			switch itype {
			case "reasoning":
				text, _ := extractContentParts(m["summary"])
				if text != "" {
					e.addMessage("reasoning", "summary", text, nil)
				}
			case "function_call":
				name, _ := m["name"].(string)
				args, _ := m["arguments"].(string)
				e.addMessage("tool_call", name, args, nil)
			case "function_call_output":
				callID, _ := m["call_id"].(string)
				outText, mediaIDs := extractContentParts(m["output"])
				e.addMessage("tool_output", callID, outText, mediaIDs)
			default:
				if role == "" {
					role = itype
				}
				if role == "" {
					role = "input"
				}
				text, mediaIDs := extractContentParts(m["content"])
				e.addMessage(role, "", text, mediaIDs)
			}
		}
	}

	// Gemini contents
	if contents, ok := root["contents"].([]any); ok {
		for _, item := range contents {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			role, _ := m["role"].(string)
			if role == "" {
				role = "user"
			}
			text, mediaIDs := extractContentParts(m["parts"])
			e.addMessage(role, "", text, mediaIDs)
		}
	}
}

var mediaMarkerRe = regexp.MustCompile(`\[media:(media-\d+)\b`)

func extractContentParts(val any) (string, []string) {
	var parts []string
	var mediaIDs []string
	addMediaIDs := func(s string) {
		for _, m := range mediaMarkerRe.FindAllStringSubmatch(s, -1) {
			if !slices.Contains(mediaIDs, m[1]) {
				mediaIDs = append(mediaIDs, m[1])
			}
		}
	}

	switch v := val.(type) {
	case string:
		addMediaIDs(v)
		return v, mediaIDs
	case []any:
		for _, item := range v {
			switch elem := item.(type) {
			case string:
				addMediaIDs(elem)
				parts = append(parts, elem)
			case map[string]any:
				itype, _ := elem["type"].(string)
				if t, ok := elem["text"].(string); ok && t != "" {
					addMediaIDs(t)
					parts = append(parts, t)
					continue
				}
				if t, ok := elem["thinking"].(string); ok && t != "" {
					parts = append(parts, "[thinking]\n"+t)
					continue
				}
				switch itype {
				case "input_image", "image_url":
					if u, ok := elem["image_url"].(string); ok {
						addMediaIDs(u)
						parts = append(parts, "[image] "+u)
					} else if uObj, ok := elem["image_url"].(map[string]any); ok {
						if u, ok := uObj["url"].(string); ok {
							addMediaIDs(u)
							parts = append(parts, "[image] "+u)
						}
					}
				case "image", "document":
					if src, ok := elem["source"].(map[string]any); ok {
						if d, ok := src["data"].(string); ok {
							addMediaIDs(d)
							parts = append(parts, fmt.Sprintf("[%s] %s", itype, d))
						}
					}
				case "tool_use":
					name, _ := elem["name"].(string)
					rawIn, _ := json.Marshal(elem["input"])
					parts = append(parts, fmt.Sprintf("[tool_use %s] %s", name, string(rawIn)))
				case "tool_result":
					subText, subMedia := extractContentParts(elem["content"])
					for _, id := range subMedia {
						if !slices.Contains(mediaIDs, id) {
							mediaIDs = append(mediaIDs, id)
						}
					}
					if subText != "" {
						parts = append(parts, "[tool_result]\n"+subText)
					}
				default:
					if inline, ok := elem["inlineData"].(map[string]any); ok {
						if d, ok := inline["data"].(string); ok {
							addMediaIDs(d)
							parts = append(parts, "[inlineData] "+d)
						}
					}
				}
			}
		}
		return strings.Join(parts, "\n"), mediaIDs
	default:
		return "", nil
	}
}

func (e *contextExtractor) extractResponse(headers map[string]string, body *Body) (string, string) {
	if body.Encoding == "base64" {
		if raw, err := base64.StdEncoding.DecodeString(body.Text); err == nil {
			if id := e.addMedia("response", "response_body", headerValueFold(headers, "Content-Type"), raw); id != "" {
				msg := fmt.Sprintf("[media:%s (%d bytes)]", id, len(raw))
				return msg, msg
			}
		}
		return fmt.Sprintf("(binary base64 response, %d bytes)", body.Size), ""
	}

	var parsed any
	if err := json.Unmarshal([]byte(body.Text), &parsed); err == nil {
		sanitized := e.sanitizeJSONMedia(parsed, "response", "image")
		prettyBytes, _ := json.MarshalIndent(sanitized, "", "  ")
		pretty := string(prettyBytes)
		summary := summarizeResponseJSON(sanitized)
		if summary == "" {
			if e.unlimited {
				summary = pretty
			} else {
				summary, _ = trimRunesFlag(pretty, 8000)
			}
		}
		return pretty, summary
	}

	// SSE stream: reconstruct readable assistant output / error.
	summary := reconstructSSEResponse(body.Text, e.unlimited)
	if summary == "" {
		if e.unlimited {
			summary = body.Text
		} else {
			summary, _ = trimRunesFlag(body.Text, 8000)
		}
	}
	return body.Text, summary
}

func summarizeResponseJSON(parsed any) string {
	m, ok := parsed.(map[string]any)
	if !ok {
		return ""
	}
	if errVal, hasErr := m["error"]; hasErr {
		if raw, err := json.MarshalIndent(errVal, "", "  "); err == nil {
			return string(raw)
		}
	}
	if choices, ok := m["choices"].([]any); ok {
		var out []string
		for _, ch := range choices {
			if chMap, ok := ch.(map[string]any); ok {
				if msg, ok := chMap["message"].(map[string]any); ok {
					t, _ := extractContentParts(msg["content"])
					if t != "" {
						out = append(out, t)
					}
				}
			}
		}
		if len(out) > 0 {
			return strings.Join(out, "\n\n")
		}
	}
	if content, ok := m["content"].([]any); ok {
		t, _ := extractContentParts(content)
		if t != "" {
			return t
		}
	}
	if output, ok := m["output"].([]any); ok {
		var out []string
		for _, item := range output {
			if im, ok := item.(map[string]any); ok {
				t, _ := extractContentParts(im["content"])
				if t != "" {
					out = append(out, t)
				}
			}
		}
		if len(out) > 0 {
			return strings.Join(out, "\n\n")
		}
	}
	return ""
}

func reconstructSSEResponse(sse string, unlimited bool) string {
	var deltas strings.Builder
	var thinking strings.Builder
	var sseErrors []string
	for _, line := range strings.Split(sse, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(payload), &ev) != nil {
			continue
		}
		etype, _ := ev["type"].(string)
		switch etype {
		case "response.output_text.delta":
			if d, ok := ev["delta"].(string); ok {
				_, _ = deltas.WriteString(d)
			}
		case "response.reasoning_summary_text.delta":
			if d, ok := ev["delta"].(string); ok {
				_, _ = thinking.WriteString(d)
			}
		case "error", "response.failed":
			if raw, err := json.MarshalIndent(ev, "", "  "); err == nil {
				sseErrors = append(sseErrors, string(raw))
			}
		case "content_block_delta":
			if d, ok := ev["delta"].(map[string]any); ok {
				if t, ok := d["text"].(string); ok {
					_, _ = deltas.WriteString(t)
				}
				if t, ok := d["thinking"].(string); ok {
					_, _ = thinking.WriteString(t)
				}
			}
		default:
			if choices, ok := ev["choices"].([]any); ok {
				for _, ch := range choices {
					if cm, ok := ch.(map[string]any); ok {
						if d, ok := cm["delta"].(map[string]any); ok {
							if t, ok := d["content"].(string); ok {
								_, _ = deltas.WriteString(t)
							}
							if t, ok := d["reasoning_content"].(string); ok {
								_, _ = thinking.WriteString(t)
							}
						}
					}
				}
			}
		}
	}
	var sections []string
	if thinking.Len() > 0 {
		sections = append(sections, "[Reasoning]\n"+thinking.String())
	}
	if deltas.Len() > 0 {
		sections = append(sections, "[Assistant Output]\n"+deltas.String())
	}
	if len(sseErrors) > 0 {
		sections = append(sections, "[SSE Error]\n"+strings.Join(sseErrors, "\n"))
	}
	out := strings.Join(sections, "\n\n")
	if !unlimited {
		out, _ = trimRunesFlag(out, 16000)
	}
	return out
}

func headerValueFold(headers map[string]string, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func sniffMediaMime(data []byte, hint string) string {
	switch {
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return "image/png"
	case len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff:
		return "image/jpeg"
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		return "image/webp"
	case len(data) >= 6 && (string(data[:6]) == "GIF87a" || string(data[:6]) == "GIF89a"):
		return "image/gif"
	case len(data) >= 5 && string(data[:5]) == "%PDF-":
		return "application/pdf"
	}
	hint = strings.ToLower(strings.TrimSpace(hint))
	if idx := strings.IndexByte(hint, ';'); idx >= 0 {
		hint = strings.TrimSpace(hint[:idx])
	}
	if strings.HasPrefix(hint, "image/") || hint == "application/pdf" {
		return hint
	}
	return ""
}

func isLikelyMediaBase64String(s string) bool {
	if len(s) < 256 || len(s)%4 == 1 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !base64CharTable[c] && c != '=' {
			return false
		}
	}
	return true
}

func decodeBase64Flexible(s string) ([]byte, bool) {
	s = strings.ReplaceAll(s, `\/`, `/`)
	if rem := len(s) % 4; rem != 0 {
		s += strings.Repeat("=", 4-rem)
	}
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil {
		return raw, true
	}
	if raw, err := base64.URLEncoding.DecodeString(s); err == nil {
		return raw, true
	}
	return nil, false
}

func trimRunesFlag(s string, maxRunes int) (string, bool) {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s, false
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i] + "\n... [truncated]", true
		}
		count++
	}
	return s, false
}
