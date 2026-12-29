package trafficaudit

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	pkghttputil "github.com/Wei-Shaw/sub2api/internal/pkg/httputil"
	"github.com/gin-gonic/gin"
	"github.com/klauspost/compress/zstd"
)

const (
	ginContextKey = "traffic_audit_recorder"

	// maxDecompressedAuditRequestBytes bounds fallback decompression of
	// pre-compressed upstream request bodies (matching gateway max_body_size).
	maxDecompressedAuditRequestBytes = 256 << 20
)

type recorderContextKey struct{}
type plainRequestBodyContextKey struct{}

// BeginOptions configures request-body capture for a gateway request.
type BeginOptions struct {
	// SkipRequestBody avoids buffering huge streaming uploads (e.g. /v1/files).
	SkipRequestBody bool
	// OmittedReason is recorded in client_request.body.omitted when
	// SkipRequestBody is true.
	OmittedReason string
}

// Recorder collects the audit record of one client gateway request.
type Recorder struct {
	writer          *Writer
	start           time.Time
	method          string
	path            string
	requestHeaders  map[string]string
	requestBody     []byte
	bodyError       string
	skipRequestBody bool
	omittedReason   string
	contentLength   int
	response        *responseCapture

	mu            sync.Mutex
	calls         []*UpstreamCall
	nextAttempt   int
	upstreamMeta  UpstreamMeta
	upstreamModel string
}

// WithRecorder attaches r to ctx so downstream services and HTTPUpstream can
// record every upstream attempt automatically.
func WithRecorder(ctx context.Context, r *Recorder) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil {
		return ctx
	}
	return context.WithValue(ctx, recorderContextKey{}, r)
}

// RecorderFromContext returns the active request Recorder, if any.
func RecorderFromContext(ctx context.Context) *Recorder {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(recorderContextKey{}).(*Recorder)
	return r
}

// RecorderFromGin returns the active Recorder stored on c, if any.
func RecorderFromGin(c *gin.Context) *Recorder {
	if c == nil {
		return nil
	}
	if value, ok := c.Get(ginContextKey); ok {
		if r, ok := value.(*Recorder); ok && r != nil {
			return r
		}
	}
	if c.Request != nil {
		return RecorderFromContext(c.Request.Context())
	}
	return nil
}

// Active reports whether traffic audit recording is active on ctx.
func Active(ctx context.Context) bool {
	return RecorderFromContext(ctx) != nil
}

// WithPlainRequestBody attaches an uncompressed copy of an upstream request
// body to ctx before wire-level compression (such as Codex zstd compression)
// replaces req.Body.
func WithPlainRequestBody(ctx context.Context, body []byte) context.Context {
	if ctx == nil || !Active(ctx) {
		return ctx
	}
	return context.WithValue(ctx, plainRequestBodyContextKey{}, slices.Clone(body))
}

func plainRequestBodyFromContext(ctx context.Context) ([]byte, bool) {
	if ctx == nil {
		return nil, false
	}
	body, ok := ctx.Value(plainRequestBodyContextKey{}).([]byte)
	return body, ok
}

// SetUpstreamMeta records the currently selected upstream account on the
// active request recorder and resets per-attempt upstream model metadata.
func SetUpstreamMeta(c *gin.Context, meta UpstreamMeta) {
	r := RecorderFromGin(c)
	if r == nil {
		return
	}
	r.mu.Lock()
	r.upstreamMeta = meta
	r.upstreamModel = ""
	r.mu.Unlock()
}

// SetUpstreamModel records the mapped upstream model name for the current
// attempt on the active request recorder.
func SetUpstreamModel(c *gin.Context, model string) {
	r := RecorderFromGin(c)
	if r == nil {
		return
	}
	model = strings.TrimSpace(model)
	r.mu.Lock()
	r.upstreamModel = model
	r.mu.Unlock()
}

// Begin starts recording the client request when traffic audit is enabled and
// a writer is active. Call it right after API key authentication and before
// any middleware rewrites the request body. Returns nil when audit is off or
// the request is a WebSocket upgrade.
func Begin(c *gin.Context, opts ...BeginOptions) *Recorder {
	if c == nil || c.Request == nil || !Enabled() || c.IsWebsocket() {
		return nil
	}
	writer := activeWriter.Load()
	if writer == nil {
		return nil
	}
	var opt BeginOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	r := &Recorder{
		writer:          writer,
		start:           time.Now(),
		method:          c.Request.Method,
		path:            SanitizeURLForLog(c.Request.URL.RequestURI()),
		requestHeaders:  maskedHeaders(c.Request.Header),
		skipRequestBody: opt.SkipRequestBody,
		omittedReason:   opt.OmittedReason,
	}
	if c.Request.ContentLength > 0 {
		r.contentLength = int(c.Request.ContentLength)
	}
	if !opt.SkipRequestBody && shouldCaptureClientRequestBody(c.Request) {
		raw, err := pkghttputil.ReadRequestBodyWithPrealloc(c.Request)
		if err != nil {
			r.bodyError = err.Error()
			// Replay the exact error to downstream middleware/handlers so
			// protocol-specific status codes and Ops logging remain unchanged.
			c.Request.Body = &errReadCloser{err: err}
		} else {
			r.requestBody = slices.Clone(raw)
			restorePrereadBody(c.Request, raw)
		}
	}
	r.response = &responseCapture{ResponseWriter: c.Writer}
	c.Writer = r.response
	c.Set(ginContextKey, r)
	c.Request = c.Request.WithContext(WithRecorder(c.Request.Context(), r))
	return r
}

func shouldCaptureClientRequestBody(req *http.Request) bool {
	if req == nil || req.Body == nil || req.Body == http.NoBody {
		return false
	}
	switch req.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return req.ContentLength > 0
	}
}

func restorePrereadBody(req *http.Request, body []byte) {
	if req == nil {
		return
	}
	req.Body = pkghttputil.NewPrereadBody(body)
	req.ContentLength = int64(len(body))
	req.GetBody = func() (io.ReadCloser, error) {
		return pkghttputil.NewPrereadBody(body), nil
	}
}

type errReadCloser struct {
	err error
}

func (e *errReadCloser) Read([]byte) (int, error) {
	return 0, e.err
}

func (e *errReadCloser) Close() error {
	return nil
}

var lastWriteFailure atomic.Int64

// Finish flushes the client response, deduplicates client/upstream payloads,
// and appends the JSONL audit record to the writer.
func (r *Recorder) Finish(c *gin.Context, meta ClientMeta) {
	if r == nil || c == nil {
		return
	}
	// Ensure the client receives the end of the reply before disk I/O.
	c.Writer.Flush()

	end := time.Now()
	rec := Record{
		Time:            end.Format(time.RFC3339Nano),
		StartTime:       r.start.Format(time.RFC3339Nano),
		DurationMs:      end.Sub(r.start).Milliseconds(),
		Node:            r.writer.Node(),
		RequestID:       meta.RequestID,
		ClientRequestID: meta.ClientRequestID,
		UserID:          meta.UserID,
		Username:        meta.Username,
		UserEmail:       meta.UserEmail,
		APIKeyID:        meta.APIKeyID,
		APIKeyName:      meta.APIKeyName,
		APIKeyMasked:    MaskSecret(meta.APIKeyRaw),
		GroupID:         meta.GroupID,
		GroupName:       meta.GroupName,
		Platform:        meta.Platform,
		ClientIP:        meta.ClientIP,
		Method:          r.method,
		Path:            r.path,
		Model:           meta.Model,
		Status:          c.Writer.Status(),
		ClientRequest: Exchange{
			Headers:   r.requestHeaders,
			BodyError: r.bodyError,
		},
		ClientResponse: Exchange{
			Headers: maskedHeaders(c.Writer.Header()),
		},
	}

	r.mu.Lock()
	calls := slices.Clone(r.calls)
	r.mu.Unlock()

	rec.UpstreamCalls = make([]UpstreamRecord, len(calls))
	sentBody := false
	var lastResponse *UpstreamRecord
	for i, call := range calls {
		rec.UpstreamCalls[i] = call.snapshot()
		upstream := &rec.UpstreamCalls[i]
		sentBody = sentBody || upstream.RequestBody != nil
		if upstream.ResponseBody != nil {
			lastResponse = upstream
		}
		for _, id := range upstream.requestIDs {
			if id != "" && !slices.Contains(rec.UpstreamRequestIDs, id) {
				rec.UpstreamRequestIDs = append(rec.UpstreamRequestIDs, id)
			}
		}
	}

	switch {
	case r.bodyError != "":
	case r.skipRequestBody:
		reason := r.omittedReason
		if reason == "" {
			reason = OmittedStagedFileUpload
		}
		rec.ClientRequest.Body = &Body{Size: r.contentLength, Omitted: reason}
	case sentBody:
		rec.ClientRequest.Body = &Body{Size: len(r.requestBody), Omitted: OmittedSentUpstream}
	default:
		rec.ClientRequest.Body = newBody(r.requestBody)
	}

	r.response.mu.Lock()
	rec.ClientResponse.Body = newBody(r.response.body.Bytes())
	r.response.mu.Unlock()
	if lastResponse != nil {
		maps.DeleteFunc(rec.ClientResponse.Headers, func(name, value string) bool {
			upstreamValue, ok := lastResponse.ResponseHeaders[name]
			return ok && upstreamValue == value
		})
		if *rec.ClientResponse.Body == *lastResponse.ResponseBody {
			rec.ClientResponse.Body = &Body{
				Size:    lastResponse.ResponseBody.Size,
				Omitted: OmittedSameAsUpstream,
			}
		}
	}

	if err := r.writer.WriteRecord(&rec); err != nil {
		// A full disk fails every request; one warning per minute is enough.
		now := end.Unix()
		last := lastWriteFailure.Load()
		if now-last >= 60 && lastWriteFailure.CompareAndSwap(last, now) {
			slog.Error("traffic_audit_write_failed", "error", err)
		}
	}
}

// responseCapture passes every byte written to the client through while
// buffering a copy for the audit record.
type responseCapture struct {
	gin.ResponseWriter
	mu   sync.Mutex
	body bytes.Buffer
}

func (w *responseCapture) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	if n > 0 {
		w.mu.Lock()
		_, _ = w.body.Write(data[:n])
		w.mu.Unlock()
	}
	return n, err
}

func (w *responseCapture) WriteString(text string) (int, error) {
	n, err := w.ResponseWriter.WriteString(text)
	if n > 0 {
		w.mu.Lock()
		_, _ = w.body.WriteString(text[:n])
		w.mu.Unlock()
	}
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying connection (such as
// per-write deadline wrappers).
func (w *responseCapture) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// UpstreamCall records one outbound HTTP call made to an upstream provider.
// All methods are nil-safe, as BeginUpstream returns nil when audit is off.
type UpstreamCall struct {
	mu                    sync.Mutex
	record                UpstreamRecord
	customRequestIDHeader string
	requestEncoding       string
	start                 time.Time
	end                   time.Time
	request               bytes.Buffer
	response              bytes.Buffer
	answered              bool
}

// BeginUpstream starts recording the outbound request req when ctx carries an
// active traffic audit Recorder. Call it right before the request is sent
// (and before wire-level transport compression).
func BeginUpstream(ctx context.Context, req *http.Request, accountID int64) *UpstreamCall {
	if req == nil {
		return nil
	}
	if ctx == nil {
		ctx = req.Context()
	}
	r := RecorderFromContext(ctx)
	if r == nil {
		return nil
	}

	r.mu.Lock()
	r.nextAttempt++
	attempt := r.nextAttempt
	meta := r.upstreamMeta
	upstreamModel := r.upstreamModel
	r.mu.Unlock()

	rec := UpstreamRecord{
		Attempt:        attempt,
		AccountID:      accountID,
		UpstreamModel:  upstreamModel,
		Method:         req.Method,
		URL:            SanitizeURLForLog(req.URL.String()),
		RequestHeaders: maskedHeaders(req.Header),
	}
	customHeader := ""
	if meta.AccountID > 0 && (accountID == 0 || meta.AccountID == accountID) {
		rec.AccountID = meta.AccountID
		rec.AccountName = meta.AccountName
		rec.AccountPlatform = meta.AccountPlatform
		rec.AccountType = meta.AccountType
		customHeader = meta.CustomRequestIDHeader
	}
	if rec.AccountPlatform == "" {
		if p, ok := ctx.Value(ctxkey.Platform).(string); ok && strings.TrimSpace(p) != "" {
			rec.AccountPlatform = strings.TrimSpace(p)
		}
	}
	if rec.UpstreamModel == "" {
		if m, ok := ctx.Value(ctxkey.ResolvedUpstreamModel).(string); ok && strings.TrimSpace(m) != "" {
			rec.UpstreamModel = strings.TrimSpace(m)
		}
	}

	call := &UpstreamCall{
		start:                 time.Now(),
		record:                rec,
		customRequestIDHeader: strings.TrimSpace(customHeader),
	}

	if plainBody, ok := plainRequestBodyFromContext(ctx); ok {
		_, _ = call.request.Write(plainBody)
	} else if pb, ok := req.Body.(interface{ TrafficAuditPlainBody() []byte }); ok {
		_, _ = call.request.Write(pb.TrafficAuditPlainBody())
	} else {
		call.requestEncoding = strings.ToLower(strings.TrimSpace(req.Header.Get("Content-Encoding")))
		switch {
		case req.Body == nil || req.Body == http.NoBody:
		case req.GetBody != nil:
			body, err := req.GetBody()
			if err == nil {
				_, err = call.request.ReadFrom(body)
				_ = body.Close()
			}
			if err != nil {
				call.record.Error = "read request body: " + err.Error()
			}
		default:
			req.Body = &requestTee{ReadCloser: req.Body, call: call}
		}
	}

	r.mu.Lock()
	r.calls = append(r.calls, call)
	r.mu.Unlock()
	return call
}

// Fail records an upstream attempt that did not receive an HTTP response.
func (u *UpstreamCall) Fail(reason string) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.end = time.Now()
	u.record.Error = reason
}

// Respond records the upstream response head and wraps resp.Body so that every
// decompressed byte read by the forwarder is preserved for the audit record.
func (u *UpstreamCall) Respond(resp *http.Response) {
	if u == nil || resp == nil {
		return
	}
	var ids []string
	for _, name := range standardUpstreamRequestIDHeaders {
		if id := strings.TrimSpace(resp.Header.Get(name)); id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if u.customRequestIDHeader != "" {
		if id := strings.TrimSpace(resp.Header.Get(u.customRequestIDHeader)); id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	u.mu.Lock()
	u.record.Status = resp.StatusCode
	u.record.ResponseHeaders = maskedHeaders(resp.Header)
	u.record.requestIDs = ids
	u.answered = true
	u.mu.Unlock()
	if resp.Body != nil {
		resp.Body = &responseTee{ReadCloser: resp.Body, call: u}
	}
}

func (u *UpstreamCall) snapshot() UpstreamRecord {
	u.mu.Lock()
	defer u.mu.Unlock()
	upstream := u.record
	upstream.StartTime = u.start.Format(time.RFC3339Nano)
	end := u.end
	if end.IsZero() {
		end = time.Now()
	}
	upstream.DurationMs = end.Sub(u.start).Milliseconds()
	if u.request.Len() > 0 {
		raw := u.request.Bytes()
		if decoded, ok := decodeCompressedRequestBody(raw, u.requestEncoding); ok {
			raw = decoded
		}
		upstream.RequestBody = newBody(raw)
	}
	if u.answered {
		upstream.ResponseBody = newBody(u.response.Bytes())
	}
	return upstream
}

// decodeCompressedRequestBody transparently decompresses pre-compressed
// upstream request bodies (such as Content-Encoding: gzip or zstd) when the
// caller did not attach plaintext via WithPlainRequestBody / TrafficAuditPlainBody.
// Falls back to the raw bytes on any error or size overflow.
func decodeCompressedRequestBody(raw []byte, encoding string) ([]byte, bool) {
	switch encoding {
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false
		}
		decoded, err := io.ReadAll(io.LimitReader(gr, maxDecompressedAuditRequestBytes+1))
		closeErr := gr.Close()
		if err != nil || closeErr != nil || len(decoded) > maxDecompressedAuditRequestBytes {
			return nil, false
		}
		return decoded, true
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(raw), zstd.WithDecoderMaxMemory(128<<20))
		if err != nil {
			return nil, false
		}
		decoded, err := io.ReadAll(io.LimitReader(zr, maxDecompressedAuditRequestBytes+1))
		zr.Close()
		if err != nil || len(decoded) > maxDecompressedAuditRequestBytes {
			return nil, false
		}
		return decoded, true
	default:
		return nil, false
	}
}

type requestTee struct {
	io.ReadCloser
	call *UpstreamCall
}

func (t *requestTee) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if n > 0 {
		t.call.mu.Lock()
		_, _ = t.call.request.Write(p[:n])
		t.call.mu.Unlock()
	}
	return n, err
}

type responseTee struct {
	io.ReadCloser
	call *UpstreamCall
}

func (t *responseTee) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	t.call.mu.Lock()
	if n > 0 {
		_, _ = t.call.response.Write(p[:n])
	}
	if err == io.EOF && t.call.end.IsZero() {
		t.call.end = time.Now()
	}
	t.call.mu.Unlock()
	return n, err
}

func (t *responseTee) Close() error {
	t.call.mu.Lock()
	if t.call.end.IsZero() {
		t.call.end = time.Now()
	}
	t.call.mu.Unlock()
	return t.ReadCloser.Close()
}
