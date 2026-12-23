// Package trafficaudit writes enterprise traffic audit files: one JSON line
// per gateway request containing client metadata, masked headers, every
// upstream attempt (with decompressed bodies and upstream request IDs), and
// the deduplicated client reply. Undecryptable OpenAI encrypted_content fields
// are summarized by byte size and SHA-256, and repeated large base64 payloads
// are losslessly deduplicated within each file. Files rotate hourly and by
// optional per-file size limit, compress to zstd in the background, and prune
// by retention days and total folder size limit.
package trafficaudit

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

// The reasons a client body is left out of the record.
const (
	OmittedSentUpstream     = "sent upstream"
	OmittedSameAsUpstream   = "same as upstream response"
	OmittedStagedFileUpload = "staged file upload"
)

// Limits controls rotation and cleanup for the traffic audit writer.
// Zero disables the corresponding limit.
type Limits struct {
	RetentionDays int
	MaxFileBytes  int64
	MaxTotalBytes int64
}

// Status describes the current runtime state of the traffic audit writer.
type Status struct {
	Available bool   `json:"available"`
	AuditDir  string `json:"audit_dir"`
	Node      string `json:"node"`
	FileCount int    `json:"file_count"`
	TotalSize int64  `json:"total_size"`
}

// Body is a request or response body. Text holds it as-is when valid UTF-8 and
// as base64 otherwise so every byte is preserved. A client body omitted due to
// deduplication or streaming upload carries no text, and Omitted explains why.
type Body struct {
	Size     int    `json:"size"`
	Encoding string `json:"encoding,omitempty"`
	Text     string `json:"text,omitempty"`
	Omitted  string `json:"omitted,omitempty"`
}

func newBody(data []byte) *Body {
	if utf8.Valid(data) {
		return &Body{Size: len(data), Text: string(data)}
	}
	return &Body{Size: len(data), Encoding: "base64", Text: base64.StdEncoding.EncodeToString(data)}
}

// Exchange is the client side of a request or response. To keep records compact
// (matching new-api 4eb4a2a5), client_request.body omits its text once any
// upstream call carried a request body, and client_response omits headers and
// body that equal the last upstream response.
type Exchange struct {
	Headers   map[string]string `json:"headers"`
	Body      *Body             `json:"body,omitempty"`
	BodyError string            `json:"body_error,omitempty"`
}

// UpstreamRecord records one HTTP attempt made to an upstream provider.
type UpstreamRecord struct {
	Attempt         int               `json:"attempt"`
	AccountID       int64             `json:"account_id,omitempty"`
	AccountName     string            `json:"account_name,omitempty"`
	AccountPlatform string            `json:"account_platform,omitempty"`
	AccountType     string            `json:"account_type,omitempty"`
	UpstreamModel   string            `json:"upstream_model,omitempty"`
	StartTime       string            `json:"start_time"`
	DurationMs      int64             `json:"duration_ms"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	RequestHeaders  map[string]string `json:"request_headers"`
	RequestBody     *Body             `json:"request_body,omitempty"`
	Status          int               `json:"status,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	ResponseBody    *Body             `json:"response_body,omitempty"`
	Error           string            `json:"error,omitempty"`

	// requestIDs are extracted from response headers and lifted once into
	// Record.UpstreamRequestIDs.
	requestIDs []string
}

// Record is one JSONL audit entry corresponding to one client gateway request.
type Record struct {
	Time               string           `json:"time"`
	StartTime          string           `json:"start_time"`
	DurationMs         int64            `json:"duration_ms"`
	Node               string           `json:"node"`
	RequestID          string           `json:"request_id,omitempty"`
	ClientRequestID    string           `json:"client_request_id,omitempty"`
	UserID             int64            `json:"user_id,omitempty"`
	Username           string           `json:"username,omitempty"`
	UserEmail          string           `json:"user_email,omitempty"`
	APIKeyID           int64            `json:"api_key_id,omitempty"`
	APIKeyName         string           `json:"api_key_name,omitempty"`
	APIKeyMasked       string           `json:"api_key_masked,omitempty"`
	GroupID            *int64           `json:"group_id,omitempty"`
	GroupName          string           `json:"group_name,omitempty"`
	Platform           string           `json:"platform,omitempty"`
	ClientIP           string           `json:"client_ip"`
	Method             string           `json:"method"`
	Path               string           `json:"path"`
	Model              string           `json:"model,omitempty"`
	Status             int              `json:"status"`
	ClientRequest      Exchange         `json:"client_request"`
	ClientResponse     Exchange         `json:"client_response"`
	UpstreamCalls      []UpstreamRecord `json:"upstream_calls"`
	UpstreamRequestIDs []string         `json:"upstream_request_ids,omitempty"`
}

// ClientMeta carries request-level identity metadata populated by the gateway
// middleware at Finish time.
type ClientMeta struct {
	RequestID       string
	ClientRequestID string
	UserID          int64
	Username        string
	UserEmail       string
	APIKeyID        int64
	APIKeyName      string
	APIKeyRaw       string
	GroupID         *int64
	GroupName       string
	Platform        string
	ClientIP        string
	Model           string
}

// UpstreamMeta describes the currently selected upstream account for the
// active request attempt.
type UpstreamMeta struct {
	AccountID             int64
	AccountName           string
	AccountPlatform       string
	AccountType           string
	CustomRequestIDHeader string
}

// standardUpstreamRequestIDHeaders are the common response headers in which
// upstreams return a request identifier.
var standardUpstreamRequestIDHeaders = []string{
	"Apim-Request-Id",
	"X-Ms-Request-Id",
	"X-Request-Id",
	"Request-Id",
	"Anthropic-Request-Id",
	"X-Amzn-Requestid",
	"X-Amz-Request-Id",
	"X-Goog-Request-Id",
	"Cf-Ray",
	"X-Client-Request-Id",
}

// MaskSecret masks a raw credential string, preserving enough prefix/suffix
// characters to distinguish keys without revealing the secret.
func MaskSecret(secret string) string {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return ""
	}
	if len(secret) <= 14 {
		return "****"
	}
	return secret[:6] + "****" + secret[len(secret)-4:]
}

// MaskCredential keeps an authorization scheme such as "Bearer" readable and
// masks the credential following it.
func MaskCredential(value string) string {
	scheme, credential, found := strings.Cut(strings.TrimSpace(value), " ")
	if found && scheme != "" && !strings.ContainsAny(scheme, "=;,:") {
		return scheme + " " + MaskSecret(strings.TrimSpace(credential))
	}
	return MaskSecret(value)
}

// maskedHeaders flattens HTTP headers and masks every credential-bearing header.
func maskedHeaders(header http.Header) map[string]string {
	flat := make(map[string]string, len(header))
	for name, values := range header {
		value := strings.Join(values, ", ")
		if isCredentialHeader(name) {
			value = MaskCredential(value)
		}
		flat[name] = value
	}
	return flat
}

func isCredentialHeader(name string) bool {
	lower := strings.ToLower(name)
	for _, part := range []string{"auth", "secret", "cookie", "password", "credential", "signature"} {
		if strings.Contains(lower, part) {
			return true
		}
	}
	return strings.HasSuffix(lower, "key") || strings.HasSuffix(lower, "token")
}

func isSensitiveQueryKey(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	switch lower {
	case "key", "api_key", "apikey", "token", "access_token", "refresh_token",
		"secret", "password", "auth", "sig", "signature",
		"x-amz-signature", "x-amz-credential", "x-amz-security-token", "x-goog-api-key":
		return true
	}
	for _, part := range []string{"secret", "token", "password", "credential", "signature", "apikey", "api_key"} {
		if strings.Contains(lower, part) {
			return true
		}
	}
	return strings.HasSuffix(lower, "_key")
}

// SanitizeURLForLog strips userinfo and replaces sensitive query parameter
// values (such as Gemini ?key=...) with "***" while preserving harmless query
// parameters like api-version or alt=sse.
func SanitizeURLForLog(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	if parsed.User != nil {
		parsed.User = url.User("***")
	}
	if parsed.RawQuery != "" {
		q := parsed.Query()
		changed := false
		for k := range q {
			if isSensitiveQueryKey(k) {
				q.Set(k, "***")
				changed = true
			}
		}
		if changed {
			parsed.RawQuery = q.Encode()
		}
	}
	return parsed.String()
}

// SanitizeErrorForLog strips the request URL (which may carry a query API key)
// from *url.Error while keeping the operation, host, and underlying cause.
func SanitizeErrorForLog(req *http.Request, err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		host := ""
		if req != nil && req.URL != nil {
			host = req.URL.Host
		} else if parsed, parseErr := url.Parse(urlErr.URL); parseErr == nil {
			host = parsed.Host
		}
		if host != "" {
			return fmt.Sprintf("%s %s: %v", urlErr.Op, host, urlErr.Err)
		}
		return fmt.Sprintf("%s: %v", urlErr.Op, urlErr.Err)
	}
	return err.Error()
}
