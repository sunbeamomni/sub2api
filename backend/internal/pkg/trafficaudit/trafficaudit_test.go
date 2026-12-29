package trafficaudit_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/trafficaudit"
	"github.com/gin-gonic/gin"
	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readAuditFile(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	var reader io.Reader = file
	switch {
	case strings.HasSuffix(path, ".zst"):
		zr, err := zstd.NewReader(file)
		require.NoError(t, err)
		defer zr.Close()
		reader = zr
	case strings.HasSuffix(path, ".gz"):
		zr, err := gzip.NewReader(file)
		require.NoError(t, err)
		defer func() { _ = zr.Close() }()
		reader = zr
	}
	data, err := io.ReadAll(reader)
	require.NoError(t, err)
	return string(data)
}

func writeAuditFile(t *testing.T, dir, name, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
}

func fixedLimits(limits trafficaudit.Limits) func() trafficaudit.Limits {
	return func() trafficaudit.Limits { return limits }
}

func TestWriterCompressesPastHourAndKeepsCurrentHourPlain(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 30, 14, 59, 0, 0, time.Local)
	writer := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{}))

	require.NoError(t, writer.Write([]byte(`{"n":1}`)))
	now = now.Add(2 * time.Minute)
	require.NoError(t, writer.Write([]byte(`{"n":2}`)))
	writer.Maintain()
	writer.Close()

	assert.Equal(t, "{\"n\":1}\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.jsonl.zst")))
	assert.Equal(t, "{\"n\":2}\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113015.jsonl")))
	assert.NoFileExists(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.jsonl"))
	assert.NoFileExists(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.jsonl.compressing"))
}

func TestWriterStartsNewFileWithinHourAtSizeLimit(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 30, 14, 10, 0, 0, time.Local)
	// Each line is 8 bytes including newline, so two fit in 20 bytes.
	writer := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{MaxFileBytes: 20}))

	for _, line := range []string{`{"n":1}`, `{"n":2}`, `{"n":3}`, `{"n":4}`, `{"n":5}`} {
		require.NoError(t, writer.Write([]byte(line)))
	}
	writer.Maintain()
	writer.Close()

	assert.Equal(t, "{\"n\":1}\n{\"n\":2}\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.jsonl.zst")))
	assert.Equal(t, "{\"n\":3}\n{\"n\":4}\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.1.jsonl.zst")))
	assert.Equal(t, "{\"n\":5}\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.2.jsonl")))
}

func TestWriterCompressesOnlyThisNodesLeftovers(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "traffic-audit-node-a-2026113010.jsonl", "ten\n")
	writeAuditFile(t, dir, "traffic-audit-node-a-2026113011.jsonl.compressing", "eleven\n")
	writeAuditFile(t, dir, "traffic-audit-node-a-2026113014.jsonl", "current\n")
	writeAuditFile(t, dir, "traffic-audit-node-a-b-2026113010.jsonl", "other node\n")
	// Concatenated zstd frame case (clock stepped backward after earlier compression).
	writeAuditFile(t, dir, "traffic-audit-node-a-2026113012.jsonl", "twelve again\n")
	var earlier bytes.Buffer
	zw, err := zstd.NewWriter(&earlier)
	require.NoError(t, err)
	_, err = zw.Write([]byte("twelve\n"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	writeAuditFile(t, dir, "traffic-audit-node-a-2026113012.jsonl.zst", earlier.String())

	// Legacy .jsonl.gz archive must still be counted by Stats().
	var legacy bytes.Buffer
	gw := gzip.NewWriter(&legacy)
	_, err = gw.Write([]byte("legacy\n"))
	require.NoError(t, err)
	require.NoError(t, gw.Close())
	writeAuditFile(t, dir, "traffic-audit-node-a-2026113009.jsonl.gz", legacy.String())

	now := time.Date(2026, 11, 30, 14, 30, 0, 0, time.Local)
	writer := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{}))
	writer.Maintain()
	require.NoError(t, writer.Write([]byte("restarted")))
	count, total := writer.Stats()
	writer.Close()

	assert.Equal(t, 7, count)
	assert.Positive(t, total)
	assert.Equal(t, "legacy\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113009.jsonl.gz")))
	assert.Equal(t, "ten\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113010.jsonl.zst")))
	assert.Equal(t, "eleven\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113011.jsonl.zst")))
	assert.Equal(t, "twelve\ntwelve again\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113012.jsonl.zst")))
	assert.Equal(t, "current\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.jsonl.zst")))
	assert.Equal(t, "restarted\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.1.jsonl")))
	assert.Equal(t, "other node\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-b-2026113010.jsonl")))
}

func TestWriterBlueGreenOverlapPreservesActiveFileViaFlock(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "freebsd" {
		t.Skip("flock protection is Unix-specific")
	}
	dir := t.TempDir()
	now := time.Date(2026, 11, 30, 14, 30, 0, 0, time.Local)
	blue := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{}))
	green := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{}))

	require.NoError(t, blue.Write([]byte(`{"worker":"blue-1"}`)))
	// Green starts up while blue is still draining: green must NOT compress blue's active file.
	green.Maintain()
	assert.FileExists(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.jsonl"))
	assert.NoFileExists(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.jsonl.zst"))

	require.NoError(t, green.Write([]byte(`{"worker":"green-1"}`)))
	require.NoError(t, blue.Write([]byte(`{"worker":"blue-2"}`)))
	assert.FileExists(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.1.jsonl"))

	// Once blue finishes draining and closes, green claims and compresses blue's file.
	blue.Close()
	green.Maintain()
	green.Close()

	assert.Equal(t, "{\"worker\":\"blue-1\"}\n{\"worker\":\"blue-2\"}\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.jsonl.zst")))
	assert.Equal(t, "{\"worker\":\"green-1\"}\n", readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026113014.1.jsonl")))
}

func TestWriterRemovesCompressedFilesPastRetentionOrSizeLimit(t *testing.T) {
	// Include both new .jsonl.zst and legacy .jsonl.gz archives to verify backward-compatible pruning.
	files := []string{
		"traffic-audit-node-a-2026112913.jsonl.gz",
		"traffic-audit-node-a-2026112914.jsonl.zst",
		"traffic-audit-node-b-2026112001.jsonl.zst",
		"traffic-audit-node-a-2026113013.jsonl.gz",
		"traffic-audit-node-a-2026113013.1.jsonl.zst",
		"traffic-audit-node-b-2026113014.jsonl",
	}
	tests := []struct {
		name   string
		limits trafficaudit.Limits
		kept   []string
	}{
		{name: "no limits keep every file", kept: files},
		{
			name:   "one day removes hours that ended a day ago across nodes",
			limits: trafficaudit.Limits{RetentionDays: 1},
			kept: []string{
				"traffic-audit-node-a-2026112914.jsonl.zst",
				"traffic-audit-node-a-2026113013.jsonl.gz",
				"traffic-audit-node-a-2026113013.1.jsonl.zst",
				"traffic-audit-node-b-2026113014.jsonl",
			},
		},
		{
			name:   "size limit removes oldest compressed files until total fits",
			limits: trafficaudit.Limits{MaxTotalBytes: 250},
			kept: []string{
				"traffic-audit-node-a-2026113013.1.jsonl.zst",
				"traffic-audit-node-b-2026113014.jsonl",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range files {
				writeAuditFile(t, dir, name, strings.Repeat("x", 100))
			}
			now := time.Date(2026, 11, 30, 14, 30, 0, 0, time.Local)
			writer := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(tt.limits))
			writer.Maintain()
			writer.Close()

			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			var kept []string
			for _, entry := range entries {
				kept = append(kept, entry.Name())
			}
			assert.ElementsMatch(t, tt.kept, kept)
		})
	}
}

func TestTrafficAuditRecordsRelayRequestWithMaskingAndDedup(t *testing.T) {
	gin.SetMode(gin.TestMode)
	auditDir := filepath.Join(t.TempDir(), trafficaudit.DirName)
	trafficaudit.Start(auditDir, "node-a", fixedLimits(trafficaudit.Limits{}))
	trafficaudit.SetEnabled(true)
	t.Cleanup(func() {
		trafficaudit.SetEnabled(false)
		trafficaudit.Close()
	})

	const (
		apiKeyRaw    = "sub2api-test-token-0123456789ABCD"
		upstreamKey  = "azure-channel-secret-0123456789"
		clientBody   = `{"model":"gpt-4o","messages":[{"role":"user","content":"你好"}]}`
		upstreamBody = `{"messages":[{"role":"user","content":"你好"}],"max_tokens":16}`
		upstreamSSE  = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n"
		rejectedBody = `{"error":{"message":"model not allowed"}}`
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Apim-Request-Id", "azure-request-1")
		w.Header().Set("X-Custom-Trace", "custom-trace-9")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, upstreamSSE)
	}))
	defer upstream.Close()

	groupID := int64(5)
	auditMW := func(c *gin.Context) {
		rec := trafficaudit.Begin(c)
		c.Next()
		rec.Finish(c, trafficaudit.ClientMeta{
			RequestID:       "gateway-request-1",
			ClientRequestID: "client-req-1",
			UserID:          7,
			Username:        "alice",
			UserEmail:       "alice@example.com",
			APIKeyID:        9,
			APIKeyName:      "ops",
			APIKeyRaw:       apiKeyRaw,
			GroupID:         &groupID,
			GroupName:       "enterprise",
			Platform:        "openai",
			ClientIP:        "203.0.113.10",
			Model:           "gpt-4o",
		})
	}

	engine := gin.New()
	engine.POST("/v1/chat/completions", auditMW, func(c *gin.Context) {
		// Verify downstream still reads the complete client request body via PrereadBody.
		gotClientBody, err := io.ReadAll(c.Request.Body)
		require.NoError(t, err)
		assert.Equal(t, clientBody, string(gotClientBody))

		trafficaudit.SetUpstreamMeta(c, trafficaudit.UpstreamMeta{
			AccountID:             42,
			AccountName:           "azure-prod-01",
			AccountPlatform:       "openai",
			AccountType:           "apikey",
			CustomRequestIDHeader: "X-Custom-Trace",
		})
		trafficaudit.SetUpstreamModel(c, "gpt-4o-2024-11-20")

		req, err := http.NewRequestWithContext(
			c.Request.Context(),
			http.MethodPost,
			upstream.URL+"/openai/deployments/gpt-4o/chat/completions?api-version=2024-10-21&key=AIzaSecretQueryKey12345",
			strings.NewReader(upstreamBody),
		)
		require.NoError(t, err)
		req.Header.Set("Api-Key", upstreamKey)

		call := trafficaudit.BeginUpstream(req.Context(), req, 42)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		call.Respond(resp)
		answer, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())

		c.Header("X-Request-Id", "gateway-request-1")
		c.Data(http.StatusOK, "text/event-stream", answer)
	})
	engine.POST("/v1/embeddings", auditMW, func(c *gin.Context) {
		c.Data(http.StatusNotFound, "application/json", []byte(rejectedBody))
	})

	for _, path := range []string{"/v1/chat/completions", "/v1/embeddings"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(clientBody))
		req.Header.Set("Authorization", "Bearer "+apiKeyRaw)
		req.Header.Set("Content-Type", "application/json")
		engine.ServeHTTP(httptest.NewRecorder(), req)
	}
	trafficaudit.Close()

	paths, err := filepath.Glob(filepath.Join(auditDir, "traffic-audit-node-a-*"))
	require.NoError(t, err)
	var data strings.Builder
	for _, path := range paths {
		_, _ = data.WriteString(readAuditFile(t, path))
	}
	var records []trafficaudit.Record
	for line := range strings.SplitSeq(strings.TrimSuffix(data.String(), "\n"), "\n") {
		assert.NotContains(t, line, apiKeyRaw)
		assert.NotContains(t, line, upstreamKey)
		assert.NotContains(t, line, "AIzaSecretQueryKey12345")
		var rec trafficaudit.Record
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		records = append(records, rec)
	}
	require.Len(t, records, 2)

	rec := records[0]
	assert.Equal(t, "gateway-request-1", rec.RequestID)
	assert.Equal(t, "client-req-1", rec.ClientRequestID)
	assert.Equal(t, int64(7), rec.UserID)
	assert.Equal(t, "alice", rec.Username)
	assert.Equal(t, int64(9), rec.APIKeyID)
	assert.Equal(t, "sub2ap****ABCD", rec.APIKeyMasked)
	assert.Equal(t, "Bearer sub2ap****ABCD", rec.ClientRequest.Headers["Authorization"])
	assert.Equal(t, []string{"azure-request-1", "custom-trace-9"}, rec.UpstreamRequestIDs)
	require.Len(t, rec.UpstreamCalls, 1)
	call := rec.UpstreamCalls[0]
	assert.Equal(t, 1, call.Attempt)
	assert.Equal(t, int64(42), call.AccountID)
	assert.Equal(t, "azure-prod-01", call.AccountName)
	assert.Equal(t, "gpt-4o-2024-11-20", call.UpstreamModel)
	assert.Contains(t, call.URL, "api-version=2024-10-21")
	assert.Contains(t, call.URL, "key=%2A%2A%2A")
	assert.Equal(t, "azure-****6789", call.RequestHeaders["Api-Key"])
	assert.Equal(t, upstreamBody, call.RequestBody.Text)
	assert.Equal(t, upstreamSSE, call.ResponseBody.Text)

	// Deduplication checks (4eb4a2a5 parity).
	assert.Equal(t, &trafficaudit.Body{Size: len(clientBody), Omitted: trafficaudit.OmittedSentUpstream}, rec.ClientRequest.Body)
	assert.Equal(t, &trafficaudit.Body{Size: len(upstreamSSE), Omitted: trafficaudit.OmittedSameAsUpstream}, rec.ClientResponse.Body)
	assert.Equal(t, map[string]string{"X-Request-Id": "gateway-request-1"}, rec.ClientResponse.Headers)

	// Rejected request without upstream call retains full client request & response bodies.
	rejected := records[1]
	assert.Equal(t, http.StatusNotFound, rejected.Status)
	assert.Empty(t, rejected.UpstreamCalls)
	assert.Equal(t, clientBody, rejected.ClientRequest.Body.Text)
	assert.Equal(t, rejectedBody, rejected.ClientResponse.Body.Text)
}

func TestTrafficAuditDecompressesPreCompressedUpstreamRequestBodies(t *testing.T) {
	gin.SetMode(gin.TestMode)
	auditDir := filepath.Join(t.TempDir(), trafficaudit.DirName)
	trafficaudit.Start(auditDir, "node-a", fixedLimits(trafficaudit.Limits{}))
	trafficaudit.SetEnabled(true)
	t.Cleanup(func() {
		trafficaudit.SetEnabled(false)
		trafficaudit.Close()
	})

	const (
		plainGzipJSON = `{"contents":[{"role":"user","parts":[{"text":"antigravity gzip payload"}]}]}`
		plainZstdJSON = `{"model":"gpt-5.3-codex","input":"zstd fallback payload"}`
	)

	var gzipBuf bytes.Buffer
	gw := gzip.NewWriter(&gzipBuf)
	_, err := gw.Write([]byte(plainGzipJSON))
	require.NoError(t, err)
	require.NoError(t, gw.Close())

	var zstdBuf bytes.Buffer
	zw, err := zstd.NewWriter(&zstdBuf)
	require.NoError(t, err)
	_, err = zw.Write([]byte(plainZstdJSON))
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	engine := gin.New()
	engine.POST("/test-compressed", func(c *gin.Context) {
		rec := trafficaudit.Begin(c)
		c.Next()
		rec.Finish(c, trafficaudit.ClientMeta{RequestID: "req-comp-1"})
	}, func(c *gin.Context) {
		send := func(encoding string, wire []byte) {
			req, reqErr := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, upstream.URL, bytes.NewReader(wire))
			require.NoError(t, reqErr)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Content-Encoding", encoding)
			call := trafficaudit.BeginUpstream(req.Context(), req, 1)
			resp, doErr := http.DefaultClient.Do(req)
			require.NoError(t, doErr)
			call.Respond(resp)
			_, _ = io.Copy(io.Discard, resp.Body)
			require.NoError(t, resp.Body.Close())
		}
		// 1. Pre-compressed gzip request without TrafficAuditPlainBody (fallback decompression).
		send("gzip", gzipBuf.Bytes())
		// 2. Pre-compressed zstd request without TrafficAuditPlainBody (fallback decompression).
		send("zstd", zstdBuf.Bytes())
		// 3. Corrupt gzip payload falls back gracefully to raw bytes without error.
		send("gzip", []byte{0x1f, 0x8b, 0xff, 0x00, 0xfe})

		c.Data(http.StatusOK, "application/json", []byte(`{"ok":true}`))
	})

	req := httptest.NewRequest(http.MethodPost, "/test-compressed", strings.NewReader(`{"client":true}`))
	engine.ServeHTTP(httptest.NewRecorder(), req)
	trafficaudit.Close()

	paths, err := filepath.Glob(filepath.Join(auditDir, "traffic-audit-node-a-*"))
	require.NoError(t, err)
	require.Len(t, paths, 1)

	var rec trafficaudit.Record
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(readAuditFile(t, paths[0]))), &rec))
	require.Len(t, rec.UpstreamCalls, 3)

	// Gzip request decoded to readable UTF-8 JSON (NOT base64 binary!).
	assert.Empty(t, rec.UpstreamCalls[0].RequestBody.Encoding)
	assert.Equal(t, plainGzipJSON, rec.UpstreamCalls[0].RequestBody.Text)
	assert.Equal(t, len(plainGzipJSON), rec.UpstreamCalls[0].RequestBody.Size)

	// Zstd request decoded to readable UTF-8 JSON.
	assert.Empty(t, rec.UpstreamCalls[1].RequestBody.Encoding)
	assert.Equal(t, plainZstdJSON, rec.UpstreamCalls[1].RequestBody.Text)
	assert.Equal(t, len(plainZstdJSON), rec.UpstreamCalls[1].RequestBody.Size)

	// Corrupt gzip falls back gracefully to raw base64.
	assert.Equal(t, "base64", rec.UpstreamCalls[2].RequestBody.Encoding)
	assert.Equal(t, 5, rec.UpstreamCalls[2].RequestBody.Size)
}
