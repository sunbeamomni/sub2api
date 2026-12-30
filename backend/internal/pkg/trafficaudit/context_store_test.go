//go:build unit

package trafficaudit

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSavedContextRoundTripAndRetentionCleanup(t *testing.T) {
	auditDir := t.TempDir()

	// Missing snapshot returns (nil, false, nil).
	view, ok, err := LoadSavedContext(auditDir, 101)
	require.NoError(t, err)
	require.False(t, ok)
	require.Nil(t, view)

	// Save a found snapshot and reload it.
	src := &ContextView{
		Found:      true,
		Available:  true,
		MatchedBy:  "request_id",
		RequestID:  "req-saved-101",
		SourceFile: "traffic-audit-node-2026123010.jsonl",
		LineNumber: 42,
		Messages: []ContextMessage{
			{Role: "user", Text: "persisted context payload"},
		},
		Media: []ContextMedia{
			{ID: "media-1", Role: "request", Name: "img.png", MimeType: "image/png", SizeBytes: 128, DataURI: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="},
		},
	}
	require.NoError(t, SaveContext(auditDir, 101, src))
	require.NoError(t, SaveRawContextRecord(auditDir, 101, &SavedContextRecord{
		MatchedBy:  "request_id",
		SourceFile: "traffic-audit-node-2026123010.jsonl",
		LineNumber: 42,
		Record:     Record{RequestID: "req-saved-101"},
	}))

	loaded, ok, err := LoadSavedContext(auditDir, 101)
	require.NoError(t, err)
	require.True(t, ok)
	require.NotNil(t, loaded)
	require.True(t, loaded.Found)
	require.True(t, loaded.Cached)
	require.True(t, loaded.HasFullArchive)
	require.Equal(t, ContextStatusReady, loaded.StatusState)
	require.NotEmpty(t, loaded.CachedAt)
	require.Equal(t, "req-saved-101", loaded.RequestID)
	require.Len(t, loaded.Messages, 1)
	require.Equal(t, "persisted context payload", loaded.Messages[0].Text)
	require.Len(t, loaded.Media, 1)

	// Save a second snapshot and age the first one (both preview & raw) past cutoff.
	require.NoError(t, SaveContext(auditDir, 102, src))
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	require.NoError(t, os.Chtimes(savedContextPath(auditDir, 101), oldTime, oldTime))
	require.NoError(t, os.Chtimes(savedRawContextPath(auditDir, 101), oldTime, oldTime))

	removed, err := CleanupSavedContexts(auditDir, time.Now().Add(-7*24*time.Hour))
	require.NoError(t, err)
	require.Equal(t, 2, removed)

	_, ok101, err := LoadSavedContext(auditDir, 101)
	require.NoError(t, err)
	require.False(t, ok101)
	require.False(t, HasSavedRawContextRecord(auditDir, 101))

	_, ok102, err := LoadSavedContext(auditDir, 102)
	require.NoError(t, err)
	require.True(t, ok102)
}

func TestWriteContextZipFromRawUntruncatedAndViewFallback(t *testing.T) {
	pngBytes := []byte{
		0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n',
		0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R',
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89,
	}
	pngDataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes)

	// Prompt intentionally exceeds maxMessageTextRunes (32_000) to prove ZIP export is untruncated.
	hugePrompt := strings.Repeat("A", 36_000) + "-END-MARKER-42"
	reqJSON := `{"input":[{"role":"user","content":[{"type":"input_text","text":"` + hugePrompt + `"},{"type":"input_image","image_url":"` + pngDataURI + `"}]}]}`

	saved := &SavedContextRecord{
		MatchedBy:  "request_id",
		SourceFile: "traffic-audit-node-2026123017.jsonl",
		LineNumber: 9,
		Record: Record{
			Time:      "2026-12-30T17:10:00+08:00",
			Node:      "node-1",
			RequestID: "req-zip-full-1",
			UserEmail: "alice@example.com",
			Method:    "POST",
			Path:      "/v1/responses",
			Model:     "gpt-6.2-sol",
			Status:    400,
			UpstreamCalls: []UpstreamRecord{
				{
					Attempt:        1,
					Method:         "POST",
					URL:            "https://api.openai.com/v1/responses",
					RequestHeaders: map[string]string{"Content-Type": "application/json"},
					RequestBody:    &Body{Size: len(reqJSON), Text: reqJSON},
					Status:         400,
					ResponseBody:   &Body{Size: 32, Text: `{"error":{"code":"cyber_policy"}}`},
				},
			},
		},
	}

	var rawZip bytes.Buffer
	require.NoError(t, WriteContextZipFromRaw(&rawZip, 55, saved))

	entries := readZipEntries(t, rawZip.Bytes())
	require.Contains(t, entries, "report.md")
	require.Contains(t, entries, "prompts.txt")
	require.Contains(t, entries, "request.json")
	require.Contains(t, entries, "response.txt")
	require.Contains(t, entries, "record.json")

	// Untruncated prompt marker must survive intact.
	require.Contains(t, string(entries["prompts.txt"]), "-END-MARKER-42")
	require.NotContains(t, string(entries["prompts.txt"]), "... [truncated]")
	require.Contains(t, string(entries["report.md"]), "req-zip-full-1")
	require.Contains(t, string(entries["response.txt"]), "cyber_policy")

	// Lossless PNG file must be extracted under media/.
	foundPNG := false
	for name, content := range entries {
		if strings.HasPrefix(name, "media/") && strings.HasSuffix(name, ".png") {
			require.Equal(t, pngBytes, content)
			foundPNG = true
		}
	}
	require.True(t, foundPNG, "expected lossless png under media/ in zip")

	// Fallback from preview ContextView also builds a valid ZIP with decoded media.
	previewView, _ := extractContextFromRecord("", saved.SourceFile, saved.LineNumber, saved.MatchedBy, &saved.Record, false)
	var fallbackZip bytes.Buffer
	require.NoError(t, WriteContextZipFromView(&fallbackZip, 55, previewView))
	fbEntries := readZipEntries(t, fallbackZip.Bytes())
	require.Contains(t, fbEntries, "report.md")
	require.Contains(t, fbEntries, "context.json")
	foundFallbackPNG := false
	for name, content := range fbEntries {
		if strings.HasPrefix(name, "media/") && strings.HasSuffix(name, ".png") {
			require.Equal(t, pngBytes, content)
			foundFallbackPNG = true
		}
	}
	require.True(t, foundFallbackPNG, "expected fallback png under media/ in zip")
}

func readZipEntries(t *testing.T, raw []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	require.NoError(t, err)
	out := make(map[string][]byte, len(zr.File))
	for _, f := range zr.File {
		rc, err := f.Open()
		require.NoError(t, err)
		data, err := io.ReadAll(rc)
		require.NoError(t, rc.Close())
		require.NoError(t, err)
		out[f.Name] = data
	}
	return out
}
