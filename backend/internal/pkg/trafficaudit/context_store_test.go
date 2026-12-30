//go:build unit

package trafficaudit

import (
	"os"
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
			{ID: "media_1", Role: "request", Name: "img.png", MimeType: "image/png", SizeBytes: 128, DataURI: "data:image/png;base64,AAAA"},
		},
	}
	require.NoError(t, SaveContext(auditDir, 101, src))

	loaded, ok, err := LoadSavedContext(auditDir, 101)
	require.NoError(t, err)
	require.True(t, ok)
	require.NotNil(t, loaded)
	require.True(t, loaded.Found)
	require.True(t, loaded.Cached)
	require.Equal(t, ContextStatusReady, loaded.StatusState)
	require.NotEmpty(t, loaded.CachedAt)
	require.Equal(t, "req-saved-101", loaded.RequestID)
	require.Len(t, loaded.Messages, 1)
	require.Equal(t, "persisted context payload", loaded.Messages[0].Text)
	require.Len(t, loaded.Media, 1)
	require.Equal(t, "data:image/png;base64,AAAA", loaded.Media[0].DataURI)

	// Save a second snapshot and age the first one past cutoff.
	require.NoError(t, SaveContext(auditDir, 102, src))
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	require.NoError(t, os.Chtimes(savedContextPath(auditDir, 101), oldTime, oldTime))

	removed, err := CleanupSavedContexts(auditDir, time.Now().Add(-7*24*time.Hour))
	require.NoError(t, err)
	require.Equal(t, 1, removed)

	_, ok101, err := LoadSavedContext(auditDir, 101)
	require.NoError(t, err)
	require.False(t, ok101)

	_, ok102, err := LoadSavedContext(auditDir, 102)
	require.NoError(t, err)
	require.True(t, ok102)
}
