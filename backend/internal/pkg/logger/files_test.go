package logger

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRemoveOldLogFilesByAgeAndTotalSize(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.Local)
	// The active file is deliberately given the oldest modTime to prove it is never deleted.
	files := []struct {
		name    string
		ageDays int
		size    int
	}{
		{"sub2api.log", 30, 100},
		{"sub2api-2026-11-20T00-00-00.000.log.gz", 10, 100},
		{"sub2api-2026-11-25T00-00-00.000.log.gz", 5, 100},
		{"sub2api-2026-11-30T00-00-00.000.log", 1, 100},
		{"sub2api-2026-12-01T00-00-00.000.log", 0, 100},
	}
	tests := []struct {
		name          string
		retentionDays int
		maxTotalBytes int64
		kept          []string
	}{
		{
			name: "no limits keep every file",
			kept: []string{
				"sub2api.log",
				"sub2api-2026-11-20T00-00-00.000.log.gz",
				"sub2api-2026-11-25T00-00-00.000.log.gz",
				"sub2api-2026-11-30T00-00-00.000.log",
				"sub2api-2026-12-01T00-00-00.000.log",
			},
		},
		{
			name:          "retention deletes rotated files older than threshold",
			retentionDays: 7,
			kept: []string{
				"sub2api.log",
				"sub2api-2026-11-25T00-00-00.000.log.gz",
				"sub2api-2026-11-30T00-00-00.000.log",
				"sub2api-2026-12-01T00-00-00.000.log",
			},
		},
		{
			name:          "total size deletes least recently written rotated files",
			maxTotalBytes: 300,
			kept: []string{
				"sub2api.log",
				"sub2api-2026-11-30T00-00-00.000.log",
				"sub2api-2026-12-01T00-00-00.000.log",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			activePath := filepath.Join(dir, "sub2api.log")
			for _, f := range files {
				path := filepath.Join(dir, f.name)
				require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("x", f.size)), 0o600))
				modTime := now.AddDate(0, 0, -f.ageDays)
				require.NoError(t, os.Chtimes(path, modTime, modTime))
			}
			require.NoError(t, os.WriteFile(filepath.Join(dir, "unrelated.txt"), []byte(strings.Repeat("x", 1000)), 0o600))
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "traffic-audit"), 0o700))

			removeOldLogFilesForPath(activePath, now, tt.retentionDays, tt.maxTotalBytes)

			remaining, err := listLogFilesForPath(activePath)
			require.NoError(t, err)
			var kept []string
			for _, f := range remaining {
				kept = append(kept, f.Name)
			}
			assert.ElementsMatch(t, tt.kept, kept)
			assert.FileExists(t, filepath.Join(dir, "unrelated.txt"))
		})
	}
}

func TestCleanupLogFilesByCountAndDays(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.Local)
	dir := t.TempDir()
	activePath := filepath.Join(dir, "sub2api.log")

	fixtures := []struct {
		name    string
		ageDays int
	}{
		{"sub2api.log", 10},
		{"sub2api-2026-11-20T00-00-00.000.log.gz", 11},
		{"sub2api-2026-11-28T00-00-00.000.log.gz", 3},
		{"sub2api-2026-11-30T00-00-00.000.log", 1},
	}
	for _, f := range fixtures {
		p := filepath.Join(dir, f.name)
		require.NoError(t, os.WriteFile(p, []byte("log-data"), 0o600))
		mt := now.AddDate(0, 0, -f.ageDays)
		require.NoError(t, os.Chtimes(p, mt, mt))
	}

	res, err := cleanupLogFilesForPath(activePath, "by_count", 2, now)
	require.NoError(t, err)
	assert.Equal(t, 2, res.DeletedCount)
	assert.Empty(t, res.FailedFiles)

	remaining, err := listLogFilesForPath(activePath)
	require.NoError(t, err)
	var names []string
	for _, f := range remaining {
		names = append(names, f.Name)
	}
	assert.Equal(t, []string{"sub2api.log", "sub2api-2026-11-30T00-00-00.000.log"}, names)

	// Invalid mode and value should error.
	_, err = cleanupLogFilesForPath(activePath, "bad", 1, now)
	assert.Error(t, err)
	_, err = cleanupLogFilesForPath(activePath, "by_days", 0, now)
	assert.Error(t, err)
}
