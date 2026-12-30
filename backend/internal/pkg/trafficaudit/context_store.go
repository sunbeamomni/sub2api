package trafficaudit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	riskContextSubdir          = "risk-context"
	riskContextFilePrefix      = "log-"
	riskContextFileExt         = ".json.zst"
	maxSavedContextDecodeBytes = 128 << 20 // 128 MiB guard when loading persisted snapshot
)

// ResolveAuditDir resolves the effective traffic-audit directory, falling back
// to CurrentStatus().AuditDir when auditDir is empty.
func ResolveAuditDir(auditDir string) (string, bool) {
	auditDir = strings.TrimSpace(auditDir)
	if auditDir != "" {
		return auditDir, true
	}
	status := CurrentStatus()
	if !status.Available || strings.TrimSpace(status.AuditDir) == "" {
		return "", false
	}
	return status.AuditDir, true
}

func savedContextDir(auditDir string) string {
	return filepath.Join(auditDir, riskContextSubdir)
}

func savedContextPath(auditDir string, logID int64) string {
	return filepath.Join(savedContextDir(auditDir), fmt.Sprintf("%s%d%s", riskContextFilePrefix, logID, riskContextFileExt))
}

// LoadSavedContext loads a previously extracted risk-control ContextView
// snapshot from <auditDir>/risk-context/log-<id>.json.zst.
// Returns (nil, false, nil) when no snapshot exists yet.
func LoadSavedContext(auditDir string, logID int64) (*ContextView, bool, error) {
	if logID <= 0 {
		return nil, false, nil
	}
	dir, ok := ResolveAuditDir(auditDir)
	if !ok {
		return nil, false, nil
	}
	path := savedContextPath(dir, logID)
	rawCompressed, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read saved risk context %d: %w", logID, err)
	}

	dec, err := zstd.NewReader(bytes.NewReader(rawCompressed))
	if err != nil {
		return nil, false, fmt.Errorf("open zstd reader for saved risk context %d: %w", logID, err)
	}
	defer dec.Close()

	plain, err := io.ReadAll(io.LimitReader(dec, maxSavedContextDecodeBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("decompress saved risk context %d: %w", logID, err)
	}
	if len(plain) > maxSavedContextDecodeBytes {
		return nil, false, fmt.Errorf("saved risk context %d exceeds decode limit", logID)
	}

	var view ContextView
	if err := json.Unmarshal(plain, &view); err != nil {
		return nil, false, fmt.Errorf("decode saved risk context %d: %w", logID, err)
	}
	view.Available = true
	view.Cached = true
	if view.Found {
		view.StatusState = ContextStatusReady
	} else if view.StatusState == "" {
		view.StatusState = ContextStatusNotFound
	}
	return &view, true, nil
}

// SaveContext atomically persists a found ContextView snapshot into
// <auditDir>/risk-context/log-<id>.json.zst so future admin views return in
// milliseconds and survive hourly log archival/deletion.
func SaveContext(auditDir string, logID int64, view *ContextView) error {
	if logID <= 0 || view == nil || !view.Found {
		return nil
	}
	dir, ok := ResolveAuditDir(auditDir)
	if !ok {
		return nil
	}
	storeDir := savedContextDir(dir)
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		return fmt.Errorf("create risk context dir: %w", err)
	}

	snapshot := *view
	snapshot.Available = true
	snapshot.Found = true
	snapshot.StatusState = ContextStatusReady
	snapshot.Cached = true
	if snapshot.CachedAt == "" {
		snapshot.CachedAt = time.Now().Format(time.RFC3339)
	}

	plain, err := json.Marshal(&snapshot)
	if err != nil {
		return fmt.Errorf("marshal risk context %d: %w", logID, err)
	}

	tmp, err := os.CreateTemp(storeDir, fmt.Sprintf("%s%d-*.tmp", riskContextFilePrefix, logID))
	if err != nil {
		return fmt.Errorf("create temp risk context file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp risk context file: %w", err)
	}

	enc, err := zstd.NewWriter(tmp, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("create zstd writer: %w", err)
	}
	if _, err := enc.Write(plain); err != nil {
		_ = enc.Close()
		_ = tmp.Close()
		return fmt.Errorf("compress risk context %d: %w", logID, err)
	}
	if err := enc.Close(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("finish zstd risk context %d: %w", logID, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp risk context %d: %w", logID, err)
	}

	finalPath := savedContextPath(dir, logID)
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return fmt.Errorf("commit risk context %d: %w", logID, err)
	}
	cleanupTmp = false
	return nil
}

// CleanupSavedContexts deletes persisted risk-context snapshots whose mtime is
// strictly before olderThan, keeping disk usage bounded to moderation log
// hit retention.
func CleanupSavedContexts(auditDir string, olderThan time.Time) (int, error) {
	if olderThan.IsZero() {
		return 0, nil
	}
	dir, ok := ResolveAuditDir(auditDir)
	if !ok {
		return 0, nil
	}
	storeDir := savedContextDir(dir)
	entries, err := os.ReadDir(storeDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("read risk context dir: %w", err)
	}

	removed := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, riskContextFilePrefix) || !strings.HasSuffix(name, riskContextFileExt) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(olderThan) {
			if err := os.Remove(filepath.Join(storeDir, name)); err == nil {
				removed++
			}
		}
	}
	return removed, nil
}
