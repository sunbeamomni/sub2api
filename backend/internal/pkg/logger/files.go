package logger

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.uber.org/zap"
)

// LogFileInfo describes one server log file in the server log directory.
type LogFileInfo struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
	Active  bool      `json:"active"`
}

// CleanupResult summarizes a manual server log file cleanup operation.
type CleanupResult struct {
	DeletedCount int      `json:"deleted_count"`
	FreedBytes   int64    `json:"freed_bytes"`
	FailedFiles  []string `json:"failed_files"`
}

func serverLogPrefixAndExt(logFilePath string) (string, string) {
	base := filepath.Base(strings.TrimSpace(logFilePath))
	if base == "" || base == "." || base == string(filepath.Separator) {
		base = defaultLogFilename
	}
	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext)
	return prefix, ext
}

// isServerLogFile reports whether name is the active server log file or one of
// lumberjack's rotated backups (e.g. sub2api.log, sub2api-2026-12-01T...log,
// sub2api-2026-12-01T...log.gz).
func isServerLogFile(name, activeBase, prefix, ext string) bool {
	if name == activeBase {
		return true
	}
	if !strings.HasPrefix(name, prefix+"-") {
		return false
	}
	if ext == "" {
		return true
	}
	return strings.HasSuffix(name, ext) || strings.HasSuffix(name, ext+".gz")
}

// ListLogFiles returns all server log files in the configured log directory,
// with the active log file first and rotated backups sorted newest first.
func ListLogFiles() ([]LogFileInfo, error) {
	return listLogFilesForPath(LogFilePath())
}

func listLogFilesForPath(activeLogPath string) ([]LogFileInfo, error) {
	activeLogPath = strings.TrimSpace(activeLogPath)
	if activeLogPath == "" {
		return nil, nil
	}
	dir := filepath.Dir(activeLogPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []LogFileInfo{}, nil
		}
		return nil, err
	}
	activeBase := filepath.Base(activeLogPath)
	prefix, ext := serverLogPrefixAndExt(activeLogPath)
	files := make([]LogFileInfo, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !isServerLogFile(name, activeBase, prefix, ext) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files = append(files, LogFileInfo{
			Name:    name,
			Size:    info.Size(),
			ModTime: info.ModTime(),
			Active:  name == activeBase,
		})
	}
	slices.SortFunc(files, func(a, b LogFileInfo) int {
		if a.Active != b.Active {
			if a.Active {
				return -1
			}
			return 1
		}
		return cmp.Or(b.ModTime.Compare(a.ModTime), strings.Compare(b.Name, a.Name))
	})
	return files, nil
}

// RemoveOldLogFiles deletes rotated server log files not written to for longer
// than retentionDays, and then the least recently written ones while the total
// size exceeds maxTotalBytes. The active log file is never deleted. A limit of
// 0 disables its rule.
func RemoveOldLogFiles(now time.Time, retentionDays int, maxTotalBytes int64) (int, int64) {
	return removeOldLogFilesForPath(LogFilePath(), now, retentionDays, maxTotalBytes)
}

func removeOldLogFilesForPath(activeLogPath string, now time.Time, retentionDays int, maxTotalBytes int64) (int, int64) {
	if retentionDays <= 0 && maxTotalBytes <= 0 {
		return 0, 0
	}
	files, err := listLogFilesForPath(activeLogPath)
	if err != nil {
		L().Error("server_log_cleanup_failed", zap.Error(err))
		return 0, 0
	}
	// Oldest modified first so both age and size rules evict oldest backups first.
	slices.SortFunc(files, func(a, b LogFileInfo) int {
		return cmp.Or(a.ModTime.Compare(b.ModTime), strings.Compare(a.Name, b.Name))
	})
	var total int64
	for _, file := range files {
		total += file.Size
	}
	dir := filepath.Dir(activeLogPath)
	cutoff := now.AddDate(0, 0, -retentionDays)
	removed := 0
	var freed int64
	for _, file := range files {
		expired := retentionDays > 0 && file.ModTime.Before(cutoff)
		oversized := maxTotalBytes > 0 && total > maxTotalBytes
		if !expired && !oversized {
			break
		}
		if file.Active {
			continue
		}
		path := filepath.Join(dir, file.Name)
		if err := os.Remove(path); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				L().Error("server_log_cleanup_failed", zap.String("file", file.Name), zap.Error(err))
				continue
			}
		}
		total -= file.Size
		freed += file.Size
		removed++
	}
	if removed > 0 {
		L().Info("server_log_cleanup_completed", zap.Int("removed_count", removed), zap.Int64("freed_bytes", freed))
	}
	return removed, freed
}

// CleanupLogFiles manually deletes rotated server log files by count (keeping
// the newest `value` files) or by age (deleting files older than `value` days).
// The active log file is never deleted.
func CleanupLogFiles(mode string, value int, now time.Time) (*CleanupResult, error) {
	return cleanupLogFilesForPath(LogFilePath(), mode, value, now)
}

func cleanupLogFilesForPath(activeLogPath, mode string, value int, now time.Time) (*CleanupResult, error) {
	if mode != "by_count" && mode != "by_days" {
		return nil, fmt.Errorf("invalid cleanup mode: %q (must be by_count or by_days)", mode)
	}
	if value < 1 {
		return nil, fmt.Errorf("cleanup value must be a positive integer")
	}
	if strings.TrimSpace(activeLogPath) == "" {
		return nil, fmt.Errorf("log directory not configured")
	}
	files, err := listLogFilesForPath(activeLogPath)
	if err != nil {
		return nil, err
	}
	var toDelete []LogFileInfo
	switch mode {
	case "by_count":
		// files are sorted active-first, then newest ModTime first.
		for i, f := range files {
			if i < value || f.Active {
				continue
			}
			toDelete = append(toDelete, f)
		}
	case "by_days":
		cutoff := now.AddDate(0, 0, -value)
		for _, f := range files {
			if f.Active {
				continue
			}
			if f.ModTime.Before(cutoff) {
				toDelete = append(toDelete, f)
			}
		}
	}

	dir := filepath.Dir(activeLogPath)
	result := &CleanupResult{
		FailedFiles: []string{},
	}
	for _, f := range toDelete {
		if err := os.Remove(filepath.Join(dir, f.Name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			result.FailedFiles = append(result.FailedFiles, f.Name)
			continue
		}
		result.DeletedCount++
		result.FreedBytes += f.Size
	}
	return result, nil
}
