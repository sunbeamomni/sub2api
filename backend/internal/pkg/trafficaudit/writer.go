package trafficaudit

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	// DirName is the folder under the server log directory that holds audit files.
	DirName = "traffic-audit"

	filePrefix     = "traffic-audit-"
	hourLayout     = "2006010215"
	plainExt       = ".jsonl"
	compressingExt = ".jsonl.compressing"
	zstdExt        = ".jsonl.zst"
	legacyGzipExt  = ".jsonl.gz"
	maintainEvery  = time.Minute

	// zstdMinWindowSize and zstdMaxWindowSize bound the sliding window for
	// hourly archive compression. Capping at 64 MiB keeps peak encoder RAM
	// predictable and stays well within standard `zstd -d` / `zstdcat`'s
	// default 128 MiB decode window (zero extra CLI flags required), while
	// capturing multi-turn conversation repetition across an entire hour.
	zstdMinWindowSize = 1 << 20  // 1 MiB
	zstdMaxWindowSize = 64 << 20 // 64 MiB
)

var errWriterClosed = errors.New("traffic audit writer is closed")

// fileNamePattern matches traffic-audit-<node>-<YYYYMMDDHH>[.<part>]<ext>.
var fileNamePattern = regexp.MustCompile(`^traffic-audit-(.+)-(\d{10})(?:\.(\d+))?(\.jsonl(?:\.compressing|\.zst|\.gz)?)$`)

func isCompressedExt(ext string) bool {
	return ext == zstdExt || ext == legacyGzipExt
}

type auditFile struct {
	node string
	hour string
	part int
	ext  string
}

func parseFileName(name string) (auditFile, bool) {
	match := fileNamePattern.FindStringSubmatch(name)
	if match == nil {
		return auditFile{}, false
	}
	if _, err := time.Parse(hourLayout, match[2]); err != nil {
		return auditFile{}, false
	}
	file := auditFile{node: match[1], hour: match[2], ext: match[4]}
	if match[3] != "" {
		part, err := strconv.Atoi(match[3])
		if err != nil {
			return auditFile{}, false
		}
		file.part = part
	}
	return file, true
}

// Writer appends JSONL records to the active file of the current hour,
// splits files on size threshold, summarizes undecryptable encrypted_content
// fields, deduplicates repeated large base64 payloads per file (losslessly),
// compresses finished files to zstd, and prunes compressed archives (both .zst
// and legacy .gz) by age and total folder size.
//
// Files are named traffic-audit-<node>-<YYYYMMDDHH>[.<part>].jsonl in local
// time. On Unix, the writer holds a non-blocking flock on its active .jsonl
// file so overlapping blue-green reload workers on the same host never
// compress each other's active file, while crash leftovers are still claimed
// once the kernel releases the lock.
type Writer struct {
	dir    string
	node   string
	now    func() time.Time
	limits func() Limits

	mu         sync.Mutex
	file       *os.File
	name       string
	hour       string
	size       int64
	seenBase64 base64DedupSet
	closed     bool

	stop chan struct{}
	done chan struct{}
}

// NewWriter creates a traffic audit writer targeting dir for node.
func NewWriter(dir, node string, now func() time.Time, limits func() Limits) *Writer {
	if now == nil {
		now = time.Now
	}
	if limits == nil {
		limits = func() Limits { return Limits{} }
	}
	return &Writer{
		dir:    dir,
		node:   fileSafeNode(node),
		now:    now,
		limits: limits,
	}
}

// Dir returns the directory where this writer stores audit files.
func (w *Writer) Dir() string {
	return w.dir
}

// Node returns the sanitized node identifier stamped into filenames and records.
func (w *Writer) Node() string {
	return w.node
}

func fileSafeNode(node string) string {
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			return r
		default:
			return '_'
		}
	}, strings.TrimSpace(node))
	if safe == "" {
		return "node"
	}
	return safe
}

// Write appends one pre-encoded JSON record line to the current file, rotating
// when the hour changes or adding the line would exceed MaxFileBytes (a single
// line larger than MaxFileBytes gets a file of its own).
func (w *Writer) Write(line []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errWriterClosed
	}
	hour := w.now().Format(hourLayout)
	maxBytes := w.limits().MaxFileBytes
	full := maxBytes > 0 && w.size > 0 && w.size+int64(len(line))+1 > maxBytes
	if w.file != nil && (w.hour != hour || full) {
		w.closeFileLocked()
	}
	if w.file == nil {
		if err := w.openLocked(hour); err != nil {
			return err
		}
	}
	return w.writeLineLocked(line)
}

// WriteRecord compacts rec (summarizing encrypted_content and deduplicating
// large base64 payloads against the active file), encodes it as JSON, and
// appends it to the active file. Rotation resets the per-file base64 dedup
// table before compacting so every file remains 100% self-contained.
func (w *Writer) WriteRecord(rec *Record) error {
	if rec == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errWriterClosed
	}

	hour := w.now().Format(hourLayout)
	if w.file != nil && w.hour != hour {
		w.closeFileLocked()
	}

	maxBytes := w.limits().MaxFileBytes
	var (
		line    []byte
		pending map[[32]byte]struct{}
		err     error
	)

	if w.file != nil && maxBytes > 0 && w.size > 0 {
		// Trial-compact a shallow copy first so if the encoded line would
		// overflow MaxFileBytes we can rotate and re-compact the untouched
		// record against the fresh file's empty dedup set.
		trial := cloneRecordForCompaction(rec)
		pending = compactRecord(trial, &w.seenBase64)
		line, err = json.Marshal(trial)
		if err != nil {
			return err
		}
		if w.size+int64(len(line))+1 > maxBytes {
			w.closeFileLocked()
			pending = nil
			line = nil
		}
	}

	if w.file == nil {
		if err := w.openLocked(hour); err != nil {
			return err
		}
	}
	if line == nil {
		pending = compactRecord(rec, &w.seenBase64)
		line, err = json.Marshal(rec)
		if err != nil {
			return err
		}
	}
	if err := w.writeLineLocked(line); err != nil {
		return err
	}
	w.seenBase64.commit(pending)
	return nil
}

func (w *Writer) writeLineLocked(line []byte) error {
	written, err := w.file.Write(line)
	w.size += int64(written)
	if err != nil {
		return err
	}
	written, err = w.file.Write([]byte{'\n'})
	w.size += int64(written)
	return err
}

// openLocked creates a brand-new .jsonl file for hour numbered after all
// existing files for this node and hour, retrying with part++ if another
// overlapping worker (e.g. during blue-green reload) wins the O_EXCL race.
func (w *Writer) openLocked(hour string) error {
	if err := os.MkdirAll(w.dir, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return err
	}
	part := 0
	for _, entry := range entries {
		file, ok := parseFileName(entry.Name())
		if ok && file.node == w.node && file.hour == hour {
			part = max(part, file.part+1)
		}
	}
	for {
		name := filePrefix + w.node + "-" + hour + plainExt
		if part > 0 {
			name = filePrefix + w.node + "-" + hour + "." + strconv.Itoa(part) + plainExt
		}
		file, err := os.OpenFile(filepath.Join(w.dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
		if errors.Is(err, os.ErrExist) {
			part++
			continue
		}
		if err != nil {
			return err
		}
		if err := tryLockOpenFile(file); err != nil {
			_ = file.Close()
			if errors.Is(err, errFileLocked) {
				part++
				continue
			}
			return err
		}
		w.file, w.name, w.hour, w.size = file, name, hour, 0
		w.seenBase64.reset()
		return nil
	}
}

func (w *Writer) closeFileLocked() {
	if w.file == nil {
		w.seenBase64.reset()
		return
	}
	if err := w.file.Close(); err != nil {
		slog.Error("traffic_audit_write_failed", "error", err)
	}
	w.file, w.name, w.hour, w.size = nil, "", "", 0
	w.seenBase64.reset()
}

// Maintain closes any active file from a past hour, compresses finished files
// owned by this node (including leftovers from crashed processes, while
// skipping files actively locked by an overlapping blue-green worker), and
// prunes compressed archives past retention or total size limits.
func (w *Writer) Maintain() {
	now := w.now()
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	if w.hour != now.Format(hourLayout) {
		w.closeFileLocked()
	}
	claimed := w.claimFinishedLocked()
	w.mu.Unlock()

	for _, path := range claimed {
		if err := compressFile(path); err != nil && !errors.Is(err, errFileLocked) && !errors.Is(err, os.ErrNotExist) {
			slog.Error("traffic_audit_compression_failed", "path", path, "error", err)
		}
	}
	w.prune(now)
}

func (w *Writer) claimFinishedLocked() []string {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Error("traffic_audit_compression_failed", "dir", w.dir, "error", err)
		}
		return nil
	}
	names := make(map[string]bool, len(entries))
	for _, entry := range entries {
		names[entry.Name()] = true
	}
	var claimed []string
	for _, entry := range entries {
		name := entry.Name()
		file, ok := parseFileName(name)
		if entry.IsDir() || !ok || file.node != w.node {
			continue
		}
		if file.ext == compressingExt {
			claimed = append(claimed, filepath.Join(w.dir, name))
			continue
		}
		stem, plain := strings.CutSuffix(name, plainExt)
		if !plain || name == w.name || names[stem+compressingExt] {
			continue
		}
		src := filepath.Join(w.dir, name)
		// Skip files currently held open by another live worker (e.g. blue-green drain).
		if !canClaimFile(src) {
			continue
		}
		target := filepath.Join(w.dir, stem+compressingExt)
		if err := os.Rename(src, target); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				slog.Error("traffic_audit_compression_failed", "path", src, "error", err)
			}
			continue
		}
		claimed = append(claimed, target)
	}
	return claimed
}

// compressFile compresses a .compressing file into its .jsonl.zst sibling
// using Zstandard with an adaptive sliding window (up to 64 MiB) and deletes
// the source. A non-blocking lock on src prevents overlapping workers from
// double-compressing the same file. If dst already exists (e.g. clock stepped
// backward), the new data is appended as another Zstandard frame (RFC 8878).
func compressFile(src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	if err := tryLockOpenFile(in); err != nil {
		_ = in.Close()
		return err
	}
	defer func() { _ = in.Close() }()

	var srcSize int64
	if info, statErr := in.Stat(); statErr == nil {
		srcSize = info.Size()
	}

	dst := strings.TrimSuffix(src, compressingExt) + zstdExt
	if _, err := os.Stat(dst); err == nil {
		file, err := os.OpenFile(dst, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if err := zstdReaderInto(file, in, srcSize); err != nil {
			_ = file.Close()
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
		_ = in.Close()
		return os.Remove(src)
	}
	tmp := dst + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := zstdReaderInto(file, in, srcSize); err != nil {
		_ = file.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	_ = in.Close()
	return os.Remove(src)
}

func zstdWindowForSize(srcSize int64) int {
	win := zstdMinWindowSize
	for int64(win) < srcSize && win < zstdMaxWindowSize {
		win <<= 1
	}
	return win
}

func zstdReaderInto(file *os.File, in io.Reader, srcSize int64) error {
	zw, err := zstd.NewWriter(
		file,
		zstd.WithEncoderLevel(zstd.SpeedBetterCompression),
		zstd.WithWindowSize(zstdWindowForSize(srcSize)),
		zstd.WithEncoderConcurrency(1),
	)
	if err != nil {
		return err
	}
	if _, err := io.Copy(zw, in); err != nil {
		_ = zw.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return file.Sync()
}

// prune deletes compressed archives (of any node) past RetentionDays, and then
// the oldest archives while total traffic audit bytes exceed MaxTotalBytes.
// Active .jsonl and .compressing files count toward the total size limit but
// are never deleted.
func (w *Writer) prune(now time.Time) {
	limits := w.limits()
	if limits.RetentionDays <= 0 && limits.MaxTotalBytes <= 0 {
		return
	}
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Error("traffic_audit_cleanup_failed", "dir", w.dir, "error", err)
		}
		return
	}
	type archive struct {
		name string
		file auditFile
		size int64
	}
	var archives []archive
	var total int64
	cutoff := now.AddDate(0, 0, -limits.RetentionDays)
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || !strings.HasPrefix(entry.Name(), filePrefix) {
			continue
		}
		total += info.Size()
		file, ok := parseFileName(entry.Name())
		if !ok || !isCompressedExt(file.ext) {
			continue
		}
		hour, err := time.ParseInLocation(hourLayout, file.hour, now.Location())
		if err != nil {
			continue
		}
		if limits.RetentionDays > 0 && !hour.Add(time.Hour).After(cutoff) {
			if w.remove(entry.Name()) {
				total -= info.Size()
			}
			continue
		}
		archives = append(archives, archive{name: entry.Name(), file: file, size: info.Size()})
	}
	if limits.MaxTotalBytes <= 0 || total <= limits.MaxTotalBytes {
		return
	}
	slices.SortFunc(archives, func(a, b archive) int {
		return cmp.Or(strings.Compare(a.file.hour, b.file.hour), cmp.Compare(a.file.part, b.file.part))
	})
	for _, archive := range archives {
		if total <= limits.MaxTotalBytes {
			return
		}
		if w.remove(archive.name) {
			total -= archive.size
		}
	}
}

func (w *Writer) remove(name string) bool {
	err := os.Remove(filepath.Join(w.dir, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Error("traffic_audit_cleanup_failed", "file", name, "error", err)
		return false
	}
	return true
}

// Stats returns the count and total size in bytes of traffic audit files in dir.
func (w *Writer) Stats() (int, int64) {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return 0, 0
	}
	count := 0
	var total int64
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || !strings.HasPrefix(entry.Name(), filePrefix) {
			continue
		}
		if _, ok := parseFileName(entry.Name()); !ok {
			continue
		}
		count++
		total += info.Size()
	}
	return count, total
}

func (w *Writer) start() {
	w.stop = make(chan struct{})
	w.done = make(chan struct{})
	go func() {
		defer close(w.done)
		ticker := time.NewTicker(maintainEvery)
		defer ticker.Stop()
		w.Maintain()
		for {
			select {
			case <-w.stop:
				return
			case <-ticker.C:
				w.Maintain()
			}
		}
	}()
}

// Close stops background maintenance and closes the active file.
func (w *Writer) Close() {
	if w.stop != nil {
		close(w.stop)
		<-w.done
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closeFileLocked()
	w.closed = true
}

var (
	activeWriter atomic.Pointer[Writer]
	auditEnabled atomic.Bool
)

// SetEnabled publishes the runtime traffic audit switch to the gateway hot path.
func SetEnabled(enabled bool) {
	auditEnabled.Store(enabled)
}

// Enabled reports whether traffic audit recording is currently enabled.
func Enabled() bool {
	return auditEnabled.Load()
}

// Start opens the global traffic audit writer in dir and starts its background
// maintenance loop. Empty dir keeps traffic audit unavailable.
func Start(dir, node string, limits func() Limits) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return
	}
	w := NewWriter(dir, node, time.Now, limits)
	w.start()
	if previous := activeWriter.Swap(w); previous != nil {
		previous.Close()
	}
}

// Close stops the active writer opened by Start.
func Close() {
	if w := activeWriter.Swap(nil); w != nil {
		w.Close()
	}
}

// Available reports whether a traffic audit writer is initialized and ready.
func Available() bool {
	return activeWriter.Load() != nil
}

// CurrentStatus returns the current audit directory, node name, and disk usage.
func CurrentStatus() Status {
	w := activeWriter.Load()
	if w == nil {
		return Status{Available: false}
	}
	count, total := w.Stats()
	return Status{
		Available: true,
		AuditDir:  w.Dir(),
		Node:      w.Node(),
		FileCount: count,
		TotalSize: total,
	}
}
