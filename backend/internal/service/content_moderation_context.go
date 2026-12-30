package service

import (
	"bytes"
	"context"
	"log/slog"
	"strconv"
	"strings"
	"time"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/trafficaudit"
)

const (
	maxAutoBanWhitelistEntries      = 1000
	trafficContextBackgroundTimeout = 3 * time.Minute
	trafficContextAutoInitialDelay  = 2 * time.Second
	trafficContextAutoRetryDelay    = 8 * time.Second
	trafficContextMaxWorkers        = 2
	trafficContextMissCacheTTL      = 60 * time.Second
	trafficContextMissCacheMaxSize  = 512
)

type contentModerationLogGetter interface {
	GetLogByID(ctx context.Context, id int64) (*ContentModerationLog, error)
}

type contextFetchMissEntry struct {
	statusState string
	message     string
	expiresAt   time.Time
}

// GetLogTrafficContext returns the persisted traffic-audit context snapshot
// for moderation log id immediately when available, or kicks off a background
// extraction job (returning status_state="pending" immediately so HTTP requests
// never hit proxy 524 timeouts when scanning multi-GB hourly files).
func (s *ContentModerationService) GetLogTrafficContext(ctx context.Context, id int64, refresh bool) (*trafficaudit.ContextView, error) {
	return s.getLogTrafficContextFromDir(ctx, id, s.contextAuditDirOverride, refresh)
}

func (s *ContentModerationService) getLogTrafficContextFromDir(ctx context.Context, id int64, auditDir string, refresh bool) (*trafficaudit.ContextView, error) {
	if s == nil || s.repo == nil {
		return nil, infraerrors.ServiceUnavailable("CONTENT_MODERATION_UNAVAILABLE", "Content moderation repository is unavailable")
	}
	if id <= 0 {
		return nil, infraerrors.BadRequest("INVALID_LOG_ID", "Invalid moderation log id")
	}
	getter, ok := s.repo.(contentModerationLogGetter)
	if !ok {
		return nil, infraerrors.ServiceUnavailable("CONTENT_MODERATION_UNAVAILABLE", "Moderation log lookup is not supported")
	}
	logRow, err := getter.GetLogByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if logRow == nil {
		return nil, infraerrors.NotFound("MODERATION_LOG_NOT_FOUND", "Moderation log not found")
	}

	resolvedDir, available := trafficaudit.ResolveAuditDir(auditDir)
	if !available {
		return &trafficaudit.ContextView{
			Available:   false,
			Found:       false,
			StatusState: trafficaudit.ContextStatusNotFound,
			RequestID:   logRow.RequestID,
			Message:     "traffic audit directory is not configured on this node",
		}, nil
	}

	if !refresh {
		saved, hit, loadErr := trafficaudit.LoadSavedContext(resolvedDir, id)
		if loadErr != nil {
			slog.Warn("content_moderation.load_saved_context_failed", "log_id", id, "error", loadErr)
		} else if hit && saved != nil && saved.Found {
			return saved, nil
		}

		if miss, ok := s.lookupContextFetchMiss(id); ok {
			return &trafficaudit.ContextView{
				Available:   true,
				AuditDir:    resolvedDir,
				Found:       false,
				StatusState: miss.statusState,
				RequestID:   logRow.RequestID,
				Message:     miss.message,
			}, nil
		}
	} else {
		s.clearContextFetchMiss(id)
	}

	s.startBackgroundContextFetch(logRow, resolvedDir, false)
	return &trafficaudit.ContextView{
		Available:   true,
		AuditDir:    resolvedDir,
		Found:       false,
		StatusState: trafficaudit.ContextStatusPending,
		RequestID:   logRow.RequestID,
		Message:     "extracting full request context from local traffic audit files in background",
	}, nil
}

// ExportLogTrafficContextZip builds a downloadable ZIP evidence bundle
// (preferring the untruncated raw archive log-<id>.raw.json.zst, with graceful
// fallback to log-<id>.json.zst). Never blocks to scan multi-GB hourly files.
func (s *ContentModerationService) ExportLogTrafficContextZip(ctx context.Context, id int64) (string, []byte, error) {
	return s.exportLogTrafficContextZipFromDir(ctx, id, s.contextAuditDirOverride)
}

func (s *ContentModerationService) exportLogTrafficContextZipFromDir(ctx context.Context, id int64, auditDir string) (string, []byte, error) {
	if s == nil || s.repo == nil {
		return "", nil, infraerrors.ServiceUnavailable("CONTENT_MODERATION_UNAVAILABLE", "Content moderation repository is unavailable")
	}
	if id <= 0 {
		return "", nil, infraerrors.BadRequest("INVALID_LOG_ID", "Invalid moderation log id")
	}
	getter, ok := s.repo.(contentModerationLogGetter)
	if !ok {
		return "", nil, infraerrors.ServiceUnavailable("CONTENT_MODERATION_UNAVAILABLE", "Moderation log lookup is not supported")
	}
	logRow, err := getter.GetLogByID(ctx, id)
	if err != nil {
		return "", nil, err
	}
	if logRow == nil {
		return "", nil, infraerrors.NotFound("MODERATION_LOG_NOT_FOUND", "Moderation log not found")
	}

	resolvedDir, available := trafficaudit.ResolveAuditDir(auditDir)
	if !available {
		return "", nil, infraerrors.NotFound("TRAFFIC_AUDIT_UNAVAILABLE", "Traffic audit directory is not configured on this node")
	}

	var buf bytes.Buffer
	if rawSaved, hit, loadErr := trafficaudit.LoadSavedRawContextRecord(resolvedDir, id); loadErr != nil {
		slog.Warn("content_moderation.load_raw_context_failed", "log_id", id, "error", loadErr)
	} else if hit && rawSaved != nil {
		if err := trafficaudit.WriteContextZipFromRaw(&buf, id, rawSaved); err != nil {
			return "", nil, err
		}
		reqID := strings.TrimSpace(rawSaved.Record.RequestID)
		if reqID == "" {
			reqID = logRow.RequestID
		}
		return trafficaudit.BuildContextBundleFilename(id, reqID), buf.Bytes(), nil
	}

	if viewSaved, hit, loadErr := trafficaudit.LoadSavedContext(resolvedDir, id); loadErr != nil {
		slog.Warn("content_moderation.load_saved_context_failed", "log_id", id, "error", loadErr)
	} else if hit && viewSaved != nil && viewSaved.Found {
		if err := trafficaudit.WriteContextZipFromView(&buf, id, viewSaved); err != nil {
			return "", nil, err
		}
		reqID := strings.TrimSpace(viewSaved.RequestID)
		if reqID == "" {
			reqID = logRow.RequestID
		}
		return trafficaudit.BuildContextBundleFilename(id, reqID), buf.Bytes(), nil
	}

	// Not cached yet: trigger non-blocking background extraction so caller never hits 524.
	s.startBackgroundContextFetch(logRow, resolvedDir, false)
	return "", nil, infraerrors.Conflict("CONTEXT_NOT_READY", "Full context is being extracted in the background; please retry shortly")
}

// scheduleTrafficContextCapture triggers an automatic background capture right
// after a flagged risk-control log is persisted, while the current hour's
// traffic-audit file is still uncompressed plain JSONL and hot in page cache.
func (s *ContentModerationService) scheduleTrafficContextCapture(log *ContentModerationLog) {
	if s == nil || log == nil || log.ID <= 0 || s.stopped() {
		return
	}
	if !isRiskControlHitLog(log) {
		return
	}
	auditDir := s.contextAuditDirOverride
	if auditDir == "" {
		if !trafficaudit.Enabled() {
			return
		}
		resolved, ok := trafficaudit.ResolveAuditDir("")
		if !ok {
			return
		}
		auditDir = resolved
	}
	logCopy := *log
	s.startBackgroundContextFetch(&logCopy, auditDir, true)
}

func isRiskControlHitLog(log *ContentModerationLog) bool {
	if log == nil {
		return false
	}
	if log.Flagged {
		return true
	}
	switch log.Action {
	case ContentModerationActionBlock,
		ContentModerationActionKeywordBlock,
		ContentModerationActionHashBlock,
		ContentModerationActionCyberPolicy,
		ContentModerationActionClaudeSafeguard,
		ContentModerationActionOpenAISafety,
		ContentModerationActionImageSafety:
		return true
	default:
		return false
	}
}

func (s *ContentModerationService) startBackgroundContextFetch(logRow *ContentModerationLog, auditDir string, isAutoCapture bool) {
	if s == nil || logRow == nil || logRow.ID <= 0 || s.stopped() {
		return
	}

	s.contextFetchMu.Lock()
	if s.stopped() {
		s.contextFetchMu.Unlock()
		return
	}
	if s.contextFetchInFlight == nil {
		s.contextFetchInFlight = make(map[int64]struct{})
	}
	if _, already := s.contextFetchInFlight[logRow.ID]; already {
		s.contextFetchMu.Unlock()
		return
	}
	if s.contextFetchSem == nil {
		s.contextFetchSem = make(chan struct{}, trafficContextMaxWorkers)
	}
	sem := s.contextFetchSem
	s.contextFetchInFlight[logRow.ID] = struct{}{}
	s.contextFetchWg.Add(1)
	s.contextFetchMu.Unlock()

	rowCopy := *logRow
	go func() {
		defer s.contextFetchWg.Done()
		defer func() {
			s.contextFetchMu.Lock()
			delete(s.contextFetchInFlight, rowCopy.ID)
			s.contextFetchMu.Unlock()
		}()
		s.runContextFetchJob(&rowCopy, auditDir, isAutoCapture, sem)
	}()
}

func (s *ContentModerationService) runContextFetchJob(logRow *ContentModerationLog, auditDir string, isAutoCapture bool, sem chan struct{}) {
	initialDelay := time.Duration(0)
	retryDelay := time.Duration(0)
	attempts := 1
	if isAutoCapture {
		attempts = 2
		if s.contextAutoDelayOverride != nil {
			initialDelay = *s.contextAutoDelayOverride
			retryDelay = *s.contextAutoDelayOverride
		} else {
			initialDelay = trafficContextAutoInitialDelay
			retryDelay = trafficContextAutoRetryDelay
		}
	}

	query := trafficaudit.LookupQuery{
		CreatedAt:    logRow.CreatedAt,
		RequestID:    logRow.RequestID,
		UserEmail:    logRow.UserEmail,
		Endpoint:     logRow.Endpoint,
		Model:        logRow.Model,
		InputExcerpt: logRow.InputExcerpt,
		ErrorDetail:  logRow.Error,
	}

	for attempt := 0; attempt < attempts; attempt++ {
		wait := initialDelay
		if attempt > 0 {
			wait = retryDelay
		}
		if wait > 0 {
			s.sleepUnlessStopped(wait)
		}
		if s.stopped() {
			return
		}

		// Acquire worker slot (abort cleanly if service stops while queued).
		select {
		case sem <- struct{}{}:
		case <-s.stopCh:
			return
		}

		lookupCtx, cancel := s.contextFetchCancelCtx(trafficContextBackgroundTimeout)
		res, err := trafficaudit.LookupContextWithRecord(lookupCtx, auditDir, query)
		cancel()
		<-sem

		if err != nil {
			if s.stopped() {
				return
			}
			slog.Warn("content_moderation.background_context_lookup_failed",
				"log_id", logRow.ID, "attempt", attempt+1, "error", err)
			if attempt == attempts-1 {
				s.recordContextFetchMiss(logRow.ID, trafficaudit.ContextStatusFailed, err.Error())
			}
			continue
		}

		var view *trafficaudit.ContextView
		if res != nil {
			view = res.View
		}
		if view != nil && view.Found {
			if res.Raw != nil {
				if rawSaveErr := trafficaudit.SaveRawContextRecord(auditDir, logRow.ID, res.Raw); rawSaveErr != nil {
					slog.Warn("content_moderation.save_raw_context_failed", "log_id", logRow.ID, "error", rawSaveErr)
				} else {
					view.HasFullArchive = true
				}
			}
			if saveErr := trafficaudit.SaveContext(auditDir, logRow.ID, view); saveErr != nil {
				slog.Warn("content_moderation.save_context_failed", "log_id", logRow.ID, "error", saveErr)
				s.recordContextFetchMiss(logRow.ID, trafficaudit.ContextStatusFailed, saveErr.Error())
				return
			}
			s.clearContextFetchMiss(logRow.ID)
			return
		}

		// Not found yet: if auto-capture has a retry remaining, wait and retry
		// in case the HTTP request was still streaming when CreateLog ran.
		if attempt == attempts-1 {
			msg := "no matching record found in local hourly traffic audit files"
			if view != nil && strings.TrimSpace(view.Message) != "" {
				msg = view.Message
			}
			s.recordContextFetchMiss(logRow.ID, trafficaudit.ContextStatusNotFound, msg)
		}
	}
}

func (s *ContentModerationService) contextFetchCancelCtx(timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	if s.stopCh == nil {
		return ctx, cancel
	}
	stopDone := make(chan struct{})
	go func() {
		select {
		case <-s.stopCh:
			cancel()
		case <-stopDone:
		}
	}()
	return ctx, func() {
		close(stopDone)
		cancel()
	}
}

func (s *ContentModerationService) recordContextFetchMiss(logID int64, statusState, message string) {
	now := time.Now()
	s.contextFetchMu.Lock()
	defer s.contextFetchMu.Unlock()
	if s.contextFetchRecentMiss == nil {
		s.contextFetchRecentMiss = make(map[int64]contextFetchMissEntry)
	}
	if len(s.contextFetchRecentMiss) >= trafficContextMissCacheMaxSize {
		for k, v := range s.contextFetchRecentMiss {
			if now.After(v.expiresAt) {
				delete(s.contextFetchRecentMiss, k)
			}
		}
		if len(s.contextFetchRecentMiss) >= trafficContextMissCacheMaxSize {
			clear(s.contextFetchRecentMiss)
		}
	}
	s.contextFetchRecentMiss[logID] = contextFetchMissEntry{
		statusState: statusState,
		message:     message,
		expiresAt:   now.Add(trafficContextMissCacheTTL),
	}
}

func (s *ContentModerationService) lookupContextFetchMiss(logID int64) (contextFetchMissEntry, bool) {
	s.contextFetchMu.Lock()
	defer s.contextFetchMu.Unlock()
	if s.contextFetchRecentMiss == nil {
		return contextFetchMissEntry{}, false
	}
	entry, ok := s.contextFetchRecentMiss[logID]
	if !ok {
		return contextFetchMissEntry{}, false
	}
	if time.Now().After(entry.expiresAt) {
		delete(s.contextFetchRecentMiss, logID)
		return contextFetchMissEntry{}, false
	}
	return entry, true
}

func (s *ContentModerationService) clearContextFetchMiss(logID int64) {
	s.contextFetchMu.Lock()
	defer s.contextFetchMu.Unlock()
	delete(s.contextFetchRecentMiss, logID)
}

// normalizeAutoBanWhitelistUsers cleans, lowercases, deduplicates, and bounds
// user identifiers exempt from risk-control auto-ban (user ID, exact email, or
// "@domain.com" email suffix).
func normalizeAutoBanWhitelistUsers(raw []string) []string {
	if len(raw) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		// Also tolerate comma/whitespace-separated entries pasted into a single line.
		parts := strings.FieldsFunc(entry, func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
		})
		for _, part := range parts {
			item := strings.ToLower(strings.TrimSpace(part))
			if item == "" {
				continue
			}
			if _, dup := seen[item]; dup {
				continue
			}
			seen[item] = struct{}{}
			out = append(out, item)
			if len(out) >= maxAutoBanWhitelistEntries {
				return out
			}
		}
	}
	return out
}

// isAutoBanWhitelisted reports whether userID or userEmail matches any entry
// in cfg.AutoBanWhitelistUsers:
//   - positive integer string -> exact userID match
//   - "@domain"               -> case-insensitive email suffix match
//   - exact email             -> case-insensitive exact match
func isAutoBanWhitelisted(cfg *ContentModerationConfig, userID int64, userEmail string) bool {
	if cfg == nil || len(cfg.AutoBanWhitelistUsers) == 0 {
		return false
	}
	idStr := ""
	if userID > 0 {
		idStr = strconv.FormatInt(userID, 10)
	}
	lowerEmail := strings.ToLower(strings.TrimSpace(userEmail))
	for _, rawEntry := range cfg.AutoBanWhitelistUsers {
		entry := strings.ToLower(strings.TrimSpace(rawEntry))
		if entry == "" {
			continue
		}
		if idStr != "" && entry == idStr {
			return true
		}
		if lowerEmail == "" {
			continue
		}
		if strings.HasPrefix(entry, "@") {
			if strings.HasSuffix(lowerEmail, entry) && len(lowerEmail) > len(entry) {
				return true
			}
			continue
		}
		if lowerEmail == entry {
			return true
		}
	}
	return false
}
