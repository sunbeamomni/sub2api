package service

import (
	"context"
	"strconv"
	"strings"
	"time"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/trafficaudit"
)

const (
	maxAutoBanWhitelistEntries  = 1000
	trafficContextLookupTimeout = 30 * time.Second
)

type contentModerationLogGetter interface {
	GetLogByID(ctx context.Context, id int64) (*ContentModerationLog, error)
}

// GetLogTrafficContext locates the full request/response context and media for
// moderation log id from the local hourly traffic-audit files.
func (s *ContentModerationService) GetLogTrafficContext(ctx context.Context, id int64) (*trafficaudit.ContextView, error) {
	return s.getLogTrafficContextFromDir(ctx, id, "")
}

func (s *ContentModerationService) getLogTrafficContextFromDir(ctx context.Context, id int64, auditDir string) (*trafficaudit.ContextView, error) {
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

	lookupCtx, cancel := context.WithTimeout(ctx, trafficContextLookupTimeout)
	defer cancel()

	return trafficaudit.LookupContext(lookupCtx, auditDir, trafficaudit.LookupQuery{
		CreatedAt:    logRow.CreatedAt,
		RequestID:    logRow.RequestID,
		UserEmail:    logRow.UserEmail,
		Endpoint:     logRow.Endpoint,
		Model:        logRow.Model,
		InputExcerpt: logRow.InputExcerpt,
		ErrorDetail:  logRow.Error,
	})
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
