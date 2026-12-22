package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/trafficaudit"
)

const (
	defaultTrafficAuditRetentionDays = 30
	logRetentionDaysUpperBound       = 36500
	logSizeLimitUpperBound           = 1048576

	logAuditSettingsCacheTTL  = 30 * time.Second
	logAuditSettingsErrorTTL  = 5 * time.Second
	logAuditSettingsDBTimeout = 5 * time.Second
)

// TrafficAuditSettings controls enterprise full-traffic gateway auditing.
type TrafficAuditSettings struct {
	Enabled        bool `json:"enabled"`
	RetentionDays  int  `json:"retention_days"`
	MaxFileSizeMB  int  `json:"max_file_size_mb"`
	MaxTotalSizeGB int  `json:"max_total_size_gb"`
}

// ServerLogSettings controls automatic cleanup of rotated server log files.
type ServerLogSettings struct {
	RetentionDays  int `json:"retention_days"`
	MaxTotalSizeGB int `json:"max_total_size_gb"`
}

type cachedTrafficAuditSettings struct {
	settings  TrafficAuditSettings
	expiresAt int64
}

type cachedServerLogSettings struct {
	settings  ServerLogSettings
	expiresAt int64
}

// DefaultTrafficAuditSettings returns the default traffic audit settings
// (disabled by default, 30-day retention, no size cap).
func DefaultTrafficAuditSettings() *TrafficAuditSettings {
	return &TrafficAuditSettings{
		Enabled:        false,
		RetentionDays:  defaultTrafficAuditRetentionDays,
		MaxFileSizeMB:  0,
		MaxTotalSizeGB: 0,
	}
}

// DefaultServerLogSettings returns the default server log auto-cleanup
// settings (both rules disabled by default).
func DefaultServerLogSettings() *ServerLogSettings {
	return &ServerLogSettings{
		RetentionDays:  0,
		MaxTotalSizeGB: 0,
	}
}

// Limits converts TrafficAuditSettings into the byte-unit limits used by
// trafficaudit.Writer.
func (s TrafficAuditSettings) Limits() trafficaudit.Limits {
	return trafficaudit.Limits{
		RetentionDays: max(s.RetentionDays, 0),
		MaxFileBytes:  int64(max(s.MaxFileSizeMB, 0)) << 20,
		MaxTotalBytes: int64(max(s.MaxTotalSizeGB, 0)) << 30,
	}
}

func normalizeTrafficAuditSettings(s *TrafficAuditSettings) {
	if s == nil {
		return
	}
	if s.RetentionDays < 0 {
		s.RetentionDays = 0
	} else if s.RetentionDays > logRetentionDaysUpperBound {
		s.RetentionDays = logRetentionDaysUpperBound
	}
	if s.MaxFileSizeMB < 0 {
		s.MaxFileSizeMB = 0
	} else if s.MaxFileSizeMB > logSizeLimitUpperBound {
		s.MaxFileSizeMB = logSizeLimitUpperBound
	}
	if s.MaxTotalSizeGB < 0 {
		s.MaxTotalSizeGB = 0
	} else if s.MaxTotalSizeGB > logSizeLimitUpperBound {
		s.MaxTotalSizeGB = logSizeLimitUpperBound
	}
}

func normalizeServerLogSettings(s *ServerLogSettings) {
	if s == nil {
		return
	}
	if s.RetentionDays < 0 {
		s.RetentionDays = 0
	} else if s.RetentionDays > logRetentionDaysUpperBound {
		s.RetentionDays = logRetentionDaysUpperBound
	}
	if s.MaxTotalSizeGB < 0 {
		s.MaxTotalSizeGB = 0
	} else if s.MaxTotalSizeGB > logSizeLimitUpperBound {
		s.MaxTotalSizeGB = logSizeLimitUpperBound
	}
}

// ValidateTrafficAuditSettings validates traffic audit settings before saving.
func ValidateTrafficAuditSettings(s *TrafficAuditSettings) error {
	if s == nil {
		return fmt.Errorf("settings cannot be nil")
	}
	if s.RetentionDays < 0 || s.RetentionDays > logRetentionDaysUpperBound {
		return fmt.Errorf("traffic audit retention must be a whole number of days from 0 to %d", logRetentionDaysUpperBound)
	}
	if s.MaxFileSizeMB < 0 || s.MaxFileSizeMB > logSizeLimitUpperBound {
		return fmt.Errorf("traffic audit file size must be a whole number of MB from 0 to %d", logSizeLimitUpperBound)
	}
	if s.MaxTotalSizeGB < 0 || s.MaxTotalSizeGB > logSizeLimitUpperBound {
		return fmt.Errorf("traffic audit total size must be a whole number of GB from 0 to %d", logSizeLimitUpperBound)
	}
	return nil
}

// ValidateServerLogSettings validates server log auto-cleanup settings.
func ValidateServerLogSettings(s *ServerLogSettings) error {
	if s == nil {
		return fmt.Errorf("settings cannot be nil")
	}
	if s.RetentionDays < 0 || s.RetentionDays > logRetentionDaysUpperBound {
		return fmt.Errorf("server log retention must be a whole number of days from 0 to %d", logRetentionDaysUpperBound)
	}
	if s.MaxTotalSizeGB < 0 || s.MaxTotalSizeGB > logSizeLimitUpperBound {
		return fmt.Errorf("server log total size must be a whole number of GB from 0 to %d", logSizeLimitUpperBound)
	}
	return nil
}

// GetTrafficAuditSettings reads traffic audit settings directly from the DB.
func (s *SettingService) GetTrafficAuditSettings(ctx context.Context) (*TrafficAuditSettings, error) {
	if s == nil || s.settingRepo == nil {
		return DefaultTrafficAuditSettings(), nil
	}
	value, err := s.settingRepo.GetValue(ctx, SettingKeyTrafficAuditSettings)
	if err != nil {
		if errors.Is(err, ErrSettingNotFound) {
			return DefaultTrafficAuditSettings(), nil
		}
		return nil, fmt.Errorf("get traffic audit settings: %w", err)
	}
	if strings.TrimSpace(value) == "" {
		return DefaultTrafficAuditSettings(), nil
	}
	settings := DefaultTrafficAuditSettings()
	if err := json.Unmarshal([]byte(value), settings); err != nil {
		slog.Warn("failed to unmarshal traffic audit settings, falling back to defaults",
			"error", err, "key", SettingKeyTrafficAuditSettings)
		return DefaultTrafficAuditSettings(), nil
	}
	normalizeTrafficAuditSettings(settings)
	return settings, nil
}

// SetTrafficAuditSettings validates, persists, and immediately publishes
// traffic audit settings to the local cache and hot path.
func (s *SettingService) SetTrafficAuditSettings(ctx context.Context, settings *TrafficAuditSettings) error {
	if err := ValidateTrafficAuditSettings(settings); err != nil {
		return err
	}
	if settings.Enabled && !trafficaudit.Available() {
		return fmt.Errorf("traffic audit storage directory is not available")
	}
	if s == nil || s.settingRepo == nil {
		return fmt.Errorf("setting repository is not configured")
	}
	data, err := json.Marshal(settings)
	if err != nil {
		return fmt.Errorf("marshal traffic audit settings: %w", err)
	}
	if err := s.settingRepo.Set(ctx, SettingKeyTrafficAuditSettings, string(data)); err != nil {
		return err
	}
	s.storeTrafficAuditSettingsCache(*settings, logAuditSettingsCacheTTL)
	trafficaudit.SetEnabled(settings.Enabled)
	return nil
}

// GetTrafficAuditSettingsCached returns cached traffic audit settings (30s TTL)
// for background maintenance and multi-node sync without hammering the DB.
func (s *SettingService) GetTrafficAuditSettingsCached(ctx context.Context) TrafficAuditSettings {
	if s == nil || s.settingRepo == nil {
		return *DefaultTrafficAuditSettings()
	}
	if cached, ok := s.trafficAuditSettingsCache.Load().(*cachedTrafficAuditSettings); ok && cached != nil {
		if time.Now().UnixNano() < cached.expiresAt {
			return cached.settings
		}
	}
	result, _, _ := s.trafficAuditSettingsSF.Do("traffic_audit_settings", func() (any, error) {
		if cached, ok := s.trafficAuditSettingsCache.Load().(*cachedTrafficAuditSettings); ok && cached != nil {
			if time.Now().UnixNano() < cached.expiresAt {
				return cached.settings, nil
			}
		}
		if ctx == nil {
			ctx = context.Background()
		}
		dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logAuditSettingsDBTimeout)
		defer cancel()

		settings, err := s.GetTrafficAuditSettings(dbCtx)
		if err != nil {
			slog.Warn("failed to refresh traffic audit settings", "error", err)
			fallback := *DefaultTrafficAuditSettings()
			if prior, ok := s.trafficAuditSettingsCache.Load().(*cachedTrafficAuditSettings); ok && prior != nil {
				fallback = prior.settings
			}
			s.storeTrafficAuditSettingsCache(fallback, logAuditSettingsErrorTTL)
			return fallback, nil
		}
		s.storeTrafficAuditSettingsCache(*settings, logAuditSettingsCacheTTL)
		trafficaudit.SetEnabled(settings.Enabled)
		return *settings, nil
	})
	if settings, ok := result.(TrafficAuditSettings); ok {
		return settings
	}
	return *DefaultTrafficAuditSettings()
}

func (s *SettingService) storeTrafficAuditSettingsCache(settings TrafficAuditSettings, ttl time.Duration) {
	s.trafficAuditSettingsCache.Store(&cachedTrafficAuditSettings{
		settings:  settings,
		expiresAt: time.Now().Add(ttl).UnixNano(),
	})
}

// GetServerLogSettings reads server log auto-cleanup settings from the DB.
func (s *SettingService) GetServerLogSettings(ctx context.Context) (*ServerLogSettings, error) {
	if s == nil || s.settingRepo == nil {
		return DefaultServerLogSettings(), nil
	}
	value, err := s.settingRepo.GetValue(ctx, SettingKeyServerLogSettings)
	if err != nil {
		if errors.Is(err, ErrSettingNotFound) {
			return DefaultServerLogSettings(), nil
		}
		return nil, fmt.Errorf("get server log settings: %w", err)
	}
	if strings.TrimSpace(value) == "" {
		return DefaultServerLogSettings(), nil
	}
	settings := DefaultServerLogSettings()
	if err := json.Unmarshal([]byte(value), settings); err != nil {
		slog.Warn("failed to unmarshal server log settings, falling back to defaults",
			"error", err, "key", SettingKeyServerLogSettings)
		return DefaultServerLogSettings(), nil
	}
	normalizeServerLogSettings(settings)
	return settings, nil
}

// SetServerLogSettings validates, persists, and caches server log cleanup rules.
func (s *SettingService) SetServerLogSettings(ctx context.Context, settings *ServerLogSettings) error {
	if err := ValidateServerLogSettings(settings); err != nil {
		return err
	}
	if s == nil || s.settingRepo == nil {
		return fmt.Errorf("setting repository is not configured")
	}
	data, err := json.Marshal(settings)
	if err != nil {
		return fmt.Errorf("marshal server log settings: %w", err)
	}
	if err := s.settingRepo.Set(ctx, SettingKeyServerLogSettings, string(data)); err != nil {
		return err
	}
	s.storeServerLogSettingsCache(*settings, logAuditSettingsCacheTTL)
	return nil
}

// GetServerLogSettingsCached returns cached server log cleanup settings.
func (s *SettingService) GetServerLogSettingsCached(ctx context.Context) ServerLogSettings {
	if s == nil || s.settingRepo == nil {
		return *DefaultServerLogSettings()
	}
	if cached, ok := s.serverLogSettingsCache.Load().(*cachedServerLogSettings); ok && cached != nil {
		if time.Now().UnixNano() < cached.expiresAt {
			return cached.settings
		}
	}
	result, _, _ := s.serverLogSettingsSF.Do("server_log_settings", func() (any, error) {
		if cached, ok := s.serverLogSettingsCache.Load().(*cachedServerLogSettings); ok && cached != nil {
			if time.Now().UnixNano() < cached.expiresAt {
				return cached.settings, nil
			}
		}
		if ctx == nil {
			ctx = context.Background()
		}
		dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logAuditSettingsDBTimeout)
		defer cancel()

		settings, err := s.GetServerLogSettings(dbCtx)
		if err != nil {
			slog.Warn("failed to refresh server log settings", "error", err)
			fallback := *DefaultServerLogSettings()
			if prior, ok := s.serverLogSettingsCache.Load().(*cachedServerLogSettings); ok && prior != nil {
				fallback = prior.settings
			}
			s.storeServerLogSettingsCache(fallback, logAuditSettingsErrorTTL)
			return fallback, nil
		}
		s.storeServerLogSettingsCache(*settings, logAuditSettingsCacheTTL)
		return *settings, nil
	})
	if settings, ok := result.(ServerLogSettings); ok {
		return settings
	}
	return *DefaultServerLogSettings()
}

func (s *SettingService) storeServerLogSettingsCache(settings ServerLogSettings, ttl time.Duration) {
	s.serverLogSettingsCache.Store(&cachedServerLogSettings{
		settings:  settings,
		expiresAt: time.Now().Add(ttl).UnixNano(),
	})
}
