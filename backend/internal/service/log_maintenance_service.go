package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/Wei-Shaw/sub2api/internal/pkg/trafficaudit"
)

const (
	trafficAuditSyncInterval    = 30 * time.Second
	serverLogCleanupInterval    = 10 * time.Minute
	logMaintenanceStartupSyncTO = 5 * time.Second
)

// LogMaintenanceService coordinates the lifecycle of the traffic audit file
// writer (rotation, compression, pruning, multi-node setting sync) and
// periodic server log file cleanup.
//
// During blue-green graceful drain:
//   - StopBackground halts periodic DB polling and server-log cleanup loops,
//     while keeping trafficaudit.Writer open so in-flight HTTP/SSE requests
//     still flush their audit records.
//   - Close shuts down trafficaudit.Writer after http.Server.Shutdown finishes.
type LogMaintenanceService struct {
	cfg            *config.Config
	settingService *SettingService

	startOnce   sync.Once
	stopBgOnce  sync.Once
	closeOnce   sync.Once
	stopCh      chan struct{}
	doneCh      chan struct{}
	bgStarted   bool
	bgStartedMu sync.Mutex
}

// NewLogMaintenanceService constructs a LogMaintenanceService.
func NewLogMaintenanceService(cfg *config.Config, settingService *SettingService) *LogMaintenanceService {
	return &LogMaintenanceService{
		cfg:            cfg,
		settingService: settingService,
	}
}

func resolveTrafficAuditDir(cfg *config.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.Log.TrafficAudit.Dir) != "" {
		return strings.TrimSpace(cfg.Log.TrafficAudit.Dir)
	}
	logDir := strings.TrimSpace(logger.LogDir())
	if logDir == "" {
		return ""
	}
	return filepath.Join(logDir, trafficaudit.DirName)
}

func resolveTrafficAuditNode(cfg *config.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.Log.TrafficAudit.Node) != "" {
		return strings.TrimSpace(cfg.Log.TrafficAudit.Node)
	}
	if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
		return strings.TrimSpace(host)
	}
	return "node"
}

// Start initializes the traffic audit writer and launches background sync &
// server log cleanup loops.
func (s *LogMaintenanceService) Start() {
	if s == nil {
		return
	}
	s.startOnce.Do(func() {
		auditDir := resolveTrafficAuditDir(s.cfg)
		node := resolveTrafficAuditNode(s.cfg)

		// Warm settings synchronously so the very first request sees persisted state.
		if s.settingService != nil {
			ctx, cancel := context.WithTimeout(context.Background(), logMaintenanceStartupSyncTO)
			initial := s.settingService.GetTrafficAuditSettingsCached(ctx)
			cancel()
			trafficaudit.SetEnabled(initial.Enabled)
		}

		trafficaudit.Start(auditDir, node, func() trafficaudit.Limits {
			if s.settingService == nil {
				return DefaultTrafficAuditSettings().Limits()
			}
			return s.settingService.GetTrafficAuditSettingsCached(context.Background()).Limits()
		})

		s.stopCh = make(chan struct{})
		s.doneCh = make(chan struct{})
		s.bgStartedMu.Lock()
		s.bgStarted = true
		s.bgStartedMu.Unlock()

		go s.runBackground()
	})
}

func (s *LogMaintenanceService) runBackground() {
	defer close(s.doneCh)
	s.runServerLogCleanupOnce()

	syncTicker := time.NewTicker(trafficAuditSyncInterval)
	defer syncTicker.Stop()
	cleanupTicker := time.NewTicker(serverLogCleanupInterval)
	defer cleanupTicker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-syncTicker.C:
			if s.settingService != nil {
				settings := s.settingService.GetTrafficAuditSettingsCached(context.Background())
				trafficaudit.SetEnabled(settings.Enabled)
			}
		case <-cleanupTicker.C:
			s.runServerLogCleanupOnce()
		}
	}
}

func (s *LogMaintenanceService) runServerLogCleanupOnce() {
	if s.settingService == nil || !logger.FileOutputEnabled() {
		return
	}
	settings := s.settingService.GetServerLogSettingsCached(context.Background())
	if settings.RetentionDays <= 0 && settings.MaxTotalSizeGB <= 0 {
		return
	}
	logger.RemoveOldLogFiles(time.Now(), settings.RetentionDays, int64(settings.MaxTotalSizeGB)<<30)
}

// StopBackground stops periodic sync and server log cleanup timers while
// leaving trafficaudit.Writer open for draining HTTP/SSE requests.
func (s *LogMaintenanceService) StopBackground() {
	if s == nil {
		return
	}
	s.stopBgOnce.Do(func() {
		s.bgStartedMu.Lock()
		started := s.bgStarted
		s.bgStartedMu.Unlock()
		if started && s.stopCh != nil {
			close(s.stopCh)
			<-s.doneCh
		}
	})
}

// Close stops background tasks and closes the active traffic audit writer.
func (s *LogMaintenanceService) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.StopBackground()
		trafficaudit.Close()
	})
}
