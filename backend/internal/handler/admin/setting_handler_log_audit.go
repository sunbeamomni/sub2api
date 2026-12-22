package admin

import (
	"time"

	"github.com/Wei-Shaw/sub2api/internal/handler/dto"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/pkg/trafficaudit"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

// GetTrafficAuditSettings returns enterprise traffic audit settings and runtime status.
// GET /api/v1/admin/settings/traffic-audit
func (h *SettingHandler) GetTrafficAuditSettings(c *gin.Context) {
	settings, err := h.settingService.GetTrafficAuditSettings(c.Request.Context())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, buildTrafficAuditSettingsDTO(settings))
}

// UpdateTrafficAuditSettingsRequest updates enterprise traffic audit settings.
type UpdateTrafficAuditSettingsRequest struct {
	Enabled        bool `json:"enabled"`
	RetentionDays  int  `json:"retention_days"`
	MaxFileSizeMB  int  `json:"max_file_size_mb"`
	MaxTotalSizeGB int  `json:"max_total_size_gb"`
}

// UpdateTrafficAuditSettings validates and persists enterprise traffic audit settings.
// PUT /api/v1/admin/settings/traffic-audit
func (h *SettingHandler) UpdateTrafficAuditSettings(c *gin.Context) {
	var req UpdateTrafficAuditSettingsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "Invalid request: "+err.Error())
		return
	}
	settings := &service.TrafficAuditSettings{
		Enabled:        req.Enabled,
		RetentionDays:  req.RetentionDays,
		MaxFileSizeMB:  req.MaxFileSizeMB,
		MaxTotalSizeGB: req.MaxTotalSizeGB,
	}
	if err := h.settingService.SetTrafficAuditSettings(c.Request.Context(), settings); err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	updated, err := h.settingService.GetTrafficAuditSettings(c.Request.Context())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	middleware.SetAuditExtra(c, map[string]any{
		"enabled": updated.Enabled,
	})
	response.Success(c, buildTrafficAuditSettingsDTO(updated))
}

func buildTrafficAuditSettingsDTO(settings *service.TrafficAuditSettings) dto.TrafficAuditSettings {
	status := trafficaudit.CurrentStatus()
	return dto.TrafficAuditSettings{
		Enabled:        settings.Enabled,
		RetentionDays:  settings.RetentionDays,
		MaxFileSizeMB:  settings.MaxFileSizeMB,
		MaxTotalSizeGB: settings.MaxTotalSizeGB,
		Available:      status.Available,
		AuditDir:       status.AuditDir,
		Node:           status.Node,
		FileCount:      status.FileCount,
		TotalSize:      status.TotalSize,
	}
}

// GetServerLogSettings returns automatic server log file cleanup settings.
// GET /api/v1/admin/settings/server-log
func (h *SettingHandler) GetServerLogSettings(c *gin.Context) {
	settings, err := h.settingService.GetServerLogSettings(c.Request.Context())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, dto.ServerLogSettings{
		RetentionDays:  settings.RetentionDays,
		MaxTotalSizeGB: settings.MaxTotalSizeGB,
	})
}

// UpdateServerLogSettingsRequest updates automatic server log file cleanup settings.
type UpdateServerLogSettingsRequest struct {
	RetentionDays  int `json:"retention_days"`
	MaxTotalSizeGB int `json:"max_total_size_gb"`
}

// UpdateServerLogSettings validates and persists automatic server log cleanup rules.
// PUT /api/v1/admin/settings/server-log
func (h *SettingHandler) UpdateServerLogSettings(c *gin.Context) {
	var req UpdateServerLogSettingsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "Invalid request: "+err.Error())
		return
	}
	settings := &service.ServerLogSettings{
		RetentionDays:  req.RetentionDays,
		MaxTotalSizeGB: req.MaxTotalSizeGB,
	}
	if err := h.settingService.SetServerLogSettings(c.Request.Context(), settings); err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	updated, err := h.settingService.GetServerLogSettings(c.Request.Context())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, dto.ServerLogSettings{
		RetentionDays:  updated.RetentionDays,
		MaxTotalSizeGB: updated.MaxTotalSizeGB,
	})
}

// GetServerLogFiles lists server log files on disk in the configured log directory.
// GET /api/v1/admin/settings/server-log/files
func (h *SettingHandler) GetServerLogFiles(c *gin.Context) {
	rot := logger.CurrentRotationOptions()
	if !logger.FileOutputEnabled() {
		response.Success(c, dto.ServerLogFilesResponse{
			Enabled:            false,
			RotationMaxSizeMB:  rot.MaxSizeMB,
			RotationMaxBackups: rot.MaxBackups,
			RotationMaxAgeDays: rot.MaxAgeDays,
			Files:              []dto.ServerLogFileInfo{},
		})
		return
	}
	files, err := logger.ListLogFiles()
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	dtoFiles := make([]dto.ServerLogFileInfo, 0, len(files))
	var totalSize int64
	var oldest, newest time.Time
	for i, f := range files {
		totalSize += f.Size
		if i == 0 || f.ModTime.Before(oldest) {
			oldest = f.ModTime
		}
		if i == 0 || f.ModTime.After(newest) {
			newest = f.ModTime
		}
		dtoFiles = append(dtoFiles, dto.ServerLogFileInfo{
			Name:    f.Name,
			Size:    f.Size,
			ModTime: f.ModTime,
			Active:  f.Active,
		})
	}
	resp := dto.ServerLogFilesResponse{
		LogDir:             logger.LogDir(),
		Enabled:            true,
		FileCount:          len(dtoFiles),
		TotalSize:          totalSize,
		RotationMaxSizeMB:  rot.MaxSizeMB,
		RotationMaxBackups: rot.MaxBackups,
		RotationMaxAgeDays: rot.MaxAgeDays,
		Files:              dtoFiles,
	}
	if len(dtoFiles) > 0 {
		resp.OldestTime = &oldest
		resp.NewestTime = &newest
	}
	response.Success(c, resp)
}

// CleanupServerLogFilesRequest triggers manual server log cleanup.
type CleanupServerLogFilesRequest struct {
	Mode  string `json:"mode"`
	Value int    `json:"value"`
}

// CleanupServerLogFiles deletes old rotated server log files by count or age.
// POST /api/v1/admin/settings/server-log/cleanup
func (h *SettingHandler) CleanupServerLogFiles(c *gin.Context) {
	var req CleanupServerLogFilesRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "Invalid request: "+err.Error())
		return
	}
	if !logger.FileOutputEnabled() {
		response.BadRequest(c, "Server log file output is not enabled")
		return
	}
	res, err := logger.CleanupLogFiles(req.Mode, req.Value, time.Now())
	if err != nil {
		response.BadRequest(c, err.Error())
		return
	}
	response.Success(c, dto.ServerLogCleanupResult{
		DeletedCount: res.DeletedCount,
		FreedBytes:   res.FreedBytes,
		FailedFiles:  res.FailedFiles,
	})
}
