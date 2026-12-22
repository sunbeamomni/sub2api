package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/Wei-Shaw/sub2api/internal/pkg/trafficaudit"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type logAuditSettingRepoStub struct {
	data map[string]string
}

func (r *logAuditSettingRepoStub) Get(_ context.Context, key string) (*service.Setting, error) {
	v, ok := r.data[key]
	if !ok {
		return nil, service.ErrSettingNotFound
	}
	return &service.Setting{Key: key, Value: v}, nil
}

func (r *logAuditSettingRepoStub) GetValue(_ context.Context, key string) (string, error) {
	v, ok := r.data[key]
	if !ok {
		return "", service.ErrSettingNotFound
	}
	return v, nil
}

func (r *logAuditSettingRepoStub) Set(_ context.Context, key, value string) error {
	r.data[key] = value
	return nil
}

func (r *logAuditSettingRepoStub) GetMultiple(_ context.Context, keys []string) (map[string]string, error) {
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		if v, ok := r.data[k]; ok {
			out[k] = v
		}
	}
	return out, nil
}

func (r *logAuditSettingRepoStub) SetMultiple(_ context.Context, settings map[string]string) error {
	for k, v := range settings {
		r.data[k] = v
	}
	return nil
}

func (r *logAuditSettingRepoStub) GetAll(_ context.Context) (map[string]string, error) {
	out := make(map[string]string, len(r.data))
	for k, v := range r.data {
		out[k] = v
	}
	return out, nil
}

func (r *logAuditSettingRepoStub) Delete(_ context.Context, key string) error {
	delete(r.data, key)
	return nil
}

func TestSettingHandlerTrafficAuditAndServerLogEndpoints(t *testing.T) {
	gin.SetMode(gin.TestMode)
	repo := &logAuditSettingRepoStub{data: map[string]string{}}
	settingSvc := service.NewSettingService(repo, nil)
	h := NewSettingHandler(settingSvc, nil, nil, nil, nil, nil, nil)

	tmpDir := t.TempDir()
	auditDir := filepath.Join(tmpDir, trafficaudit.DirName)
	trafficaudit.Start(auditDir, "node-test", nil)
	t.Cleanup(func() {
		trafficaudit.SetEnabled(false)
		trafficaudit.Close()
	})

	logFile := filepath.Join(tmpDir, "sub2api.log")
	require.NoError(t, logger.Init(logger.InitOptions{
		Level:  "info",
		Format: "json",
		Output: logger.OutputOptions{ToStdout: false, ToFile: true, FilePath: logFile},
	}))
	require.NoError(t, os.WriteFile(logFile, []byte("active"), 0o600))
	oldLog := filepath.Join(tmpDir, "sub2api-2026-10-01T00-00-00.000.log.gz")
	require.NoError(t, os.WriteFile(oldLog, []byte("old-log"), 0o600))
	oldTime := time.Now().AddDate(0, 0, -20)
	require.NoError(t, os.Chtimes(oldLog, oldTime, oldTime))

	r := gin.New()
	r.GET("/traffic-audit", h.GetTrafficAuditSettings)
	r.PUT("/traffic-audit", h.UpdateTrafficAuditSettings)
	r.GET("/server-log", h.GetServerLogSettings)
	r.PUT("/server-log", h.UpdateServerLogSettings)
	r.GET("/server-log/files", h.GetServerLogFiles)
	r.POST("/server-log/cleanup", h.CleanupServerLogFiles)

	// 1. Update traffic audit settings.
	body := `{"enabled":true,"retention_days":14,"max_file_size_mb":256,"max_total_size_gb":50}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/traffic-audit", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	assert.True(t, trafficaudit.Enabled())

	// 2. Reject invalid traffic audit retention.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/traffic-audit", bytes.NewBufferString(`{"enabled":true,"retention_days":-1}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// 3. Update server log settings.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/server-log", bytes.NewBufferString(`{"retention_days":14,"max_total_size_gb":20}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	// 4. List server log files.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/server-log/files", nil))
	require.Equal(t, http.StatusOK, w.Code)
	var listResp struct {
		Data struct {
			Enabled   bool `json:"enabled"`
			FileCount int  `json:"file_count"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &listResp))
	assert.True(t, listResp.Data.Enabled)
	assert.Equal(t, 2, listResp.Data.FileCount)

	// 5. Manual cleanup by days removes rotated oldLog but keeps active sub2api.log.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/server-log/cleanup", bytes.NewBufferString(`{"mode":"by_days","value":7}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	assert.NoFileExists(t, oldLog)
	assert.FileExists(t, logFile)
}
