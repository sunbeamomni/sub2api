package service

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/trafficaudit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type memorySettingRepo struct {
	data map[string]string
}

func newMemorySettingRepo() *memorySettingRepo {
	return &memorySettingRepo{data: make(map[string]string)}
}

func (r *memorySettingRepo) Get(_ context.Context, key string) (*Setting, error) {
	v, ok := r.data[key]
	if !ok {
		return nil, ErrSettingNotFound
	}
	return &Setting{Key: key, Value: v}, nil
}

func (r *memorySettingRepo) GetValue(_ context.Context, key string) (string, error) {
	v, ok := r.data[key]
	if !ok {
		return "", ErrSettingNotFound
	}
	return v, nil
}

func (r *memorySettingRepo) Set(_ context.Context, key, value string) error {
	r.data[key] = value
	return nil
}

func (r *memorySettingRepo) GetMultiple(_ context.Context, keys []string) (map[string]string, error) {
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		if v, ok := r.data[k]; ok {
			out[k] = v
		}
	}
	return out, nil
}

func (r *memorySettingRepo) SetMultiple(_ context.Context, settings map[string]string) error {
	for k, v := range settings {
		r.data[k] = v
	}
	return nil
}

func (r *memorySettingRepo) GetAll(_ context.Context) (map[string]string, error) {
	out := make(map[string]string, len(r.data))
	for k, v := range r.data {
		out[k] = v
	}
	return out, nil
}

func (r *memorySettingRepo) Delete(_ context.Context, key string) error {
	delete(r.data, key)
	return nil
}

func TestSettingServiceTrafficAuditSettings(t *testing.T) {
	repo := newMemorySettingRepo()
	svc := NewSettingService(repo, nil)
	ctx := context.Background()

	// Defaults when unset.
	got, err := svc.GetTrafficAuditSettings(ctx)
	require.NoError(t, err)
	assert.Equal(t, DefaultTrafficAuditSettings(), got)

	// Enabling when writer is unavailable must fail.
	trafficaudit.Close()
	err = svc.SetTrafficAuditSettings(ctx, &TrafficAuditSettings{Enabled: true, RetentionDays: 30})
	assert.Error(t, err)

	// Start writer so enabling succeeds and publishes immediately to hot path.
	trafficaudit.Start(filepath.Join(t.TempDir(), trafficaudit.DirName), "test-node", nil)
	t.Cleanup(func() {
		trafficaudit.SetEnabled(false)
		trafficaudit.Close()
	})

	err = svc.SetTrafficAuditSettings(ctx, &TrafficAuditSettings{
		Enabled:        true,
		RetentionDays:  14,
		MaxFileSizeMB:  512,
		MaxTotalSizeGB: 100,
	})
	require.NoError(t, err)
	assert.True(t, trafficaudit.Enabled())

	got, err = svc.GetTrafficAuditSettings(ctx)
	require.NoError(t, err)
	assert.Equal(t, &TrafficAuditSettings{
		Enabled:        true,
		RetentionDays:  14,
		MaxFileSizeMB:  512,
		MaxTotalSizeGB: 100,
	}, got)
	cached := svc.GetTrafficAuditSettingsCached(ctx)
	assert.Equal(t, *got, cached)

	// Out-of-range values are rejected.
	for _, invalid := range []*TrafficAuditSettings{
		{RetentionDays: -1},
		{RetentionDays: 36501},
		{MaxFileSizeMB: -1},
		{MaxFileSizeMB: 1048577},
		{MaxTotalSizeGB: -1},
		{MaxTotalSizeGB: 1048577},
	} {
		assert.Error(t, svc.SetTrafficAuditSettings(ctx, invalid))
	}
}

func TestSettingServiceServerLogSettings(t *testing.T) {
	repo := newMemorySettingRepo()
	svc := NewSettingService(repo, nil)
	ctx := context.Background()

	got, err := svc.GetServerLogSettings(ctx)
	require.NoError(t, err)
	assert.Equal(t, DefaultServerLogSettings(), got)

	require.NoError(t, svc.SetServerLogSettings(ctx, &ServerLogSettings{
		RetentionDays:  7,
		MaxTotalSizeGB: 20,
	}))
	got, err = svc.GetServerLogSettings(ctx)
	require.NoError(t, err)
	assert.Equal(t, &ServerLogSettings{RetentionDays: 7, MaxTotalSizeGB: 20}, got)
	assert.Equal(t, *got, svc.GetServerLogSettingsCached(ctx))

	assert.Error(t, svc.SetServerLogSettings(ctx, &ServerLogSettings{RetentionDays: -1}))
	assert.Error(t, svc.SetServerLogSettings(ctx, &ServerLogSettings{RetentionDays: 36501}))
	assert.Error(t, svc.SetServerLogSettings(ctx, &ServerLogSettings{MaxTotalSizeGB: -1}))
	assert.Error(t, svc.SetServerLogSettings(ctx, &ServerLogSettings{MaxTotalSizeGB: 1048577}))
}
