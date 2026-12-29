//go:build unit

package service

import (
	"context"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/trafficaudit"
	"github.com/stretchr/testify/require"
)

type contextLookupTestRepo struct {
	contentModerationTestRepo
	byID map[int64]*ContentModerationLog
}

func (r *contextLookupTestRepo) GetLogByID(_ context.Context, id int64) (*ContentModerationLog, error) {
	if r.byID == nil {
		return nil, nil
	}
	row, ok := r.byID[id]
	if !ok || row == nil {
		return nil, nil
	}
	cp := *row
	return &cp, nil
}

func TestContentModerationImmediateBanAndWhitelistConfig(t *testing.T) {
	settingRepo := &contentModerationTestSettingRepo{values: map[string]string{
		SettingKeyRiskControlEnabled: "true",
	}}
	svc := NewContentModerationService(settingRepo, &contentModerationTestRepo{}, nil, nil, nil, nil, nil, nil)

	// Default must be OFF and empty whitelist.
	initial, err := svc.GetConfig(context.Background())
	require.NoError(t, err)
	require.False(t, initial.ImmediateBanOnHit)
	require.Empty(t, initial.AutoBanWhitelistUsers)

	enable := true
	rawList := []string{"  Alice@Example.COM ", "42, @VIP.Corp.com", "alice@example.com", ""}
	updated, err := svc.UpdateConfig(context.Background(), UpdateContentModerationConfigInput{
		ImmediateBanOnHit:     &enable,
		AutoBanWhitelistUsers: &rawList,
	})
	require.NoError(t, err)
	require.True(t, updated.ImmediateBanOnHit)
	require.Equal(t, []string{"alice@example.com", "42", "@vip.corp.com"}, updated.AutoBanWhitelistUsers)

	reloaded, err := svc.GetConfig(context.Background())
	require.NoError(t, err)
	require.True(t, reloaded.ImmediateBanOnHit)
	require.Equal(t, []string{"alice@example.com", "42", "@vip.corp.com"}, reloaded.AutoBanWhitelistUsers)
}

func TestContentModerationImmediateBanCoversAllHitTypesAndRespectsWhitelist(t *testing.T) {
	t.Run("pre-request hit bans immediately even when AutoBanEnabled=false and BanThreshold=10", func(t *testing.T) {
		cfg := defaultContentModerationConfig()
		cfg.AutoBanEnabled = false
		cfg.BanThreshold = 10
		cfg.ImmediateBanOnHit = true

		userID := int64(201)
		repo := &contentModerationTestRepo{}
		userRepo := &contentModerationTestUserRepo{user: &User{ID: userID, Email: "normal@example.com", Role: RoleUser, Status: StatusActive}}
		invalidator := &contentModerationTestAuthCacheInvalidator{}
		svc := NewContentModerationService(nil, repo, nil, nil, userRepo, nil, invalidator, nil)

		log := newContentModerationFlaggedLog(userID)
		log.UserEmail = "normal@example.com"
		svc.persistContentModerationLog(context.Background(), cfg, log, "", false, true)

		require.Equal(t, StatusDisabled, userRepo.user.Status)
		require.Equal(t, []int64{userID}, invalidator.userIDs)
		logs := repo.snapshotLogs()
		require.Len(t, logs, 1)
		require.True(t, logs[0].AutoBanned)
	})

	t.Run("whitelist exempts by email, userID, and @domain for both immediate and threshold ban", func(t *testing.T) {
		cases := []struct {
			name      string
			user      User
			whitelist []string
		}{
			{
				name:      "exact email case-insensitive",
				user:      User{ID: 301, Email: "VIP@Example.com", Role: RoleUser, Status: StatusActive},
				whitelist: []string{"vip@example.com"},
			},
			{
				name:      "user ID match",
				user:      User{ID: 302, Email: "dev@other.com", Role: RoleUser, Status: StatusActive},
				whitelist: []string{"302"},
			},
			{
				name:      "email domain suffix match",
				user:      User{ID: 303, Email: "sec@security.corp.com", Role: RoleUser, Status: StatusActive},
				whitelist: []string{"@security.corp.com"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := defaultContentModerationConfig()
				cfg.AutoBanEnabled = true
				cfg.BanThreshold = 1
				cfg.ImmediateBanOnHit = true
				cfg.AutoBanWhitelistUsers = normalizeAutoBanWhitelistUsers(tc.whitelist)

				userCopy := tc.user
				repo := &contentModerationTestRepo{}
				userRepo := &contentModerationTestUserRepo{user: &userCopy}
				invalidator := &contentModerationTestAuthCacheInvalidator{}
				svc := NewContentModerationService(nil, repo, nil, nil, userRepo, nil, invalidator, nil)

				log := newContentModerationFlaggedLog(userCopy.ID)
				// Intentionally leave log.UserEmail empty to verify post-fetch DB email check too.
				log.UserEmail = ""
				svc.persistContentModerationLog(context.Background(), cfg, log, "", false, true)

				require.Equal(t, StatusActive, userRepo.user.Status)
				require.Empty(t, invalidator.userIDs)
				logs := repo.snapshotLogs()
				require.Len(t, logs, 1)
				require.False(t, logs[0].AutoBanned)
			})
		}
	})

	t.Run("image_safety bans immediately when ImmediateBanOnHit=true and skips whitelisted user", func(t *testing.T) {
		settingRepo := &contentModerationTestSettingRepo{values: map[string]string{
			SettingKeyRiskControlEnabled:      "true",
			SettingKeyContentModerationConfig: `{"enabled":false,"mode":"off","all_groups":true,"immediate_ban_on_hit":true,"auto_ban_whitelist_users":["safe@example.com"]}`,
		}}

		// Non-whitelisted user gets disabled on image_safety hit.
		repo1 := &contentModerationTestRepo{}
		userRepo1 := &contentModerationTestUserRepo{user: &User{ID: 401, Email: "risky@example.com", Role: RoleUser, Status: StatusActive}}
		inv1 := &contentModerationTestAuthCacheInvalidator{}
		svc1 := NewContentModerationService(settingRepo, repo1, nil, nil, userRepo1, nil, inv1, nil)
		svc1.RecordImageSafetyEvent(context.Background(), ImageSafetyRecordInput{
			RequestID:       "req-img-1",
			UserID:          401,
			UserEmail:       "risky@example.com",
			Endpoint:        "/v1/images/edits",
			Model:           "gpt-image-2",
			Prompt:          "draw forbidden",
			UpstreamStatus:  400,
			UpstreamCode:    "moderation_blocked",
			UpstreamMessage: "blocked",
		})
		require.Equal(t, StatusDisabled, userRepo1.user.Status)
		require.Equal(t, []int64{401}, inv1.userIDs)
		logs1 := repo1.snapshotLogs()
		require.Len(t, logs1, 1)
		require.True(t, logs1[0].AutoBanned)

		// Whitelisted user is NOT disabled, log still recorded.
		repo2 := &contentModerationTestRepo{}
		userRepo2 := &contentModerationTestUserRepo{user: &User{ID: 402, Email: "safe@example.com", Role: RoleUser, Status: StatusActive}}
		inv2 := &contentModerationTestAuthCacheInvalidator{}
		svc2 := NewContentModerationService(settingRepo, repo2, nil, nil, userRepo2, nil, inv2, nil)
		svc2.RecordImageSafetyEvent(context.Background(), ImageSafetyRecordInput{
			RequestID: "req-img-2",
			UserID:    402,
			UserEmail: "safe@example.com",
			Endpoint:  "/v1/images/edits",
			Model:     "gpt-image-2",
			Prompt:    "draw sprite",
		})
		require.Equal(t, StatusActive, userRepo2.user.Status)
		require.Empty(t, inv2.userIDs)
		logs2 := repo2.snapshotLogs()
		require.Len(t, logs2, 1)
		require.False(t, logs2[0].AutoBanned)
	})

	t.Run("cyber_policy and openai_safety ban immediately when ImmediateBanOnHit=true even if CyberPolicyExcludeFromBanCount=true", func(t *testing.T) {
		settingRepo := &contentModerationTestSettingRepo{values: map[string]string{
			SettingKeyRiskControlEnabled:      "true",
			SettingKeyContentModerationConfig: `{"enabled":false,"mode":"off","all_groups":true,"cyber_policy_exclude_from_ban_count":true,"immediate_ban_on_hit":true}`,
		}}

		repo := &contentModerationTestRepo{}
		userRepo := &contentModerationTestUserRepo{user: &User{ID: 501, Email: "cyber@example.com", Role: RoleUser, Status: StatusActive}}
		inv := &contentModerationTestAuthCacheInvalidator{}
		svc := NewContentModerationService(settingRepo, repo, nil, nil, userRepo, nil, inv, nil)

		svc.RecordCyberPolicyEvent(context.Background(), CyberPolicyRecordInput{
			RequestID:       "req-cyber-1",
			UserID:          501,
			UserEmail:       "cyber@example.com",
			Endpoint:        "/v1/responses",
			Model:           "gpt-6.2-sol",
			Prompt:          "some code",
			UpstreamMessage: "cyber_policy",
		})
		require.Equal(t, StatusDisabled, userRepo.user.Status)
		require.Equal(t, []int64{501}, inv.userIDs)
		logs := repo.snapshotLogs()
		require.Len(t, logs, 1)
		require.True(t, logs[0].AutoBanned)

		// OpenAI safety hit also disables immediately.
		userRepo2 := &contentModerationTestUserRepo{user: &User{ID: 502, Email: "safety@example.com", Role: RoleUser, Status: StatusActive}}
		inv2 := &contentModerationTestAuthCacheInvalidator{}
		svc2 := NewContentModerationService(settingRepo, &contentModerationTestRepo{}, nil, nil, userRepo2, nil, inv2, nil)
		svc2.RecordOpenAISafetyEvent(context.Background(), OpenAISafetyRecordInput{
			RequestID:       "req-safety-1",
			UserID:          502,
			UserEmail:       "safety@example.com",
			Endpoint:        "/v1/responses",
			Model:           "gpt-5.3",
			Prompt:          "unsafe prompt",
			UpstreamStatus:  400,
			UpstreamCode:    "moderation_blocked",
			UpstreamMessage: "safety blocked",
		})
		require.Equal(t, StatusDisabled, userRepo2.user.Status)
		require.Equal(t, []int64{502}, inv2.userIDs)
	})
}

func TestContentModerationGetLogTrafficContext(t *testing.T) {
	auditDir := t.TempDir()
	baseTime := time.Date(2026, 12, 28, 15, 7, 52, 0, time.Local)
	writer := trafficaudit.NewWriter(auditDir, "node-a", func() time.Time { return baseTime }, nil)
	reqBody := `{"instructions":"System rules","input":[{"role":"user","content":"Full multi-turn context prompt"}]}`
	require.NoError(t, writer.WriteRecord(&trafficaudit.Record{
		Time:      baseTime.Format(time.RFC3339Nano),
		Node:      "node-a",
		RequestID: "req-ctx-123",
		UserEmail: "alice@example.com",
		Method:    "POST",
		Path:      "/v1/responses",
		Model:     "gpt-6.2-sol",
		Status:    400,
		UpstreamCalls: []trafficaudit.UpstreamRecord{
			{
				Attempt:        1,
				RequestHeaders: map[string]string{"Content-Type": "application/json"},
				RequestBody:    &trafficaudit.Body{Size: len(reqBody), Text: reqBody},
				Status:         400,
				ResponseBody:   &trafficaudit.Body{Size: 30, Text: `{"error":{"code":"cyber_policy"}}`},
			},
		},
	}))
	writer.Close()

	repo := &contextLookupTestRepo{
		byID: map[int64]*ContentModerationLog{
			77: {
				ID:           77,
				RequestID:    "req-ctx-123",
				UserEmail:    "alice@example.com",
				Endpoint:     "/v1/responses",
				Model:        "gpt-6.2-sol",
				InputExcerpt: "Full multi-turn context prompt",
				CreatedAt:    baseTime,
			},
		},
	}
	svc := NewContentModerationService(nil, repo, nil, nil, nil, nil, nil, nil)

	view, err := svc.getLogTrafficContextFromDir(context.Background(), 77, auditDir)
	require.NoError(t, err)
	require.True(t, view.Found)
	require.Equal(t, "request_id", view.MatchedBy)
	require.Equal(t, "req-ctx-123", view.RequestID)
	require.Len(t, view.Messages, 2)
	require.Equal(t, "instructions", view.Messages[0].Role)
	require.Equal(t, "Full multi-turn context prompt", view.Messages[1].Text)

	// Missing log ID returns 404 error.
	_, err = svc.getLogTrafficContextFromDir(context.Background(), 999, auditDir)
	require.Error(t, err)
}
