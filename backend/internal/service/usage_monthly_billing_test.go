//go:build unit

package service

import (
	"context"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/timezone"
	"github.com/Wei-Shaw/sub2api/internal/pkg/usagestats"
	"github.com/stretchr/testify/require"
)

type monthlyBillingRepoStub struct {
	UsageLogRepository
	gotStart  time.Time
	gotEnd    time.Time
	gotTZName string
	rows      []usagestats.MonthlyUserDailyBillingRow
	err       error
}

func (s *monthlyBillingRepoStub) GetMonthlyUserDailyBilling(_ context.Context, startTime, endTime time.Time, tzName string) ([]usagestats.MonthlyUserDailyBillingRow, error) {
	s.gotStart = startTime
	s.gotEnd = endTime
	s.gotTZName = tzName
	return s.rows, s.err
}

func TestUsageServiceGetMonthlyBilling(t *testing.T) {
	require.NoError(t, timezone.Init("Asia/Shanghai"))

	t.Run("aggregates sparse daily USD total_cost, sorts users and days, computes exact record start/end dates", func(t *testing.T) {
		repo := &monthlyBillingRepoStub{
			rows: []usagestats.MonthlyUserDailyBillingRow{
				// User 10 has 0.1 + 0.2 to verify decimal summation avoids 0.30000000000000004.
				{UserID: 10, Email: "alice@example.com", Username: "alice", Date: "2026-12-10", TotalCost: 0.2},
				{UserID: 10, Email: "alice@example.com", Username: "alice", Date: "2026-12-03", TotalCost: 0.1},
				// Zero-cost row must be ignored defensively.
				{UserID: 11, Email: "zero@example.com", Username: "zero", Date: "2026-12-01", TotalCost: 0},
				// User 20 spent more than user 10, so user 20 should rank first.
				{UserID: 20, Email: "bob@example.com", Username: "bob", Date: "2026-12-29", TotalCost: 5.5},
				{UserID: 20, Email: "bob@example.com", Username: "bob", Date: "2026-12-05", TotalCost: 1.25},
				// Tie with user 10 -> user_id 5 comes before user_id 10.
				{UserID: 5, Email: "carol@example.com", Username: "carol", Date: "2026-12-15", TotalCost: 0.3},
			},
		}
		svc := NewUsageService(repo, nil, nil, nil)

		report, err := svc.GetMonthlyBilling(context.Background(), "2026-12")
		require.NoError(t, err)

		loc, err := time.LoadLocation("Asia/Shanghai")
		require.NoError(t, err)
		require.Equal(t, time.Date(2026, 12, 1, 0, 0, 0, 0, loc), repo.gotStart)
		require.Equal(t, time.Date(2027, 1, 1, 0, 0, 0, 0, loc), repo.gotEnd)
		require.Equal(t, "Asia/Shanghai", repo.gotTZName)

		require.Equal(t, "2026-12", report.Month)
		require.Equal(t, "USD", report.Currency)
		require.Equal(t, "2026-12-03", report.StartDate)
		require.Equal(t, "2026-12-29", report.EndDate)
		require.Equal(t, 7.35, report.TotalCost)

		require.Len(t, report.Users, 3)
		require.Equal(t, usagestats.MonthlyBillingUserItem{
			UserID:    20,
			Username:  "bob",
			Email:     "bob@example.com",
			TotalCost: 6.75,
			Daily: []usagestats.MonthlyBillingDailyCost{
				{Date: "2026-12-05", Cost: 1.25},
				{Date: "2026-12-29", Cost: 5.5},
			},
		}, report.Users[0])
		require.Equal(t, usagestats.MonthlyBillingUserItem{
			UserID:    5,
			Username:  "carol",
			Email:     "carol@example.com",
			TotalCost: 0.3,
			Daily: []usagestats.MonthlyBillingDailyCost{
				{Date: "2026-12-15", Cost: 0.3},
			},
		}, report.Users[1])
		require.Equal(t, usagestats.MonthlyBillingUserItem{
			UserID:    10,
			Username:  "alice",
			Email:     "alice@example.com",
			TotalCost: 0.3,
			Daily: []usagestats.MonthlyBillingDailyCost{
				{Date: "2026-12-03", Cost: 0.1},
				{Date: "2026-12-10", Cost: 0.2},
			},
		}, report.Users[2])
	})

	t.Run("leap year February range and empty month returns empty array and empty dates", func(t *testing.T) {
		repo := &monthlyBillingRepoStub{}
		svc := NewUsageService(repo, nil, nil, nil)

		report, err := svc.GetMonthlyBilling(context.Background(), "2024-02")
		require.NoError(t, err)

		loc, err := time.LoadLocation("Asia/Shanghai")
		require.NoError(t, err)
		require.Equal(t, time.Date(2024, 2, 1, 0, 0, 0, 0, loc), repo.gotStart)
		require.Equal(t, time.Date(2024, 3, 1, 0, 0, 0, 0, loc), repo.gotEnd)

		require.Equal(t, "2024-02", report.Month)
		require.Equal(t, "USD", report.Currency)
		require.Empty(t, report.StartDate)
		require.Empty(t, report.EndDate)
		require.Zero(t, report.TotalCost)
		require.NotNil(t, report.Users)
		require.Empty(t, report.Users)
	})

	t.Run("rejects malformed month values", func(t *testing.T) {
		svc := NewUsageService(&monthlyBillingRepoStub{}, nil, nil, nil)
		for _, bad := range []string{"", "2026-1", "2026-00", "2026-13", "2026/12", "2026-12-01", "abcd-ef"} {
			_, err := svc.GetMonthlyBilling(context.Background(), bad)
			require.Error(t, err, "expected error for month=%q", bad)
		}
	})
}
