//go:build unit

package repository

import (
	"context"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/Wei-Shaw/sub2api/internal/pkg/usagestats"
	"github.com/stretchr/testify/require"
)

func TestUsageLogRepositoryGetMonthlyUserDailyBilling(t *testing.T) {
	db, mock := newSQLMock(t)
	repo := &usageLogRepository{sql: db}

	loc, err := time.LoadLocation("Asia/Shanghai")
	require.NoError(t, err)
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, loc)
	end := time.Date(2027, 1, 1, 0, 0, 0, 0, loc)

	rows := sqlmock.NewRows([]string{"user_id", "email", "username", "date", "total_cost"}).
		AddRow(int64(10), "alice@example.com", "alice", "2026-12-01", 12.345).
		AddRow(int64(10), "alice@example.com", "alice", "2026-12-05", 3.5).
		AddRow(int64(22), "bob@example.com", "bob", "2026-12-29", 0.75)

	mock.ExpectQuery(`SELECT[\s\S]*SUM\(u\.total_cost\)[\s\S]*FROM usage_logs u[\s\S]*LEFT JOIN users us ON u\.user_id = us\.id[\s\S]*u\.total_cost > 0`).
		WithArgs(start, end, "Asia/Shanghai").
		WillReturnRows(rows)

	got, err := repo.GetMonthlyUserDailyBilling(context.Background(), start, end, "Asia/Shanghai")
	require.NoError(t, err)
	require.Equal(t, []usagestats.MonthlyUserDailyBillingRow{
		{UserID: 10, Email: "alice@example.com", Username: "alice", Date: "2026-12-01", TotalCost: 12.345},
		{UserID: 10, Email: "alice@example.com", Username: "alice", Date: "2026-12-05", TotalCost: 3.5},
		{UserID: 22, Email: "bob@example.com", Username: "bob", Date: "2026-12-29", TotalCost: 0.75},
	}, got)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestUsageLogRepositoryGetMonthlyUserDailyBilling_EmptyAndDefaultTimezone(t *testing.T) {
	db, mock := newSQLMock(t)
	repo := &usageLogRepository{sql: db}

	start := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	mock.ExpectQuery(`FROM usage_logs u`).
		WithArgs(start, end, resolveUsageStatsTimezone()).
		WillReturnRows(sqlmock.NewRows([]string{"user_id", "email", "username", "date", "total_cost"}))

	got, err := repo.GetMonthlyUserDailyBilling(context.Background(), start, end, "")
	require.NoError(t, err)
	require.Empty(t, got)
	require.NoError(t, mock.ExpectationsWereMet())
}
