package repository

import (
	"context"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/usagestats"
)

// GetMonthlyUserDailyBilling aggregates usage_logs.total_cost per (user, day)
// within [startTime, endTime) using tzName for day bucketing, excluding zero-cost rows.
func (r *usageLogRepository) GetMonthlyUserDailyBilling(
	ctx context.Context,
	startTime, endTime time.Time,
	tzName string,
) (results []usagestats.MonthlyUserDailyBillingRow, err error) {
	tz := strings.TrimSpace(tzName)
	if tz == "" {
		tz = resolveUsageStatsTimezone()
	}

	const query = `
		SELECT
			u.user_id,
			COALESCE(us.email, '') AS email,
			COALESCE(us.username, '') AS username,
			TO_CHAR(u.created_at AT TIME ZONE $3, 'YYYY-MM-DD') AS date,
			COALESCE(SUM(u.total_cost), 0)::double precision AS total_cost
		FROM usage_logs u
		LEFT JOIN users us ON u.user_id = us.id
		WHERE u.created_at >= $1
		  AND u.created_at < $2
		  AND u.total_cost > 0
		GROUP BY u.user_id, us.email, us.username, date
		HAVING COALESCE(SUM(u.total_cost), 0) > 0
		ORDER BY u.user_id ASC, date ASC
	`

	rows, err := r.sql.QueryContext(ctx, query, startTime, endTime, tz)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
			results = nil
		}
	}()

	results = make([]usagestats.MonthlyUserDailyBillingRow, 0)
	for rows.Next() {
		var row usagestats.MonthlyUserDailyBillingRow
		if err = rows.Scan(&row.UserID, &row.Email, &row.Username, &row.Date, &row.TotalCost); err != nil {
			return nil, err
		}
		results = append(results, row)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}

	return results, nil
}
