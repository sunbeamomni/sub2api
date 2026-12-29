package service

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/timezone"
	"github.com/Wei-Shaw/sub2api/internal/pkg/usagestats"
	"github.com/shopspring/decimal"
)

type monthlyUserDailyBillingRepo interface {
	GetMonthlyUserDailyBilling(ctx context.Context, startTime, endTime time.Time, tzName string) ([]usagestats.MonthlyUserDailyBillingRow, error)
}

func resolveServerBillingLocation() (*time.Location, string) {
	if tzName := strings.TrimSpace(timezone.Name()); tzName != "" && tzName != "Local" {
		if loc, err := time.LoadLocation(tzName); err == nil {
			return loc, tzName
		}
	}
	if envTZ := strings.TrimSpace(os.Getenv("TZ")); envTZ != "" {
		if loc, err := time.LoadLocation(envTZ); err == nil {
			return loc, envTZ
		}
	}
	return time.UTC, "UTC"
}

func parseBillingMonth(raw string) (int, time.Month, string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != 7 || trimmed[4] != '-' {
		return 0, 0, "", infraerrors.BadRequest("INVALID_MONTH", "Invalid month format, use YYYY-MM")
	}
	parsed, err := time.Parse("2006-01", trimmed)
	if err != nil {
		return 0, 0, "", infraerrors.BadRequest("INVALID_MONTH", "Invalid month format, use YYYY-MM")
	}
	return parsed.Year(), parsed.Month(), trimmed, nil
}

// GetMonthlyBilling returns per-user sparse daily USD billing (usage_logs.total_cost)
// for the specified YYYY-MM month using the server's configured timezone.
func (s *UsageService) GetMonthlyBilling(ctx context.Context, month string) (*usagestats.MonthlyBillingReport, error) {
	if s == nil || s.usageRepo == nil {
		return nil, infraerrors.ServiceUnavailable("USAGE_SERVICE_UNAVAILABLE", "Usage repository is unavailable")
	}
	billingRepo, ok := s.usageRepo.(monthlyUserDailyBillingRepo)
	if !ok {
		return nil, infraerrors.ServiceUnavailable("USAGE_BILLING_UNSUPPORTED", "Monthly billing query is not supported")
	}

	year, m, normalizedMonth, err := parseBillingMonth(month)
	if err != nil {
		return nil, err
	}

	loc, tzName := resolveServerBillingLocation()
	monthStart := time.Date(year, m, 1, 0, 0, 0, 0, loc)
	monthEnd := monthStart.AddDate(0, 1, 0)

	rows, err := billingRepo.GetMonthlyUserDailyBilling(ctx, monthStart, monthEnd, tzName)
	if err != nil {
		return nil, fmt.Errorf("get monthly user daily billing: %w", err)
	}

	type userAcc struct {
		userID   int64
		username string
		email    string
		dailyMap map[string]decimal.Decimal
		total    decimal.Decimal
	}

	byUser := make(map[int64]*userAcc)
	startDate := ""
	endDate := ""

	for _, row := range rows {
		dateStr := strings.TrimSpace(row.Date)
		if dateStr == "" {
			continue
		}
		dayDec := decimal.NewFromFloat(row.TotalCost).Round(UsageBillingMonetaryScale)
		if !dayDec.IsPositive() {
			continue
		}

		acc, exists := byUser[row.UserID]
		if !exists {
			acc = &userAcc{
				userID:   row.UserID,
				username: row.Username,
				email:    row.Email,
				dailyMap: make(map[string]decimal.Decimal),
			}
			byUser[row.UserID] = acc
		} else {
			if acc.email == "" && row.Email != "" {
				acc.email = row.Email
			}
			if acc.username == "" && row.Username != "" {
				acc.username = row.Username
			}
		}

		acc.dailyMap[dateStr] = acc.dailyMap[dateStr].Add(dayDec)
		if startDate == "" || dateStr < startDate {
			startDate = dateStr
		}
		if endDate == "" || dateStr > endDate {
			endDate = dateStr
		}
	}

	accs := make([]*userAcc, 0, len(byUser))
	grandTotalDec := decimal.Zero
	for _, acc := range byUser {
		for _, v := range acc.dailyMap {
			acc.total = acc.total.Add(v)
		}
		if !acc.total.IsPositive() {
			continue
		}
		grandTotalDec = grandTotalDec.Add(acc.total)
		accs = append(accs, acc)
	}

	sort.Slice(accs, func(i, j int) bool {
		if cmp := accs[i].total.Cmp(accs[j].total); cmp != 0 {
			return cmp > 0
		}
		return accs[i].userID < accs[j].userID
	})

	users := make([]usagestats.MonthlyBillingUserItem, 0, len(accs))
	for _, acc := range accs {
		dates := make([]string, 0, len(acc.dailyMap))
		for d := range acc.dailyMap {
			dates = append(dates, d)
		}
		sort.Strings(dates)

		daily := make([]usagestats.MonthlyBillingDailyCost, 0, len(dates))
		for _, d := range dates {
			costFloat, _ := acc.dailyMap[d].Round(UsageBillingMonetaryScale).Float64()
			daily = append(daily, usagestats.MonthlyBillingDailyCost{
				Date: d,
				Cost: costFloat,
			})
		}

		userTotal, _ := acc.total.Round(UsageBillingMonetaryScale).Float64()
		users = append(users, usagestats.MonthlyBillingUserItem{
			UserID:    acc.userID,
			Username:  acc.username,
			Email:     acc.email,
			TotalCost: userTotal,
			Daily:     daily,
		})
	}

	grandTotal, _ := grandTotalDec.Round(UsageBillingMonetaryScale).Float64()
	return &usagestats.MonthlyBillingReport{
		Month:     normalizedMonth,
		Currency:  "USD",
		StartDate: startDate,
		EndDate:   endDate,
		TotalCost: grandTotal,
		Users:     users,
	}, nil
}
