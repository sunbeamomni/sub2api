//go:build unit

package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/adminaccess"
	"github.com/Wei-Shaw/sub2api/internal/pkg/usagestats"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type monthlyBillingHandlerRepoStub struct {
	service.UsageLogRepository
	rows []usagestats.MonthlyUserDailyBillingRow
}

func (s *monthlyBillingHandlerRepoStub) GetMonthlyUserDailyBilling(_ context.Context, _, _ time.Time, _ string) ([]usagestats.MonthlyUserDailyBillingRow, error) {
	return s.rows, nil
}

func TestUsageHandlerMonthlyBilling(t *testing.T) {
	gin.SetMode(gin.TestMode)

	repo := &monthlyBillingHandlerRepoStub{
		rows: []usagestats.MonthlyUserDailyBillingRow{
			{UserID: 12, Email: "alice@company.com", Username: "alice", Date: "2026-12-02", TotalCost: 12.34},
			{UserID: 12, Email: "alice@company.com", Username: "alice", Date: "2026-12-18", TotalCost: 7.66},
			{UserID: 34, Email: "bob@company.com", Username: "bob", Date: "2026-12-01", TotalCost: 25.0},
		},
	}
	usageSvc := service.NewUsageService(repo, nil, nil, nil)
	handler := NewUsageHandler(usageSvc, nil, nil, nil)

	router := gin.New()
	router.GET("/api/v1/admin/usage/monthly-billing", handler.MonthlyBilling)

	t.Run("returns monthly billing report without timezone field", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/usage/monthly-billing?month=2026-12", nil)
		router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var envelope struct {
			Code    int                    `json:"code"`
			Message string                 `json:"message"`
			Data    map[string]interface{} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &envelope))
		require.Equal(t, 0, envelope.Code)
		require.NotContains(t, envelope.Data, "timezone")
		require.Equal(t, "2026-12", envelope.Data["month"])
		require.Equal(t, "USD", envelope.Data["currency"])
		require.Equal(t, "2026-12-01", envelope.Data["start_date"])
		require.Equal(t, "2026-12-18", envelope.Data["end_date"])
		require.Equal(t, 45.0, envelope.Data["total_cost"])

		var typed struct {
			Data usagestats.MonthlyBillingReport `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &typed))
		require.Len(t, typed.Data.Users, 2)
		require.Equal(t, int64(34), typed.Data.Users[0].UserID)
		require.Equal(t, "bob@company.com", typed.Data.Users[0].Email)
		require.Equal(t, []usagestats.MonthlyBillingDailyCost{{Date: "2026-12-01", Cost: 25.0}}, typed.Data.Users[0].Daily)
		require.Equal(t, int64(12), typed.Data.Users[1].UserID)
		require.Equal(t, 20.0, typed.Data.Users[1].TotalCost)
		require.Equal(t, []usagestats.MonthlyBillingDailyCost{
			{Date: "2026-12-02", Cost: 12.34},
			{Date: "2026-12-18", Cost: 7.66},
		}, typed.Data.Users[1].Daily)
	})

	t.Run("missing or invalid month returns 400", func(t *testing.T) {
		for _, target := range []string{
			"/api/v1/admin/usage/monthly-billing",
			"/api/v1/admin/usage/monthly-billing?month=2026-13",
			"/api/v1/admin/usage/monthly-billing?month=2026-12-01",
		} {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
			require.Equal(t, http.StatusBadRequest, rec.Code, "target=%s", target)
		}
	})

	t.Run("scoped admin permission boundary isolates usage.billing.read from usage.read", func(t *testing.T) {
		usageReadOnly := adminaccess.Policy{GlobalPermissions: []string{"usage.read"}}
		require.False(t, adminaccess.RouteAllowed(usageReadOnly, http.MethodGet, "/api/v1/admin/usage/monthly-billing"))

		billingReadOnly := adminaccess.Policy{GlobalPermissions: []string{"usage.billing.read"}}
		require.True(t, adminaccess.RouteAllowed(billingReadOnly, http.MethodGet, "/api/v1/admin/usage/monthly-billing"))
		require.False(t, adminaccess.RouteAllowed(billingReadOnly, http.MethodGet, "/api/v1/admin/usage"))

		fullAccess := adminaccess.Policy{FullAccess: true}
		require.True(t, adminaccess.RouteAllowed(fullAccess, http.MethodGet, "/api/v1/admin/usage/monthly-billing"))
	})
}
