package usagestats

// MonthlyUserDailyBillingRow represents one aggregated (user, day) USD total_cost row from storage.
type MonthlyUserDailyBillingRow struct {
	UserID    int64
	Email     string
	Username  string
	Date      string  // YYYY-MM-DD in server timezone
	TotalCost float64 // Standard USD cost (usage_logs.total_cost)
}

// MonthlyBillingDailyCost represents one user's USD spend on a single day.
type MonthlyBillingDailyCost struct {
	Date string  `json:"date"`
	Cost float64 `json:"cost"`
}

// MonthlyBillingUserItem represents one user's monthly USD billing summary and sparse daily breakdown.
type MonthlyBillingUserItem struct {
	UserID    int64                     `json:"user_id"`
	Username  string                    `json:"username"`
	Email     string                    `json:"email"`
	TotalCost float64                   `json:"total_cost"`
	Daily     []MonthlyBillingDailyCost `json:"daily"`
}

// MonthlyBillingReport is the response payload for GET /api/v1/admin/usage/monthly-billing.
type MonthlyBillingReport struct {
	Month     string                   `json:"month"`
	Currency  string                   `json:"currency"`
	StartDate string                   `json:"start_date"`
	EndDate   string                   `json:"end_date"`
	TotalCost float64                  `json:"total_cost"`
	Users     []MonthlyBillingUserItem `json:"users"`
}
