package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/codex2api/auth"
)

func TestHighUsagePenaltySettings(t *testing.T) {
	handler, db, path := newTransient429SettingsAdminHandler(t)
	check := func(method, body string, status int, wantThreshold float64, wantPenalty int) {
		t.Helper()
		response := invokeTransient429SettingsAdmin(handler, method, body)
		if response.Code != status {
			t.Fatalf("%s %s: status=%d, want %d", method, body, response.Code, status)
		}
		if status == http.StatusOK {
			var result struct {
				Threshold *float64 `json:"high_usage_7d_threshold_percent"`
				Penalty   *int     `json:"high_usage_score_penalty"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Threshold == nil || result.Penalty == nil ||
				*result.Threshold != wantThreshold || *result.Penalty != wantPenalty {
				t.Fatalf("%s %s: response=%s, err=%v", method, body, response.Body.String(), err)
			}
		}
		stored, err := db.GetSystemSettings(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		threshold, penalty := handler.store.GetHighUsagePenalty()
		if stored.HighUsage7dThresholdPercent != wantThreshold || stored.HighUsageScorePenalty != wantPenalty ||
			threshold != wantThreshold || penalty != wantPenalty {
			t.Fatalf("%s %s: persisted=%v/%d live=%v/%d, want %v/%d", method, body,
				stored.HighUsage7dThresholdPercent, stored.HighUsageScorePenalty, threshold, penalty, wantThreshold, wantPenalty)
		}
	}
	check(http.MethodGet, "", 200, 0, 500)
	check(http.MethodPut, `{"high_usage_7d_threshold_percent":89.5}`, 200, 89.5, 500)
	check(http.MethodPut, `{"high_usage_score_penalty":1000}`, 200, 89.5, 1000)
	check(http.MethodPut, `{"site_name":"unrelated","auto_pause_7d_threshold":0.8}`, 200, 89.5, 1000)
	check(http.MethodPut, `{"high_usage_7d_threshold_percent":null,"high_usage_score_penalty":null}`, 200, 89.5, 1000)
	for _, v := range []string{"-0.01", "100.01", "NaN", `"90"`, "true"} {
		check(http.MethodPut, `{"high_usage_7d_threshold_percent":`+v+`}`, 400, 89.5, 1000)
	}
	for _, v := range []string{"-1", "1001", "12.5", `"500"`, "true"} {
		check(http.MethodPut, `{"high_usage_score_penalty":`+v+`}`, 400, 89.5, 1000)
	}

	// 另一实例刚改过库里的值，本实例还没同步：保存其他设置或只改其中一项都不能把它改回去。
	stored, err := db.GetSystemSettings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	stored.HighUsage7dThresholdPercent, stored.HighUsageScorePenalty = 70, 300
	if err := db.UpdateSystemSettings(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	check(http.MethodPut, `{"high_usage_score_penalty":40}`, 200, 70, 40)

	reloaded := auth.NewStore(nil, nil, stored)
	defer reloaded.Stop()
	if threshold, penalty := reloaded.GetHighUsagePenalty(); threshold != 70 || penalty != 300 {
		t.Fatalf("reloaded = %v/%d, want 70/300", threshold, penalty)
	}

	check(http.MethodPut, `{"high_usage_7d_threshold_percent":100,"high_usage_score_penalty":0}`, 200, 100, 0)
	check(http.MethodPut, `{"high_usage_7d_threshold_percent":0}`, 200, 0, 0)
	installTransient429SettingsTrigger(t, path, `CREATE TRIGGER reject_high_usage BEFORE INSERT ON system_settings
		BEGIN SELECT RAISE(ABORT, 'synthetic save failure'); END`)
	check(http.MethodPut, `{"high_usage_7d_threshold_percent":90}`, 500, 0, 0)
	check(http.MethodPut, `{"high_usage_score_penalty":500}`, 500, 0, 0)
}
