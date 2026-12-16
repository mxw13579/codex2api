package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
)

func TestPromptRiskTrustAdminHistoryIsReadOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.New("sqlite", filepath.Join(t.TempDir(), "admin-risk-trust.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.InsertPromptFilterLog(t.Context(), &database.PromptFilterLogInput{
		Source: "local_filter", Action: "allow", ReviewModel: "review-model", ReviewFlagged: false,
		NewAPIPolicyStatus: "verified", NewAPIPlatform: "gateway-a", NewAPIUserID: "trusted-admin-user",
	}); err != nil {
		t.Fatal(err)
	}
	key := database.PromptRiskNewAPIUserSubjectKey("gateway-a", "trusted-admin-user")
	policy, err := db.UpsertPromptRiskTrustPolicy(t.Context(), database.PromptRiskTrustPolicyInput{
		SubjectType: database.PromptRiskSubjectNewAPIUser, SubjectKey: key,
		Reason: "legacy fixture", RiskThreshold: 35, ValidUntil: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{db: db, adminSecretEnv: "fixture-admin", adminAuthThrottle: newAdminAuthThrottle()}
	router := gin.New()
	h.RegisterRoutes(router)
	path := "/api/admin/prompt-policy/risk-profiles/newapi_user/" + key
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, path+"/trust", strings.NewReader(`{"duration_hours":24,"risk_threshold":35,"reason":"fixture"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Admin-Key", "fixture-admin")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s trust status=%d", method, w.Code)
		}
	}
	detail := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-Admin-Key", "fixture-admin")
	router.ServeHTTP(detail, req)
	if detail.Code != http.StatusOK {
		t.Fatalf("detail status=%d body=%s", detail.Code, detail.Body.String())
	}
	var response struct {
		Profile struct {
			TrustPolicy *database.PromptRiskTrustPolicy `json:"trust_policy"`
		} `json:"profile"`
		TrustEvents []database.PromptRiskTrustEvent `json:"trust_events"`
	}
	if err := json.Unmarshal(detail.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	got := response.Profile.TrustPolicy
	if got == nil || got.ID != policy.ID || got.Status != database.PromptRiskTrustStatusActive ||
		len(response.TrustEvents) != 1 || response.TrustEvents[0].EventType != database.PromptRiskTrustEventGranted {
		t.Fatalf("unexpected trust history: %+v events=%+v", got, response.TrustEvents)
	}
}
