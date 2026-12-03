package bancapture

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func TestDefaultSettingsMatchUserSpec(t *testing.T) {
	cfg := DefaultSettings()
	if !cfg.Enabled {
		t.Fatalf("expected Enabled=true by default")
	}
	if cfg.RollingWindowMinutes != 10 {
		t.Fatalf("RollingWindowMinutes = %d, want 10", cfg.RollingWindowMinutes)
	}
	if cfg.PerAccountMaxMB != 512 {
		t.Fatalf("PerAccountMaxMB = %d, want 512", cfg.PerAccountMaxMB)
	}
	if cfg.ArchiveRetentionDays != 7 {
		t.Fatalf("ArchiveRetentionDays = %d, want 7", cfg.ArchiveRetentionDays)
	}
}

func TestClassifyAccountBanStrictExcludesPlain401(t *testing.T) {
	nonBanCases := []struct {
		name   string
		status int
		body   string
	}{
		{"empty_401", 401, ""},
		{"bare_unauthorized_text", 401, "Unauthorized"},
		{"token_expired_401", 401, `{"error":{"code":"token_expired","message":"Your authentication token has expired"}}`},
		{"invalid_api_key_401", 401, `{"error":{"code":"invalid_api_key","message":"Incorrect API key provided"}}`},
		{"missing_scope_401", 401, `{"error":{"code":"missing_scope","message":"Missing scopes: api.responses.write"}}`},
		{"refresh_token_reused_401", 401, `{"error":{"code":"refresh_token_reused","message":"Refresh token already used"}}`},
		{"invalid_grant_401", 401, `{"error":"invalid_grant","error_description":"token expired"}`},
		{"plain_payment_required_402", 402, `{"error":{"code":"payment_required","message":"Please add a payment method"}}`},
		{"cloudflare_html_403", 403, `<html><body>Just a moment... Cloudflare</body></html>`},
		{"codex_access_restricted_403", 403, `{"error":{"code":"codex_access_restricted","message":"Model unavailable for current plan"}}`},
		{"usage_limit_429", 429, `{"error":{"code":"usage_limit_reached","message":"You have reached your usage limit"}}`},
		{"cyber_policy_400", 400, `{"error":{"code":"cyber_policy","message":"Blocked by safety policy"}}`},
	}

	for _, tc := range nonBanCases {
		t.Run("nonban_"+tc.name, func(t *testing.T) {
			code, _, banned := ClassifyAccountBan(tc.status, []byte(tc.body))
			if banned {
				t.Fatalf("expected banned=false for %s (status=%d), got banned=true code=%q", tc.name, tc.status, code)
			}
		})
	}

	banCases := []struct {
		name     string
		status   int
		body     string
		wantCode string
	}{
		{
			name:     "401_account_deactivated",
			status:   401,
			body:     `{"error":{"message":"Your OpenAI account has been deactivated","type":"invalid_request_error","code":"account_deactivated"}}`,
			wantCode: "account_deactivated",
		},
		{
			name:     "402_deactivated_workspace",
			status:   402,
			body:     `{"detail":{"code":"deactivated_workspace","message":"Your workspace has been deactivated"}}`,
			wantCode: "deactivated_workspace",
		},
		{
			name:     "403_agent_runtime_deleted",
			status:   403,
			body:     `{"error":{"code":"biscuit_baker_service_agent_error_status","message":"Agent runtime has been deleted"}}`,
			wantCode: "agent_runtime_deleted",
		},
		{
			name:     "403_account_suspended",
			status:   403,
			body:     `{"error":{"code":"account_suspended","message":"This account has been suspended for violating our terms"}}`,
			wantCode: "account_suspended",
		},
		{
			name:     "ws_wrapped_deactivated_workspace",
			status:   402,
			body:     `websocket handshake failed: bad handshake (HTTP 402): {"detail":{"code":"deactivated_workspace"}}`,
			wantCode: "deactivated_workspace",
		},
	}

	for _, tc := range banCases {
		t.Run("ban_"+tc.name, func(t *testing.T) {
			code, _, banned := ClassifyAccountBan(tc.status, []byte(tc.body))
			if !banned {
				t.Fatalf("expected banned=true for %s", tc.name)
			}
			if code != tc.wantCode {
				t.Fatalf("code = %q, want %q", code, tc.wantCode)
			}
		})
	}
}

func TestSanitizeHeadersRedactsCredentialsPreservesStructure(t *testing.T) {
	h := http.Header{
		"Authorization":         {"Bearer secret-jwt-token-value-123456"},
		"Cookie":                {"__cf_bm=abc; session=xyz"},
		"X-Api-Key":             {"sk-super-secret-key"},
		"Agent-Assertion":       {"eyJhbGciOiJSUzI1NiJ9.secret"},
		"User-Agent":            {"codex_cli_rs/0.118.0 (Mac OS 15.0; arm64)"},
		"X-Codex-Turn-Metadata": {`{"turn_id":"019a0000-0000-7000-8000-000000000001"}`},
		"Session_id":            {"sess-123"},
	}
	sanitized := SanitizeHeaders(h)
	byKey := make(map[string]string, len(sanitized))
	for _, e := range sanitized {
		byKey[e.Key] = e.Value
	}

	if strings.Contains(byKey["Authorization"], "secret-jwt-token") || !strings.HasPrefix(byKey["Authorization"], "Bearer [REDACTED") {
		t.Fatalf("Authorization not properly redacted: %q", byKey["Authorization"])
	}
	if strings.Contains(byKey["Cookie"], "session=xyz") {
		t.Fatalf("Cookie leaked: %q", byKey["Cookie"])
	}
	if strings.Contains(byKey["X-Api-Key"], "sk-super-secret") {
		t.Fatalf("X-Api-Key leaked: %q", byKey["X-Api-Key"])
	}
	if strings.Contains(byKey["Agent-Assertion"], "eyJhbGciOiJSUzI1NiJ9") {
		t.Fatalf("Agent-Assertion leaked: %q", byKey["Agent-Assertion"])
	}
	if byKey["User-Agent"] != "codex_cli_rs/0.118.0 (Mac OS 15.0; arm64)" {
		t.Fatalf("User-Agent altered: %q", byKey["User-Agent"])
	}
	if !strings.Contains(byKey["X-Codex-Turn-Metadata"], "turn_id") {
		t.Fatalf("X-Codex-Turn-Metadata altered: %q", byKey["X-Codex-Turn-Metadata"])
	}
	if byKey["Session_id"] != "sess-123" {
		t.Fatalf("Session_id altered: %q", byKey["Session_id"])
	}
}

func TestBanFreeze10MinWindowAndLinkedSiblings(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	mgr, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()
	mgr.nowFunc = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	// Old record from 12 minutes ago (> 10m window) — must be excluded from freeze.
	mgr.Record(PacketRecord{
		CapturedAt: curTime.Add(-12 * time.Minute),
		AccountID:  101,
		Endpoint:   "/v1/responses",
		Transport:  "websocket",
		Inbound:    PacketSide{Body: `{"msg":"too_old"}`, BodyBytes: 17},
		Outbound:   PacketSide{Body: `{"msg":"too_old_out"}`, BodyBytes: 21},
		Response:   PacketResponse{StatusCode: 200},
	})
	// Recent record on sibling Team seat #102 (4m ago) — must be included when #101 hits deactivated_workspace.
	mgr.Record(PacketRecord{
		CapturedAt: curTime.Add(-4 * time.Minute),
		AccountID:  102,
		Endpoint:   "/v1/responses",
		Transport:  "websocket",
		Inbound:    PacketSide{Body: `{"msg":"sibling_smoking_gun"}`, BodyBytes: 29},
		Outbound:   PacketSide{Body: `{"msg":"sibling_smoking_gun_out"}`, BodyBytes: 33},
		Response:   PacketResponse{StatusCode: 200},
	})
	// Triggering ban request on #101 (now).
	mgr.Record(PacketRecord{
		CapturedAt: curTime,
		AccountID:  101,
		Endpoint:   "/v1/responses",
		Transport:  "http",
		Inbound:    PacketSide{Body: `{"msg":"innocent_trigger"}`, BodyBytes: 26},
		Outbound:   PacketSide{Body: `{"msg":"innocent_trigger_out"}`, BodyBytes: 30},
		Response:   PacketResponse{StatusCode: 402, ErrorCode: "deactivated_workspace"},
	})

	mgr.TriggerBanFreeze(BanEvent{
		TriggerAccountID: 101,
		AccountEmail:     "seat1@example.invalid",
		PlanType:         "team",
		WorkspaceID:      "ws-team-01",
		LinkedAccountIDs: []int64{102, 103},
		BanCode:          "deactivated_workspace",
		BanMessage:       "Workspace deactivated",
		StatusCode:       402,
		Endpoint:         "/v1/responses",
		OccurredAt:       curTime,
	})
	mgr.Flush()

	archives, err := mgr.ListArchives()
	if err != nil {
		t.Fatalf("ListArchives: %v", err)
	}
	if len(archives) != 1 {
		t.Fatalf("expected 1 archive, got %d", len(archives))
	}
	arch := archives[0]
	if arch.Kind != ArchiveKindBanFreeze {
		t.Fatalf("kind = %q, want %q", arch.Kind, ArchiveKindBanFreeze)
	}
	if arch.RecordCount != 2 {
		t.Fatalf("record_count = %d, want 2 (1 sibling + 1 trigger, excluding 12m-old record)", arch.RecordCount)
	}
	if len(arch.LinkedAccountIDs) != 1 || arch.LinkedAccountIDs[0] != 102 {
		t.Fatalf("linked_account_ids = %v, want [102]", arch.LinkedAccountIDs)
	}

	page, err := mgr.ReadArchiveRecords(arch.ID, 1, 10, 0)
	if err != nil {
		t.Fatalf("ReadArchiveRecords: %v", err)
	}
	if page.Total != 2 || len(page.Records) != 2 {
		t.Fatalf("page total=%d len=%d, want 2", page.Total, len(page.Records))
	}
	if page.Records[0].AccountID != 102 || page.Records[1].AccountID != 101 {
		t.Fatalf("expected chronological order [102, 101], got [%d, %d]", page.Records[0].AccountID, page.Records[1].AccountID)
	}

	// Verify both .jsonl (decompressed) and .jsonl.zst (raw) downloads match.
	rcJSONL, fnameJSONL, _, err := mgr.OpenArchiveDownload(arch.ID, true)
	if err != nil {
		t.Fatalf("OpenArchiveDownload jsonl: %v", err)
	}
	jsonlBytes, _ := io.ReadAll(rcJSONL)
	_ = rcJSONL.Close()
	if !strings.HasSuffix(fnameJSONL, ".jsonl") {
		t.Fatalf("unexpected jsonl filename %q", fnameJSONL)
	}

	rcZst, fnameZst, _, err := mgr.OpenArchiveDownload(arch.ID, false)
	if err != nil {
		t.Fatalf("OpenArchiveDownload zst: %v", err)
	}
	zstBytes, _ := io.ReadAll(rcZst)
	_ = rcZst.Close()
	if !strings.HasSuffix(fnameZst, ".jsonl.zst") {
		t.Fatalf("unexpected zst filename %q", fnameZst)
	}

	zr, err := zstd.NewReader(bytes.NewReader(zstBytes))
	if err != nil {
		t.Fatalf("zstd reader: %v", err)
	}
	decompressedZst, _ := io.ReadAll(zr)
	zr.Close()
	if !bytes.Equal(jsonlBytes, decompressedZst) {
		t.Fatalf("jsonl and decompressed zst downloads differ")
	}
	lines := strings.Split(strings.TrimSpace(string(jsonlBytes)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON lines, got %d", len(lines))
	}
	var parsed PacketRecord
	if err := json.Unmarshal([]byte(lines[0]), &parsed); err != nil || parsed.AccountID != 102 {
		t.Fatalf("unexpected first NDJSON record: err=%v rec=%+v", err, parsed)
	}
}

func TestArchiveRetentionConfigurableAutoDestroy(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	cfg.ArchiveRetentionDays = 7

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	setNow := func(ts time.Time) {
		clockMu.Lock()
		curTime = ts
		clockMu.Unlock()
	}

	mgr, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()
	mgr.nowFunc = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	// Day 0: create archive for account 201.
	mgr.Record(PacketRecord{CapturedAt: curTime, AccountID: 201, Endpoint: "/v1/responses", Inbound: PacketSide{Body: "day0", BodyBytes: 4}})
	mgr.TriggerBanFreeze(BanEvent{TriggerAccountID: 201, BanCode: "account_deactivated", OccurredAt: curTime})
	mgr.Flush()

	// Day 5: create archive for account 202.
	setNow(curTime.Add(5 * 24 * time.Hour))
	mgr.Record(PacketRecord{CapturedAt: curTime, AccountID: 202, Endpoint: "/v1/responses", Inbound: PacketSide{Body: "day5", BodyBytes: 4}})
	mgr.TriggerBanFreeze(BanEvent{TriggerAccountID: 202, BanCode: "account_deactivated", OccurredAt: curTime})
	mgr.Flush()

	// Day 6: under 7d retention, BOTH archives survive.
	setNow(curTime.Add(1 * 24 * time.Hour))
	pruned, err := mgr.PruneExpiredArchives()
	if err != nil || pruned != 0 {
		t.Fatalf("day 6 under 7d retention: pruned=%d err=%v, want 0", pruned, err)
	}

	// Day 8: archive from Day 0 (8d old) must be destroyed, Day 5 (3d old) survives.
	setNow(curTime.Add(2 * 24 * time.Hour))
	pruned, err = mgr.PruneExpiredArchives()
	if err != nil || pruned != 1 {
		t.Fatalf("day 8 under 7d retention: pruned=%d err=%v, want 1", pruned, err)
	}
	remaining, _ := mgr.ListArchives()
	if len(remaining) != 1 || remaining[0].AccountID != 202 {
		t.Fatalf("expected only account 202 archive to remain, got %+v", remaining)
	}

	// Adjust retention down to 2 days -> Day 5 archive (now 3d old) is destroyed immediately on UpdateSettings!
	cfg.ArchiveRetentionDays = 2
	mgr.UpdateSettings(cfg)
	remaining, _ = mgr.ListArchives()
	if len(remaining) != 0 {
		t.Fatalf("expected 0 archives after lowering retention to 2d, got %d", len(remaining))
	}
}

func TestConditionalArmedCaptureFilters(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultSettings()
	cfg.Filter = CaptureFilter{
		Transport:    "websocket",
		Endpoints:    []string{"/v1/responses"},
		BodyKeywords: []string{"web_search"},
		UAKeywords:   []string{"codex_cli_rs"},
	}

	mgr, err := NewManager(dir, cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	armed := mgr.Arm(10, "manual_test")
	if !armed.Active {
		t.Fatalf("expected armed window to be active")
	}

	// Non-matching HTTP record.
	mgr.Record(PacketRecord{
		AccountID: 301,
		Endpoint:  "/v1/responses",
		Transport: "http",
		Inbound:   PacketSide{UserAgent: "codex_cli_rs/0.118", Body: `{"tools":[{"type":"web_search"}]}`, BodyBytes: 33},
	})
	// Non-matching WS record (missing body keyword).
	mgr.Record(PacketRecord{
		AccountID: 301,
		Endpoint:  "/v1/responses",
		Transport: "websocket",
		Inbound:   PacketSide{UserAgent: "codex_cli_rs/0.118", Body: `{"input":"hello"}`, BodyBytes: 17},
	})
	// Matching WS record.
	mgr.Record(PacketRecord{
		AccountID: 301,
		Endpoint:  "/v1/responses",
		Transport: "websocket",
		Inbound:   PacketSide{UserAgent: "codex_cli_rs/0.118", Body: `{"tools":[{"type":"web_search"}]}`, BodyBytes: 33},
		Response:  PacketResponse{StatusCode: 200},
	})
	mgr.Flush()

	archives, err := mgr.ListArchives()
	if err != nil || len(archives) != 1 {
		t.Fatalf("expected 1 conditional archive, got len=%d err=%v", len(archives), err)
	}
	if archives[0].Kind != ArchiveKindConditional || archives[0].RecordCount != 1 {
		t.Fatalf("unexpected conditional archive meta: %+v", archives[0])
	}

	disarmed := mgr.Disarm()
	if disarmed.Active {
		t.Fatalf("expected armed=false after Disarm")
	}
}
