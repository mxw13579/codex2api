package bancapture

import (
	"testing"
	"time"
)

// 9. token_revoked is a trigger (reason token_revoked); the other plain 401
// codes stay ignored.
func TestClassifyAccountBanTokenRevoked(t *testing.T) {
	banned := []struct {
		name   string
		status int
		body   string
	}{
		{"code", 401, `{"error":{"message":"Your authentication token has been invalidated.","type":"invalid_request_error","code":"token_revoked"}}`},
		{"code_upper", 401, `{"error":{"code":"TOKEN_REVOKED"}}`},
		{"detail_code", 401, `{"detail":{"code":"token_revoked"}}`},
		{"message_only", 401, `{"error":{"message":"Encountered invalidated oauth token for user, failing request","type":"invalid_request_error"}}`},
		{"ws_frame_error", 0, `{"type":"error","error":{"type":"invalid_request_error","code":"token_revoked","message":"token revoked"}}`},
		{"ws_response_failed", 0, `{"type":"response.failed","response":{"error":{"code":"token_revoked","message":"Encountered invalidated oauth token for user"}}}`},
		{"ws_handshake_text", 401, "websocket handshake failed: bad handshake (HTTP 401): {\"error\":{\"code\":\"token_revoked\"}}"},
		{"ws_handshake_text_message_only", 401, "websocket handshake failed: HTTP 401: Encountered invalidated oauth token for user"},
	}
	for _, tc := range banned {
		code, detail, ok := ClassifyAccountBan(tc.status, []byte(tc.body))
		if !ok || code != BanCodeTokenRevoked {
			t.Fatalf("%s: code=%q banned=%v, want token_revoked", tc.name, code, ok)
		}
		if detail == "" {
			t.Fatalf("%s: empty detail", tc.name)
		}
	}

	ignored := []struct {
		name   string
		status int
		body   string
	}{
		{"token_expired", 401, `{"error":{"code":"token_expired","message":"Provided authentication token is expired. Please try signing in again."}}`},
		{"token_invalidated", 401, `{"error":{"code":"token_invalidated","message":"Your authentication token has been invalidated. Please try signing in again."}}`},
		{"refresh_token_revoked", 401, `{"error":{"code":"refresh_token_revoked","message":"Your refresh token has been revoked"}}`},
		{"refresh_token_expired", 401, `{"error":{"code":"refresh_token_expired"}}`},
		{"bare_401", 401, ``},
		{"bare_401_text", 401, `Unauthorized`},
		// Model output quoting the message is not an error.
		{"model_output", 200, `{"type":"response.output_text.delta","delta":"Encountered invalidated oauth token for user"}`},
		{"model_output_code", 200, `{"type":"response.output_text.delta","delta":"{\"code\":\"token_revoked\"}"}`},
	}
	for _, tc := range ignored {
		if code, _, ok := ClassifyAccountBan(tc.status, []byte(tc.body)); ok {
			t.Fatalf("%s: banned with code %q, want ignored", tc.name, code)
		}
	}
}

// 9. A token_revoked save does not arm a follow-up conditional capture;
// account_deactivated still does when AutoArmOnBan is on.
func TestTokenRevokedDoesNotAutoArm(t *testing.T) {
	now := time.Date(2026, 12, 6, 17, 0, 0, 0, time.UTC)
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = true
	m := newStoreTestManager(t, cfg, &now)
	body := []byte(`{"input":[{"type":"message","content":"hello"}]}`)
	m.handleRecord(storeTestRecord("r-1", now, 21, body, body))
	m.handleRecord(storeTestRecord("r-2", now, 22, body, body))

	m.handleBanFreeze(BanEvent{TriggerAccountID: 21, BanCode: BanCodeTokenRevoked, StatusCode: 401})
	meta := onlyArchive(t, m)
	if meta.BanCode != BanCodeTokenRevoked || meta.RecordCount != 1 {
		t.Fatalf("token_revoked archive = %+v", meta)
	}
	if m.armed != nil {
		t.Fatalf("token_revoked armed a conditional capture")
	}

	m.handleBanFreeze(BanEvent{TriggerAccountID: 22, BanCode: "account_deactivated", StatusCode: 401})
	if m.armed == nil || !m.armed.autoTriggered {
		t.Fatalf("account_deactivated did not arm a conditional capture")
	}
}

// The public path keeps the per-(account, code) 30-minute dedupe for
// token_revoked too.
func TestTokenRevokedFreezeDedupe(t *testing.T) {
	cfg := DefaultSettings()
	cfg.AutoArmOnBan = false
	m, err := NewManager(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	body := []byte(`{"input":[{"type":"message","content":"hello"}]}`)
	m.Record(storeTestRecord("r-1", time.Now(), 31, body, body))
	for i := 0; i < 3; i++ {
		m.TriggerBanFreeze(BanEvent{TriggerAccountID: 31, BanCode: BanCodeTokenRevoked})
	}
	m.Flush()
	archives, err := m.ListArchives()
	if err != nil || len(archives) != 1 {
		t.Fatalf("archives = %d err %v, want one save for repeated token_revoked", len(archives), err)
	}
	if st := m.Status(); st.Armed.Active {
		t.Fatalf("token_revoked armed a capture through the public path")
	}
}
