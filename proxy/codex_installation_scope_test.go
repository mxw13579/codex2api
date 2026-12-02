package proxy

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/codex2api/auth"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
)

func configureInstallationScopeForTest(t *testing.T, value string) {
	t.Helper()
	previous := CodexInstallationIDScope()
	t.Cleanup(func() { codexInstallationIDScopeValue.Store(previous) })
	t.Setenv(codexInstallationIDScopeEnv, value)
	if err := ConfigureCodexInstallationIDScopeFromEnv(); err != nil {
		t.Fatal(err)
	}
}

// wantScopedInstallation 是单机多窗口档、未固定账号时，某个范围下某个位置的期望安装标识。
func wantScopedInstallation(scope, apiKey string, accountID int64, original string) string {
	switch scope {
	case CodexInstallationIDScopeAccount:
		return deriveStableCodexUUID(fmt.Sprintf("codex2api:codex-install-id:v1:%d", accountID))
	case CodexInstallationIDScopeAccountSource:
		return deriveAccountSourceCodexInstallationID(accountID, original)
	default:
		return deriveScopedCodexInstallationID(codexInstallationKeyIdentity(apiKey), accountID, original)
	}
}

func TestCodexInstallationIDScopeConfiguration(t *testing.T) {
	configureInstallationScopeForTest(t, "")
	if CodexInstallationIDScope() != codexInstallationIDScopeDefault {
		t.Fatalf("unset scope = %s, want default %s", CodexInstallationIDScope(), codexInstallationIDScopeDefault)
	}
	// 默认不带下游 Key：未设置即 account_source。
	if codexInstallationIDScopeDefault != CodexInstallationIDScopeAccountSource {
		t.Fatalf("default scope = %s, want %s", codexInstallationIDScopeDefault, CodexInstallationIDScopeAccountSource)
	}
	// 进程未调用配置函数时（零值）同样是默认值。
	saved := codexInstallationIDScopeValue
	codexInstallationIDScopeValue = atomic.Value{}
	if CodexInstallationIDScope() != codexInstallationIDScopeDefault {
		t.Fatalf("unconfigured scope = %s", CodexInstallationIDScope())
	}
	codexInstallationIDScopeValue = saved
	for value, want := range map[string]string{"key_account_source": CodexInstallationIDScopeKeyAccountSource, " account ": CodexInstallationIDScopeAccount, "ACCOUNT_SOURCE": CodexInstallationIDScopeAccountSource, "": codexInstallationIDScopeDefault} {
		t.Setenv(codexInstallationIDScopeEnv, value)
		if err := ConfigureCodexInstallationIDScopeFromEnv(); err != nil || CodexInstallationIDScope() != want {
			t.Fatalf("%q -> %s (%v), want %s", value, CodexInstallationIDScope(), err, want)
		}
	}
	t.Setenv(codexInstallationIDScopeEnv, "account")
	_ = ConfigureCodexInstallationIDScopeFromEnv()
	for _, bad := range []string{"per-key", "source", "1"} {
		t.Setenv(codexInstallationIDScopeEnv, bad)
		if err := ConfigureCodexInstallationIDScopeFromEnv(); err == nil {
			t.Fatalf("invalid scope %q accepted", bad)
		}
		if CodexInstallationIDScope() != CodexInstallationIDScopeAccount {
			t.Fatal("invalid value changed the effective scope")
		}
	}
}

// 不变量 1、2：确定、v4、按 Key/账号/原值区分；原值去空白；空原值不写。
func TestScopedCodexInstallationIDDerivation(t *testing.T) {
	key := codexInstallationKeyIdentity("fixture-key")
	if key == "" || key == "fixture-key" || codexInstallationKeyIdentity("  fixture-key ") != key || codexInstallationKeyIdentity("") != "" {
		t.Fatalf("key identity contract broken: %q", key)
	}
	base := deriveScopedCodexInstallationID(key, 7, "install-original")
	if u, err := uuid.Parse(base); err != nil || u.Version() != 4 || u.Variant() != uuid.RFC4122 {
		t.Fatalf("not a v4: %s", base)
	}
	if deriveScopedCodexInstallationID(key, 7, " install-original ") != base {
		t.Fatal("original whitespace changed the derivation")
	}
	for name, other := range map[string]string{
		"original": deriveScopedCodexInstallationID(key, 7, "install-other"),
		"account":  deriveScopedCodexInstallationID(key, 8, "install-original"),
		"key":      deriveScopedCodexInstallationID(codexInstallationKeyIdentity("fixture-key-2"), 7, "install-original"),
		"no key":   deriveScopedCodexInstallationID("", 7, "install-original"),
	} {
		if other == base {
			t.Fatalf("%s did not change the installation id", name)
		}
	}
	if deriveScopedCodexInstallationID(key, 7, "   ") != "" {
		t.Fatal("empty original must not be written")
	}
	// 内部请求（无下游 Key）同样确定。
	if deriveScopedCodexInstallationID("", 7, "x") != deriveScopedCodexInstallationID("", 7, "x") {
		t.Fatal("keyless derivation not deterministic")
	}
}

func installationTestRequest() (http.Header, []byte) {
	const meta = `{"installation_id":"install-meta","session_id":"client-session","thread_id":"client-session"}`
	downstream := codexClientHeaders(meta, "client-session")
	downstream.Set(codexInstallationIDHeader, "install-header")
	body := []byte(`{"model":"m","client_metadata":{"x-codex-installation-id":"install-xbody","installation_id":"install-body","session_id":"client-session","thread_id":"client-session","x-codex-turn-metadata":"{\"installation_id\":\"install-embedded\",\"session_id\":\"client-session\"}"}}`)
	return downstream, body
}

// 单机多窗口档：每个位置用自己的原值派生；缺失位置不补；空串位置不写；只覆盖
// 下游发过的头。device / session / full 档：所有位置都是账号级恒定值。
func TestInstallationIDRewritesEachPositionFromItsOwnOriginal(t *testing.T) {
	// 未设置（默认 = account_source）与两种派生范围显式设置各跑一遍。
	for _, scope := range []string{"", CodexInstallationIDScopeKeyAccountSource, CodexInstallationIDScopeAccountSource} {
		t.Run("scope="+scope, func(t *testing.T) {
			configureInstallationScopeForTest(t, scope)
			testInstallationIDRewritesEachPosition(t)
		})
	}
}

func testInstallationIDRewritesEachPosition(t *testing.T) {
	t.Helper()
	const apiKey = "fixture-key"
	for _, mode := range []string{auth.CodexFingerprintModeDevice, auth.CodexFingerprintModeSession, auth.CodexFingerprintModeFull, auth.CodexFingerprintModeSingleMachineMultiWindow} {
		a := fingerprintAccount(t, mode)
		downstream, body := installationTestRequest()
		outbound := http.Header{}
		outbound.Set(codexTurnMetadataHeader, downstream.Get(codexTurnMetadataHeader))
		ApplyCodexFingerprintHeaders(outbound, a, downstream, apiKey)
		got := ApplyCodexFingerprintToBody(body, a, downstream, apiKey)
		checks := map[string][2]string{
			"header metadata": {gjson.Get(outbound.Get(codexTurnMetadataHeader), "installation_id").String(), "install-meta"},
			"header":          {outbound.Get(codexInstallationIDHeader), "install-header"},
			"x-body":          {gjson.GetBytes(got, "client_metadata.x-codex-installation-id").String(), "install-xbody"},
			"embedded":        {gjson.Get(gjson.GetBytes(got, "client_metadata.x-codex-turn-metadata").String(), "installation_id").String(), "install-embedded"},
		}
		if mode == auth.CodexFingerprintModeSingleMachineMultiWindow {
			checks["body installation_id"] = [2]string{gjson.GetBytes(got, "client_metadata.installation_id").String(), "install-body"}
		} else if gjson.GetBytes(got, "client_metadata.installation_id").String() != "install-body" {
			t.Fatalf("%s: client_metadata.installation_id must stay untouched outside single-machine mode", mode)
		}
		for name, pair := range checks {
			// 期望值按实际生效的范围取（未设置 = 默认 account_source）。
			want := wantScopedInstallation(CodexInstallationIDScope(), apiKey, a.ID(), pair[1])
			if mode != auth.CodexFingerprintModeSingleMachineMultiWindow {
				// device / session / full：始终是账号级恒定值（与改动前逐位相同）。
				want = deriveStableCodexUUID(fmt.Sprintf("codex2api:codex-install-id:v1:%d", a.ID()))
			}
			if pair[0] != want {
				t.Fatalf("%s %s = %s, want %s", mode, name, pair[0], want)
			}
		}
		noHeader := http.Header{}
		ApplyCodexFingerprintHeaders(noHeader, a, codexClientHeaders(`{"session_id":"client-session"}`, "client-session"), apiKey)
		if noHeader.Get(codexInstallationIDHeader) != "" {
			t.Fatalf("%s: installation header added although the client did not send it", mode)
		}
		if mode != auth.CodexFingerprintModeSingleMachineMultiWindow {
			continue
		}

		// 单机多窗口档的新规则：原值缺失不补、空串不写。
		sparse := []byte(`{"client_metadata":{"x-codex-installation-id":"","session_id":"client-session","x-codex-turn-metadata":"{\"session_id\":\"client-session\"}"}}`)
		out := ApplyCodexFingerprintToBody(sparse, a, codexClientHeaders(`{"session_id":"client-session"}`, "client-session"), apiKey)
		if gjson.GetBytes(out, "client_metadata.x-codex-installation-id").String() != "" ||
			gjson.GetBytes(out, "client_metadata.installation_id").Exists() ||
			gjson.Get(gjson.GetBytes(out, "client_metadata.x-codex-turn-metadata").String(), "installation_id").Exists() {
			t.Fatalf("%s: missing/empty installation positions were written: %s", mode, out)
		}
	}
	// 非 Codex 下游（无引擎特征）：不补安装标识头。
	plain := http.Header{}
	plain.Set("User-Agent", "OpenAI/Python 1.0")
	plain.Set("Session-Id", "client-session")
	out := http.Header{}
	ApplyCodexFingerprintHeaders(out, fingerprintAccount(t, auth.CodexFingerprintModeDevice), plain, apiKey)
	if out.Get(codexInstallationIDHeader) != "" {
		t.Fatal("non-Codex downstream got an installation header")
	}
}

// 不变量 3、5：显式配置的固定值所有位置都用它；account 范围回到账号级恒定值。
func TestInstallationIDPinnedAndAccountScope(t *testing.T) {
	configureInstallationScopeForTest(t, "")
	pinnedAccount := &auth.Account{DBID: 42, CodexFingerprintMode: auth.CodexFingerprintModeSingleMachineMultiWindow,
		CustomHeaders: map[string]string{"X-Codex-Installation-Id": "pinned-device"}}
	t.Setenv("CODEX_ACCOUNT_INSTALLATION_IDS", `{"43":"11111111-1111-4111-8111-111111111111"}`)
	envPinned := &auth.Account{DBID: 43, CodexFingerprintMode: auth.CodexFingerprintModeDevice}
	legacy := func(a *auth.Account) string {
		return deriveStableCodexUUID(fmt.Sprintf("codex2api:codex-install-id:v1:%d", a.ID()))
	}
	check := func(label string, a *auth.Account, want string) {
		t.Helper()
		downstream, body := installationTestRequest()
		outbound := http.Header{}
		outbound.Set(codexTurnMetadataHeader, downstream.Get(codexTurnMetadataHeader))
		ApplyCodexFingerprintHeaders(outbound, a, downstream, "fixture-key")
		got := ApplyCodexFingerprintToBody(body, a, downstream, "fixture-key")
		values := []string{
			gjson.Get(outbound.Get(codexTurnMetadataHeader), "installation_id").String(),
			outbound.Get(codexInstallationIDHeader),
			gjson.GetBytes(got, "client_metadata.x-codex-installation-id").String(),
			gjson.Get(gjson.GetBytes(got, "client_metadata.x-codex-turn-metadata").String(), "installation_id").String(),
		}
		if a.EffectiveCodexFingerprintMode() == auth.CodexFingerprintModeSingleMachineMultiWindow {
			values = append(values, gjson.GetBytes(got, "client_metadata.installation_id").String())
		}
		for i, v := range values {
			if v != want {
				t.Fatalf("%s position %d = %s, want %s", label, i, v, want)
			}
		}
	}
	check("custom-header pin", pinnedAccount, "pinned-device")
	check("env pin", envPinned, "11111111-1111-4111-8111-111111111111")
	configureInstallationScopeForTest(t, "account")
	check("custom-header pin/account", pinnedAccount, "pinned-device")
	for _, mode := range []string{auth.CodexFingerprintModeDevice, auth.CodexFingerprintModeSession, auth.CodexFingerprintModeFull, auth.CodexFingerprintModeSingleMachineMultiWindow} {
		a := fingerprintAccount(t, mode)
		check(mode+"/account", a, legacy(a))
	}
}

// 控制流不变：新规则不让原本不收敛的请求开始收敛，也不让原本收敛的请求跳过。
func TestInstallationScopeKeepsConvergenceControlFlow(t *testing.T) {
	configureInstallationScopeForTest(t, "")
	a := fingerprintAccount(t, auth.CodexFingerprintModeSingleMachineMultiWindow)
	if resolveCodexFingerprintIDs(a, http.Header{}) != nil {
		t.Fatal("single-machine request without identity must stay unconverged")
	}
	body := []byte(`{"client_metadata":{"x-codex-installation-id":"install-x"}}`)
	if got := ApplyCodexFingerprintToBody(body, a, http.Header{}, "k"); string(got) != string(body) {
		t.Fatalf("unconverged request was rewritten: %s", got)
	}
	if resolveCodexFingerprintIDs(a, codexClientHeaders("", "s")) == nil {
		t.Fatal("converging request skipped")
	}
}

// account_source：按「账号 + 原值」派生、不含下游 Key；与 key_account_source 的种子
// 前缀不同，Key 为空时两者也不相等。其余规则与 key_account_source 一致。
func TestAccountSourceInstallationIDDerivation(t *testing.T) {
	base := deriveAccountSourceCodexInstallationID(7, "install-original")
	if u, err := uuid.Parse(base); err != nil || u.Version() != 4 {
		t.Fatalf("not a v4: %s", base)
	}
	if deriveAccountSourceCodexInstallationID(7, " install-original ") != base ||
		deriveAccountSourceCodexInstallationID(7, "install-other") == base ||
		deriveAccountSourceCodexInstallationID(8, "install-original") == base ||
		deriveAccountSourceCodexInstallationID(7, " ") != "" {
		t.Fatal("account_source derivation contract broken")
	}
	if base == deriveScopedCodexInstallationID("", 7, "install-original") {
		t.Fatal("account_source collides with key_account_source for an empty key")
	}

	configureInstallationScopeForTest(t, "account_source")
	a := fingerprintAccount(t, auth.CodexFingerprintModeSingleMachineMultiWindow)
	values := map[string]string{}
	for _, apiKey := range []string{"fixture-key-1", "fixture-key-2", ""} {
		downstream, body := installationTestRequest()
		outbound := http.Header{}
		outbound.Set(codexTurnMetadataHeader, downstream.Get(codexTurnMetadataHeader))
		ApplyCodexFingerprintHeaders(outbound, a, downstream, apiKey)
		got := ApplyCodexFingerprintToBody(body, a, downstream, apiKey)
		for name, pair := range map[string][2]string{
			"header metadata":   {gjson.Get(outbound.Get(codexTurnMetadataHeader), "installation_id").String(), "install-meta"},
			"header":            {outbound.Get(codexInstallationIDHeader), "install-header"},
			"x-body":            {gjson.GetBytes(got, "client_metadata.x-codex-installation-id").String(), "install-xbody"},
			"body installation": {gjson.GetBytes(got, "client_metadata.installation_id").String(), "install-body"},
			"embedded":          {gjson.Get(gjson.GetBytes(got, "client_metadata.x-codex-turn-metadata").String(), "installation_id").String(), "install-embedded"},
		} {
			if want := wantScopedInstallation(CodexInstallationIDScopeAccountSource, apiKey, a.ID(), pair[1]); pair[0] != want {
				t.Fatalf("key %q %s = %s, want %s", apiKey, name, pair[0], want)
			}
			if previous, ok := values[name]; ok && previous != pair[0] {
				t.Fatalf("%s differs across downstream keys", name)
			}
			values[name] = pair[0]
		}
		sparse := []byte(`{"client_metadata":{"x-codex-installation-id":"","session_id":"client-session"}}`)
		if out := ApplyCodexFingerprintToBody(sparse, a, codexClientHeaders("", "client-session"), apiKey); gjson.GetBytes(out, "client_metadata.x-codex-installation-id").String() != "" {
			t.Fatal("account_source wrote an empty original")
		}
	}
	// 其余档位与固定值优先级不受 account_source 影响。
	session := fingerprintAccount(t, auth.CodexFingerprintModeSession)
	downstream, body := installationTestRequest()
	if got := gjson.GetBytes(ApplyCodexFingerprintToBody(body, session, downstream, "k"), "client_metadata.x-codex-installation-id").String(); got != wantScopedInstallation(CodexInstallationIDScopeAccount, "", session.ID(), "") {
		t.Fatalf("session mode must keep the account-level value: %s", got)
	}
	pinned := &auth.Account{DBID: 42, CodexFingerprintMode: auth.CodexFingerprintModeSingleMachineMultiWindow, CustomHeaders: map[string]string{"X-Codex-Installation-Id": "pinned-device"}}
	if got := gjson.GetBytes(ApplyCodexFingerprintToBody(body, pinned, downstream, "k"), "client_metadata.x-codex-installation-id").String(); got != "pinned-device" {
		t.Fatalf("pinned value lost under account_source: %s", got)
	}
}
