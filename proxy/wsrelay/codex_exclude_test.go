package wsrelay

import (
	"context"
	"net/http"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
)

func TestPrepareWebsocketHeadersStripsCodexExclude(t *testing.T) {
	exec := NewExecutor()
	account := &auth.Account{DBID: 42, AccountID: "42"}

	cases := []struct {
		name       string
		ginHeaders http.Header
		account    *auth.Account
		want       string
		wantExists bool
	}{
		{
			name:       "strips tools and usage attribution",
			ginHeaders: http.Header{proxy.CodexExcludeHeader: {"tools,usage.attribution"}},
			account:    account,
			want:       "",
			wantExists: false,
		},
		{
			name:       "strips tools only",
			ginHeaders: http.Header{proxy.CodexExcludeHeader: {"tools"}},
			account:    account,
			want:       "",
			wantExists: false,
		},
		{
			name:       "strips repeated header values",
			ginHeaders: http.Header{proxy.CodexExcludeHeader: {"tools", "usage.attribution"}},
			account:    account,
			want:       "",
			wantExists: false,
		},
		{
			name:       "account custom header still applies when explicitly configured",
			ginHeaders: http.Header{proxy.CodexExcludeHeader: {"tools,usage.attribution"}},
			account:    &auth.Account{DBID: 42, AccountID: "42", CustomHeaders: map[string]string{"x-codex-exclude": "tools"}},
			want:       "tools",
			wantExists: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := exec.prepareWebsocketHeaders(context.Background(), "token-123", tc.account, "42", "session-123", "api-key-1", nil, tc.ginHeaders, nil, "")
			_, exists := headers[proxy.CodexExcludeHeader]
			if exists != tc.wantExists {
				t.Fatalf("header presence = %v, want %v (header=%v)", exists, tc.wantExists, headers[proxy.CodexExcludeHeader])
			}
			if got := headers.Get(proxy.CodexExcludeHeader); got != tc.want {
				t.Fatalf("%s = %q, want %q", proxy.CodexExcludeHeader, got, tc.want)
			}
		})
	}
}

func TestWebsocketClientPoolIgnoresCodexExclude(t *testing.T) {
	base := http.Header{
		"User-Agent": {"codex_cli_rs/0.172.0 (Ubuntu 22.4.0; x86_64) xterm-256color"},
		"Version":    {"0.172.0"},
		"Originator": {"codex_cli_rs"},
	}
	withDefault := base.Clone()
	withDefault.Set(proxy.CodexExcludeHeader, "tools,usage.attribution")
	withTools := base.Clone()
	withTools.Set(proxy.CodexExcludeHeader, "tools")

	kOmitted := websocketClientPoolKey("pool", base)
	kDefault := websocketClientPoolKey("pool", withDefault)
	kTools := websocketClientPoolKey("pool", withTools)

	if kOmitted != kDefault || kOmitted != kTools {
		t.Fatalf("expected identical pool keys regardless of x-codex-exclude, got %q / %q / %q", kOmitted, kDefault, kTools)
	}
}
