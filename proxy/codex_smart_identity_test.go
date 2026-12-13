package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codex2api/auth"
	"github.com/gin-gonic/gin"
)

func TestSmartCodexRequestIdentity(t *testing.T) {
	prev := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prev) })
	ApplyRuntimeSettings(RuntimeSettings{ClientCompatMode: ClientCompatModeSmart})
	t.Setenv("CODEX_ENABLE_GENERATED_ATTESTATION", "false")

	const ua = "pi-coding-agent/1.2.3 (synthetic)"
	for _, tc := range []struct {
		name, path, version, originator string
		envUA                           string
		custom                          map[string]string
		wantUA, wantVersion, wantOrigin string
	}{
		{name: "responses", path: "/responses", wantUA: ua},
		{name: "compact", path: "/responses/compact", version: "1.2.3", originator: "Pi", wantUA: ua, wantVersion: "1.2.3", wantOrigin: "Pi"},
		{name: "unrelated identifiers", path: "/responses", version: "invalid version", originator: "other", wantUA: ua},
		{name: "environment", path: "/responses", version: "1.2.3", originator: "pi", envUA: "configured/2", wantUA: "configured/2"},
		{name: "account UA", path: "/responses", version: "1.2.3", originator: "pi", custom: map[string]string{"user-agent": "pinned/3"}, wantUA: "pinned/3"},
		{name: "account headers", path: "/responses", envUA: "configured/2", custom: map[string]string{"User-Agent": "pinned/3", "Version": "3", "Originator": "pinned"}, wantUA: "pinned/3", wantVersion: "3", wantOrigin: "pinned"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, tc.path, nil)
			h := c.Request.Header
			h.Set("User-Agent", ua)
			h.Set("X-Unrelated", "synthetic")
			if tc.version != "" {
				h.Set("Version", tc.version)
			}
			if tc.originator != "" {
				h.Set("Originator", tc.originator)
			}
			installRequestBodyFields(c)
			attachAgentProfile(c, AgentResponses, []byte(`{"tools":[`+piTools+`]}`))
			req := httptest.NewRequest(http.MethodPost, tc.path, nil).WithContext(c.Request.Context())
			account := &auth.Account{DBID: 9352, CustomHeaders: tc.custom}
			cfg := &DeviceProfileConfig{StabilizeDeviceProfile: true, UserAgent: tc.envUA}
			if err := applyCodexRequestHeaders(req, account, "", "", "", cfg, h); err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]string{"User-Agent": tc.wantUA, "Version": tc.wantVersion, "Originator": tc.wantOrigin, "X-Unrelated": ""} {
				if req.Header.Get(name) != want || (want == "" && len(req.Header.Values(name)) != 0) {
					t.Errorf("unexpected %s", name)
				}
			}
		})
	}
}

func TestSmartCodexIdentityBoundary(t *testing.T) {
	prev := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(prev) })
	ApplyRuntimeSettings(RuntimeSettings{ClientCompatMode: ClientCompatModeSmart})
	t.Run("UA alone is not evidence", func(t *testing.T) {
		out := make(http.Header)
		input := CodexClientIdentityInput{Headers: http.Header{"User-Agent": {"pi/1.2.3"}}}
		if err := ApplyCodexRequestIdentity(context.Background(), out, input, true); err != nil {
			t.Fatal(err)
		}
		if out.Get("User-Agent") == input.Headers.Get("User-Agent") {
			t.Fatal("preserved UA without original agent evidence")
		}
	})
	ctx := context.WithValue(context.Background(), agentProfileKey{}, AgentProfile{Kind: AgentPi, Declared: AgentPi, Status: AgentConsistent, smart: true})
	for _, tc := range []struct {
		name string
		ua   []string
		send bool
	}{
		{"WS opt out", []string{"pi/1.2.3"}, false},
		{"invalid UA", []string{"pi/1.2.3\r\nX-Unrelated: synthetic"}, true},
		{"multiple UAs", []string{"pi/1.2.3", "other"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{"User-Agent": tc.ua, "Originator": {"codex_cli_rs"}, "Version": {"1.2.3\n"}}
			if !tc.send {
				h.Set("Version", "1.2.3")
			}
			out := make(http.Header)
			if err := ApplyCodexRequestIdentity(ctx, out, CodexClientIdentityInput{Headers: h}, tc.send); err != nil {
				t.Fatal(err)
			}
			if len(out) != 1 || len(out.Values("User-Agent")) != 1 || out.Get("User-Agent") != "" {
				t.Fatal("expected only an explicit empty User-Agent")
			}
		})
	}
}
