package wsrelay

import (
	"os"
	"strconv"
	"testing"

	"github.com/codex2api/proxy"
)

// setIdentityTimeEnvForTest 设置 CODEX_IDENTITY_V2_FROM_UNIX_MS 并重新加载，测试结束时
// 把全局 cutoff 恢复成测试开始前的实际生效值（不是按恢复后的环境变量重新加载：进程
// 未调用配置函数时的初始值与"环境变量未设置"并不相同）。
//
// 清理注册在 t.Setenv 之后，按后进先出先于环境变量的恢复执行：先用旧值重新加载，
// 再由 t.Setenv 的清理把环境变量还原。
func setIdentityTimeEnvForTest(t *testing.T, value string) {
	t.Helper()
	previous := proxy.CodexIdentityV2FromUnixMilli()
	t.Setenv("CODEX_IDENTITY_V2_FROM_UNIX_MS", value)
	t.Cleanup(func() {
		_ = os.Setenv("CODEX_IDENTITY_V2_FROM_UNIX_MS", strconv.FormatInt(previous, 10))
		if err := proxy.ConfigureCodexIdentityTimeFromEnv(); err != nil || proxy.CodexIdentityV2FromUnixMilli() != previous {
			t.Errorf("identity time cutoff not restored to %d: %v", previous, err)
		}
	})
	if err := proxy.ConfigureCodexIdentityTimeFromEnv(); err != nil {
		t.Fatal(err)
	}
}

// setIdentitySourceTimeEnvForTest 同上，针对 CODEX_IDENTITY_SOURCE_TIME。
func setIdentitySourceTimeEnvForTest(t *testing.T, value string) {
	t.Helper()
	previous := proxy.CodexIdentitySourceTime()
	t.Setenv("CODEX_IDENTITY_SOURCE_TIME", value)
	t.Cleanup(func() {
		_ = os.Setenv("CODEX_IDENTITY_SOURCE_TIME", previous)
		if err := proxy.ConfigureCodexIdentitySourceTimeFromEnv(); err != nil || proxy.CodexIdentitySourceTime() != previous {
			t.Errorf("identity source time not restored to %s: %v", previous, err)
		}
	})
	if err := proxy.ConfigureCodexIdentitySourceTimeFromEnv(); err != nil {
		t.Fatal(err)
	}
}

// setInstallationScopeEnvForTest 同上，针对 CODEX_INSTALLATION_ID_SCOPE。
func setInstallationScopeEnvForTest(t *testing.T, value string) {
	t.Helper()
	previous := proxy.CodexInstallationIDScope()
	t.Setenv("CODEX_INSTALLATION_ID_SCOPE", value)
	t.Cleanup(func() {
		_ = os.Setenv("CODEX_INSTALLATION_ID_SCOPE", previous)
		if err := proxy.ConfigureCodexInstallationIDScopeFromEnv(); err != nil || proxy.CodexInstallationIDScope() != previous {
			t.Errorf("installation scope not restored to %s: %v", previous, err)
		}
	})
	if err := proxy.ConfigureCodexInstallationIDScopeFromEnv(); err != nil {
		t.Fatal(err)
	}
}
