package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

const codexInstallationIDScopeEnv = "CODEX_INSTALLATION_ID_SCOPE"

const (
	// CodexInstallationIDScopeKeyAccountSource 按「下游 Key + 上游账号 + 客户端原值」派生
	// 安装标识：同一账号上的不同终端用户得到不同的安装标识，同一终端用户经不同下游 Key
	// 进来时也不同。只在单机多窗口档生效，device / session / full 档始终是账号级恒定值。
	CodexInstallationIDScopeKeyAccountSource = "key_account_source"
	// CodexInstallationIDScopeAccountSource 按「上游账号 + 客户端原值」派生，不含下游 Key（默认）：
	// 同一终端用户经不同下游 Key 进来时，在同一账号上得到同一个安装标识。只在单机多窗口档生效。
	CodexInstallationIDScopeAccountSource = "account_source"
	// CodexInstallationIDScopeAccount 回到旧行为：每个上游账号一个恒定的安装标识。
	CodexInstallationIDScopeAccount = "account"

	// codexInstallationIDScopeDefault 是 CODEX_INSTALLATION_ID_SCOPE 未设置时的取值，
	// 也是进程未调用 ConfigureCodexInstallationIDScopeFromEnv 时的取值。改默认只改这里。
	codexInstallationIDScopeDefault = CodexInstallationIDScopeAccountSource
)

// codexInstallationIDScopeValue 保存实际生效的范围；未设置（nil / 空串）即默认值。
var codexInstallationIDScopeValue atomic.Value

// ConfigureCodexInstallationIDScopeFromEnv 在启动时读一次 CODEX_INSTALLATION_ID_SCOPE。
// 未设置 = codexInstallationIDScopeDefault；key_account_source / account_source / account
// 按各自含义；其余值报错且不改变生效值。
func ConfigureCodexInstallationIDScopeFromEnv() error {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(codexInstallationIDScopeEnv)))
	switch raw {
	case "":
		codexInstallationIDScopeValue.Store(codexInstallationIDScopeDefault)
	case CodexInstallationIDScopeKeyAccountSource, CodexInstallationIDScopeAccountSource, CodexInstallationIDScopeAccount:
		codexInstallationIDScopeValue.Store(raw)
	default:
		return fmt.Errorf("%s must be %q, %q or %q (empty = %q)", codexInstallationIDScopeEnv,
			CodexInstallationIDScopeKeyAccountSource, CodexInstallationIDScopeAccountSource, CodexInstallationIDScopeAccount, codexInstallationIDScopeDefault)
	}
	return nil
}

// CodexInstallationIDScope 返回实际生效的安装标识派生范围。
func CodexInstallationIDScope() string {
	if scope, _ := codexInstallationIDScopeValue.Load().(string); scope != "" {
		return scope
	}
	return codexInstallationIDScopeDefault
}

// codexInstallationKeyIdentity 把下游 Key 映射成参与安装标识派生的稳定标识。
//
// 各改写点（HTTP/compact 请求头与请求体、WS 握手头与帧体、实时通道请求头）都只拿得到
// 同一个下游 Key 字符串（Authorization Bearer 值），拿不到数据库 Key 编号，因此统一用
// 它的哈希：同一请求在各处得到同一个值，原文不进入种子。没有下游 Key 的内部请求
// （探针、管理端测试）为空串，派生照常进行，只是 Key 段为空。
func codexInstallationKeyIdentity(apiKey string) string {
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("codex2api:installation-key:v1:" + apiKey))
	return hex.EncodeToString(sum[:16])
}

// deriveScopedCodexInstallationID 按「下游 Key + 上游账号 + 客户端原值」派生 v4 安装标识。
// 原值去首尾空白后参与派生；为空时返回空串（调用方不写入）。
func deriveScopedCodexInstallationID(keyIdentity string, accountID int64, original string) string {
	original = strings.TrimSpace(original)
	if original == "" {
		return ""
	}
	return deriveStableCodexUUID(fmt.Sprintf("codex2api:codex-install-id:v2:%s:%d:%s", keyIdentity, accountID, original))
}

// deriveAccountSourceCodexInstallationID 按「上游账号 + 客户端原值」派生 v4 安装标识
// （account_source 范围），不含下游 Key。种子前缀与 key_account_source 不同，
// 两种范围即使在下游 Key 为空时也不会得到相同的值。原值为空时返回空串（不写入）。
func deriveAccountSourceCodexInstallationID(accountID int64, original string) string {
	original = strings.TrimSpace(original)
	if original == "" {
		return ""
	}
	return deriveStableCodexUUID(fmt.Sprintf("codex2api:codex-install-id:account-source:v1:%d:%s", accountID, original))
}
