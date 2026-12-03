package proxy

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

const codexTurnMetadataWorkspacesEnv = "CODEX_TURN_METADATA_WORKSPACES"

const (
	// CodexTurnMetadataWorkspacesKeep（默认）：保留 X-Codex-Turn-Metadata 里的 workspaces
	// 原始路径和提交记录，避免头部被改成 /workspace/<hex> 后与请求体 input 里的 <cwd> 矛盾。
	CodexTurnMetadataWorkspacesKeep = "keep"
	// CodexTurnMetadataWorkspacesScrub 启用旧的 workspaces 占位符抹除（/workspace/<16位hex> + commit hash）。
	CodexTurnMetadataWorkspacesScrub = "scrub"
)

var codexTurnMetadataWorkspacesValue atomic.Value

// ConfigureCodexTurnMetadataWorkspacesFromEnv 在启动时读取 CODEX_TURN_METADATA_WORKSPACES。
// 未设置或为空 = keep；设为 keep 或 scrub 按各自含义；其余值报错且不改变当前生效值。
func ConfigureCodexTurnMetadataWorkspacesFromEnv() error {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(codexTurnMetadataWorkspacesEnv)))
	switch raw {
	case "":
		codexTurnMetadataWorkspacesValue.Store(CodexTurnMetadataWorkspacesKeep)
	case CodexTurnMetadataWorkspacesKeep, CodexTurnMetadataWorkspacesScrub:
		codexTurnMetadataWorkspacesValue.Store(raw)
	default:
		return fmt.Errorf("%s must be %q or %q (empty = %q)", codexTurnMetadataWorkspacesEnv,
			CodexTurnMetadataWorkspacesKeep, CodexTurnMetadataWorkspacesScrub, CodexTurnMetadataWorkspacesKeep)
	}
	return nil
}

// CodexTurnMetadataWorkspaces 返回当前生效的 workspaces 处理方式（keep / scrub）。
func CodexTurnMetadataWorkspaces() string {
	if mode, _ := codexTurnMetadataWorkspacesValue.Load().(string); mode != "" {
		return mode
	}
	return CodexTurnMetadataWorkspacesKeep
}
