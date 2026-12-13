package proxy

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/codex2api/auth"
)

type CodexClientIdentityInput struct {
	Account      *auth.Account
	APIKey       string
	DeviceConfig *DeviceProfileConfig
	Headers      http.Header
}

type CodexOutboundClientIdentity struct {
	UserAgent string
	Version   string
	Generated bool
}

// ApplyCodexRequestIdentity 仅用于原生 Responses、Compact 和 WS 握手。
func ApplyCodexRequestIdentity(ctx context.Context, dst http.Header, input CodexClientIdentityInput, sendUserAgent bool) error {
	var userAgent, version, originator string
	if SmartAgentPassthrough(ctx) {
		userAgent, version, originator = smartCodexRequestIdentity(ctx, input)
	} else if p, ok := RequestAgentProfile(ctx); ok && p.smart {
		// 未确认的请求不读取下游身份或进程内设备画像。冷启动和热更新共用当前最低版本。
		if cfg := input.DeviceConfig; cfg != nil && strings.TrimSpace(cfg.UserAgent) != "" {
			userAgent = strings.TrimSpace(cfg.UserAgent)
			version = codexVersionFromUserAgent(userAgent, cfg.PackageVersion)
		} else {
			settings := safePreflightRuntimeSettings()
			var accountID int64
			if input.Account != nil {
				accountID = input.Account.ID()
			}
			var err error
			userAgent, version, err = smartFallbackHeaders(settings.CodexUserAgentConfig, accountID, settings.CodexMinCLIVersion)
			if err != nil {
				return err
			}
		}
		originator = CodexOriginatorForGeneratedUserAgent(userAgent)
	} else {
		identity, err := ResolveCodexOutboundClientIdentity(input)
		if err != nil {
			return err
		}
		userAgent, version = identity.UserAgent, identity.Version
		originator = strings.TrimSpace(input.Headers.Get("Originator"))
		if identity.Generated {
			originator = CodexOriginatorForGeneratedUserAgent(userAgent)
		} else if originator == "" || !IsCodexOfficialClientByHeaders("", originator) {
			originator = Originator
		}
	}
	if !sendUserAgent {
		userAgent, version = "", ""
	}
	// 显式空值抑制 Go 默认 UA。
	dst.Set("User-Agent", userAgent)
	if version != "" {
		dst.Set("Version", version)
	}
	if originator != "" {
		dst.Set("Originator", originator)
	}
	return nil
}

func smartCodexRequestIdentity(ctx context.Context, input CodexClientIdentityInput) (userAgent, version, originator string) {
	// 账号头仍由调用方最后应用；指定 UA 时不拼接下游客户端的身份字段。
	for name := range input.Account.GetCustomHeaders() {
		if strings.EqualFold(strings.TrimSpace(name), "User-Agent") {
			return "", "", ""
		}
	}
	if cfg := input.DeviceConfig; cfg != nil && strings.TrimSpace(cfg.UserAgent) != "" {
		userAgent = strings.TrimSpace(cfg.UserAgent)
		return userAgent, codexVersionFromUserAgent(userAgent, cfg.PackageVersion), ""
	}
	profile, _ := RequestAgentProfile(ctx)
	userAgent = smartIdentityHeader(input.Headers, "User-Agent")
	kind, declaredVersion, _ := parseAgentDeclaration(userAgent, "")
	if kind != profile.Kind {
		// An Originator alone cannot vouch for an unrelated User-Agent.
		return "", "", ""
	}
	version = smartIdentityHeader(input.Headers, "Version")
	if len(version) > 32 || !agentVersionPattern.MatchString(version) {
		version = ""
	}
	if kind == AgentCodex && declaredVersion != "" {
		userAgent, version = smartCodexVersion(userAgent, declaredVersion)
	}
	originator = smartIdentityHeader(input.Headers, "Originator")
	if agentDeclarationKind(originator) != profile.Kind {
		originator = ""
	}
	return userAgent, version, originator
}

// smartFallbackHeaders 用后台最低版本兜底；旧的手填 CLI 版本也不能拉低它。
func smartFallbackHeaders(raw string, accountID int64, minimum string) (string, string, error) {
	floor := normalizeCodexClientVersionText(minimum)
	if !agentVersionPattern.MatchString(floor) || !validCodexClientVersionString(floor) {
		return "", "", codexClientVersionUnavailable("codex-cli", "", minimum)
	}
	ua, version, configured, err := codexUserAgentFromConfigChecked(raw, accountID, floor)
	if err != nil {
		return "", "", err
	}
	if configured {
		kind, current, _ := parseAgentDeclaration(ua, "")
		if kind != AgentCodex || codexVersionAtLeast(current, floor) {
			return ua, version, nil
		}
		if current != "" && smartAppKind(ua) == "" {
			return replaceSmartCLIVersion(ua, current, floor), floor, nil
		}
	}
	// 没有配置或旧应用配对不满足最低版本时，使用独立 CLI，不拼接虚构配对。
	return replaceCodexUserAgentVersion(defaultCodexCLIUserAgent, floor), floor, nil
}

func smartAppKind(ua string) CodexClientKind {
	switch strings.ToLower(codexUserAgentClientName(ua)) {
	case "codex desktop", "codex_app", "codex_chatgpt_desktop":
		return CodexClientKindDesktop
	case "codex_vscode", "codex vs code":
		return CodexClientKindVSCode
	}
	return ""
}

func smartCodexVersion(ua, declared string) (string, string) {
	current := normalizeCodexClientVersionText(declared)
	floor := normalizeCodexClientVersionText(safePreflightRuntimeSettings().CodexMinCLIVersion)
	if kind := smartAppKind(ua); kind != "" {
		// 应用构建和内置 CLI 必须一起升级，不能拼接独立 CLI 版本。
		platform := codexPreviewPlatformPattern.FindStringSubmatch(ua)
		app := codexPersonaAppVersionPattern.FindStringSubmatchIndex(ua)
		if platform == nil || app == nil {
			return ua, current
		}
		spec, _ := codexUAKindSpecFor(kind)
		if codexVersionAtLeast(current, floor) {
			floor = current
		}
		pair, ok := selectCodexClientPair(spec, codexTargetPlatform(platform[1], platform[2]), floor)
		if !ok || !codexBuildIsNewer(pair.AppVersion, ua[app[2]:app[3]]) {
			return ua, current
		}
		ua = ua[:app[2]] + pair.AppVersion + ua[app[3]:]
		return strings.Replace(ua, declared, pair.CLIVersion, 1), pair.CLIVersion
	}
	latest := effectiveLatestCodexCLIVersion()
	if cmp, ok := compareCodexClientVersions(floor, latest); ok && cmp > 0 && agentVersionPattern.MatchString(floor) {
		latest = floor
	}
	if cmp, ok := compareCodexClientVersions(latest, current); ok && cmp > 0 {
		return replaceSmartCLIVersion(ua, declared, latest), latest
	}
	return ua, current
}

func replaceSmartCLIVersion(ua, declared, target string) string {
	// 只替换产品版本和同名 CLI 尾标，不碰操作系统或终端版本。
	ua = strings.Replace(ua, declared, target, 1)
	if strings.HasSuffix(ua, "("+codexUserAgentClientName(ua)+"; "+declared+")") {
		ua = strings.TrimSuffix(ua, declared+")") + target + ")"
	}
	return ua
}

func smartIdentityHeader(headers http.Header, name string) string {
	values := headers.Values(name)
	if len(values) != 1 || !validHTTPHeaderValue(values[0]) {
		return ""
	}
	return strings.TrimSpace(values[0])
}

// ResolveCodexOutboundClientIdentity 将版本不可用错误传到出站前的调用者。
func ResolveCodexOutboundClientIdentity(input CodexClientIdentityInput) (CodexOutboundClientIdentity, error) {
	settings := CurrentRuntimeSettings()
	// 强制模拟优先于设备稳定化，避免下游画像覆盖已配置的客户端身份。
	if settings.ClientCompatMode != ClientCompatModeForce && IsDeviceProfileStabilizationEnabled(input.DeviceConfig) {
		// 显式选择「保留客户端」时，已识别的官方客户端身份优先于稳定化兜底画像。
		// 稳定化默认开启，若先返回设备画像，Windows Desktop 等版本低于内置 TUI
		// 基线的合法客户端会被改写成默认 macOS codex-tui（issue #899）。
		if settings.ClientCompatMode == ClientCompatModePreserve {
			if identity, ok := preservedOfficialCodexClientIdentity(input); ok {
				return identity, nil
			}
		}
		return codexDeviceClientIdentity(input), nil
	}
	userAgent := strings.TrimSpace(input.Headers.Get("User-Agent"))
	originator := strings.TrimSpace(input.Headers.Get("Originator"))
	if shouldGenerateCodexClientHeaders(settings, userAgent, originator) {
		ua, version, err := generatedCodexClientHeadersChecked(input.Account, settings)
		return CodexOutboundClientIdentity{UserAgent: ua, Version: version, Generated: true}, err
	}
	if IsCodexOfficialClientByHeaders(userAgent, originator) && userAgent != "" {
		version := firstNonEmptyHeader(input.Headers, "Version", codexVersionFromUserAgent(userAgent, latestCodexCLIVersion))
		return CodexOutboundClientIdentity{UserAgent: userAgent, Version: version}, nil
	}
	accountID := int64(0)
	if input.Account != nil {
		accountID = input.Account.ID()
	}
	floor := codexIdentityVersionFloor(settings)
	ua, version, configured, err := codexUserAgentFromConfigChecked(settings.CodexUserAgentConfig, accountID, floor)
	if err != nil || configured {
		return CodexOutboundClientIdentity{UserAgent: ua, Version: version, Generated: true}, err
	}
	version = effectiveLatestCodexCLIVersion()
	if !codexVersionAtLeast(version, floor) {
		return CodexOutboundClientIdentity{}, codexClientVersionUnavailable("codex-cli", "", floor)
	}
	return CodexOutboundClientIdentity{UserAgent: replaceCodexUserAgentVersion(defaultCodexCLIUserAgent, version), Version: version}, nil
}

func codexIdentityVersionFloor(settings RuntimeSettings) string {
	if settings.ClientCompatMode == ClientCompatModeAuto {
		return settings.CodexMinCLIVersion
	}
	return ""
}

// preservedOfficialCodexClientIdentity 返回「保留客户端」模式下可直接透传的官方客户端
// 身份。显式配置的出站 UA（CODEX_USER_AGENT）仍然优先，不会被下游 UA 覆盖。
// 只透传能解析出版本的完整官方 UA；无法识别的客户端继续走设备稳定化兜底。
func preservedOfficialCodexClientIdentity(input CodexClientIdentityInput) (CodexOutboundClientIdentity, bool) {
	if input.DeviceConfig != nil && strings.TrimSpace(input.DeviceConfig.UserAgent) != "" {
		return CodexOutboundClientIdentity{}, false
	}
	userAgent := strings.TrimSpace(input.Headers.Get("User-Agent"))
	if userAgent == "" || !IsCodexOfficialClientByHeaders(userAgent, strings.TrimSpace(input.Headers.Get("Originator"))) {
		return CodexOutboundClientIdentity{}, false
	}
	if _, _, ok := parseCodexClientVersionDetails(userAgent); !ok {
		return CodexOutboundClientIdentity{}, false
	}
	return CodexOutboundClientIdentity{
		UserAgent: userAgent,
		Version:   firstNonEmptyHeader(input.Headers, "Version", codexVersionFromUserAgent(userAgent, effectiveLatestCodexCLIVersion())),
	}, true
}

func codexDeviceClientIdentity(input CodexClientIdentityInput) CodexOutboundClientIdentity {
	profile := ResolveDeviceProfile(input.Account, input.APIKey, input.Headers, input.DeviceConfig)
	return CodexOutboundClientIdentity{UserAgent: firstNonEmptyString(profile.UserAgent, defaultCodexCLIUserAgent), Version: codexVersionFromProfile(profile, input.DeviceConfig.PackageVersion)}
}

func generatedCodexClientHeadersChecked(account *auth.Account, settings RuntimeSettings) (string, string, error) {
	floor := codexIdentityVersionFloor(settings)
	accountID := int64(0)
	if account != nil {
		accountID = account.ID()
	}
	ua, version, configured, err := codexUserAgentFromConfigChecked(settings.CodexUserAgentConfig, accountID, floor)
	if err != nil || configured {
		return ua, version, err
	}
	profile := ProfileForAccount(accountID)
	version = effectiveLatestCodexCLIVersion()
	if !codexVersionAtLeast(version, floor) {
		return "", "", codexClientVersionUnavailable("codex-cli", "", floor)
	}
	ua = firstNonEmptyString(profile.UserAgent, defaultCodexCLIUserAgent)
	return replaceCodexUserAgentVersion(ua, version), version, nil
}

// CodexMaintenanceIdentity 是网关自发的 Codex 维护请求（wham 用量/重置券、每日用量、
// token 明细、订阅同步、模型清单、中转模型发现）携带的客户端身份。
type CodexMaintenanceIdentity struct {
	UserAgent  string
	Originator string
	Version    string
}

// Apply 写入维护请求的身份头。Version 只由已经发送它的调用方自行写入：
// 维护请求不凭空补发真实客户端不会带的头。
func (id CodexMaintenanceIdentity) Apply(headers http.Header) {
	if headers == nil {
		return
	}
	headers.Set("User-Agent", id.UserAgent)
	headers.Set("Originator", id.Originator)
}

// ResolveCodexMaintenanceIdentity 与对话请求共用身份解析和账号覆盖规则。
func ResolveCodexMaintenanceIdentity(account *auth.Account, downstream http.Header) (CodexMaintenanceIdentity, error) {
	identity, err := ResolveCodexOutboundClientIdentity(CodexClientIdentityInput{Account: account, Headers: downstream})
	if err == nil && strings.TrimSpace(identity.UserAgent) == "" {
		err = errEmptyCodexMaintenanceUserAgent
	}
	if err != nil {
		return CodexMaintenanceIdentity{}, err
	}

	resolved := CodexMaintenanceIdentity{UserAgent: identity.UserAgent, Version: identity.Version}
	if identity.Generated {
		resolved.Originator = CodexOriginatorForGeneratedUserAgent(identity.UserAgent)
	} else if originator := strings.TrimSpace(downstream.Get("Originator")); originator != "" && IsCodexOfficialClientByHeaders("", originator) {
		resolved.Originator = originator
	} else {
		resolved.Originator = Originator
	}
	if resolved.Version == "" {
		resolved.Version = codexVersionFromUserAgent(resolved.UserAgent, effectiveLatestCodexCLIVersion())
	}
	// 账号自定义头在对话出站里最后应用（applyAccountCustomHeaders），钉死的身份头
	// 同样作用于维护请求，否则对话与探针又是两套身份。
	for name, value := range CodexAccountCustomHeaders(account) {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		switch http.CanonicalHeaderKey(strings.TrimSpace(name)) {
		case "User-Agent":
			resolved.UserAgent = value
		case "Originator":
			resolved.Originator = value
		case "Version":
			resolved.Version = value
		}
	}
	return resolved, nil
}

var errEmptyCodexMaintenanceUserAgent = errors.New("resolved empty User-Agent")

// OAuth 默认客户端只需要 UA 和 Originator，不复用对话 attestation。
func CodexOAuthIdentityHeaders(account *auth.Account) (http.Header, error) {
	identity, err := ResolveCodexMaintenanceIdentity(account, nil)
	if err != nil {
		return nil, err
	}
	headers := make(http.Header)
	identity.Apply(headers)
	return headers, nil
}

func applyCodexMaintenanceHeaders(req *http.Request, account *auth.Account) error {
	identity, err := ResolveCodexMaintenanceIdentity(account, nil)
	if err != nil {
		return err
	}
	identity.Apply(req.Header)
	return nil
}
