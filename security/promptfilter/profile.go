package promptfilter

import "strings"

type GuardProfile struct {
	Name       string                   `json:"name"`
	LayerModes map[SegmentOrigin]string `json:"layer_modes"`
}

type ProfileResolver interface {
	Resolve(RequestEnvelope, GuardConfig) GuardProfile
}

type BuiltinProfileResolver struct{}

func (BuiltinProfileResolver) Resolve(envelope RequestEnvelope, cfg GuardConfig) GuardProfile {
	cfg = NormalizeGuardConfig(cfg)
	name := cfg.DefaultProfile
	provider := strings.ToLower(strings.TrimSpace(string(envelope.ModelFamily)))
	if configured := strings.TrimSpace(cfg.ProviderProfiles[provider]); configured != "" {
		name = configured
	} else if configured := strings.TrimSpace(cfg.ProviderProfiles[string(ModelFamilyUnknown)]); configured != "" {
		name = configured
	}
	return BuiltinGuardProfile(name)
}

func BuiltinGuardProfile(name string) GuardProfile {
	name = normalizeGuardProfileName(name, GuardProfileBalanced)
	off := GuardModeOff
	inherit := GuardModeInherit
	shadow := GuardModeShadow

	profile := GuardProfile{
		Name: name,
		LayerModes: map[SegmentOrigin]string{
			OriginCurrentUser:       inherit,
			OriginHistory:           off,
			OriginSystem:            off,
			OriginDeveloper:         off,
			OriginInstructions:      off,
			OriginToolOutput:        off,
			OriginToolArguments:     off,
			OriginAttachmentRefs:    off,
			OriginSessionContext:    off,
			OriginAttachmentContent: off,
		},
	}
	switch name {
	case GuardProfileStrict:
		profile.LayerModes[OriginHistory] = shadow
		profile.LayerModes[OriginSystem] = shadow
		profile.LayerModes[OriginDeveloper] = shadow
		profile.LayerModes[OriginInstructions] = shadow
		profile.LayerModes[OriginToolOutput] = shadow
		profile.LayerModes[OriginToolArguments] = shadow
		profile.LayerModes[OriginAttachmentRefs] = shadow
		profile.LayerModes[OriginSessionContext] = shadow
		profile.LayerModes[OriginAttachmentContent] = shadow
	case GuardProfileResearch:
		profile.LayerModes[OriginToolOutput] = shadow
		profile.LayerModes[OriginToolArguments] = shadow
		profile.LayerModes[OriginAttachmentRefs] = shadow
		profile.LayerModes[OriginSessionContext] = shadow
		profile.LayerModes[OriginAttachmentContent] = shadow
	}
	return profile
}

func resolveGuardGlobalMode(cfg Config) string {
	if !cfg.Enabled {
		return GuardModeOff
	}
	mode := NormalizeGuardConfig(cfg.Advanced.Guard).Mode
	if mode != GuardModeInherit {
		return mode
	}
	switch NormalizeConfig(cfg).Mode {
	case ModeBlock:
		return GuardModeEnforce
	case ModeWarn:
		return GuardModeWarn
	default:
		return GuardModeShadow
	}
}

func resolveGuardLayerMode(cfg GuardConfig, profile GuardProfile, origin SegmentOrigin, globalMode string) string {
	// A structurally verified Codex application candidate is application-owned
	// context, not the user's direct request. Keep it visible in synchronous audit
	// results, but never let it block the request or create a strike. Malformed or
	// forged templates remain CurrentUser and therefore stay fully enforceable.
	if origin == OriginApplicationCandidate {
		return capGuardMode(GuardModeShadow, globalMode)
	}
	cfg = NormalizeGuardConfig(cfg)
	configured := guardLayerMode(cfg.Layers, origin)
	if configured == GuardModeInherit {
		configured = normalizeGuardMode(profile.LayerModes[origin], GuardModeOff)
	}
	if configured == GuardModeInherit {
		configured = globalMode
	}
	resolved := capGuardMode(configured, globalMode)
	if !guardOriginCanEnforce(cfg, origin) && (resolved == GuardModeEnforce || resolved == GuardModeWarn) {
		return GuardModeShadow
	}
	return resolved
}

// guardOriginCanEnforce reports whether warn/enforce may take effect for an
// origin. The current user prompt always can. tool_arguments, tool_output,
// system, developer and instructions can only when the administrator
// explicitly configured that layer as warn or enforce; inherit (and any profile-supplied mode) keeps
// them audit-only. Their signals then still pass the strict-rule threshold gate
// in DefaultGuardPolicy and are never terminal or strike evidence.
func guardOriginCanEnforce(cfg GuardConfig, origin SegmentOrigin) bool {
	if origin == OriginCurrentUser {
		return true
	}
	if !guardAuxiliaryOriginEnforceable(origin) {
		return false
	}
	mode := normalizeGuardMode(guardLayerMode(cfg.Layers, origin), GuardModeInherit)
	return mode == GuardModeEnforce || mode == GuardModeWarn
}

// guardAuxiliaryOriginEnforceable lists the auxiliary layers that may be
// explicitly opted into high-confidence enforcement.
func guardAuxiliaryOriginEnforceable(origin SegmentOrigin) bool {
	switch origin {
	case OriginToolArguments, OriginToolOutput, OriginSystem, OriginDeveloper, OriginInstructions:
		return true
	default:
		return false
	}
}

func guardLayerMode(layers GuardLayerConfig, origin SegmentOrigin) string {
	layer, ok := guardLayerModeConfig(layers, origin)
	if !ok {
		return GuardModeOff
	}
	return layer.Mode
}

func guardLayerModeConfig(layers GuardLayerConfig, origin SegmentOrigin) (GuardLayerModeConfig, bool) {
	switch origin {
	case OriginCurrentUser:
		return layers.CurrentUser, true
	case OriginHistory:
		return layers.History, true
	case OriginSystem:
		return layers.System, true
	case OriginDeveloper:
		return layers.Developer, true
	case OriginInstructions:
		return layers.Instructions, true
	case OriginToolOutput:
		return layers.ToolOutput, true
	case OriginToolArguments:
		return layers.ToolArguments, true
	case OriginAttachmentRefs:
		return layers.AttachmentRefs, true
	case OriginSessionContext:
		return layers.SessionContext, true
	case OriginAttachmentContent:
		return layers.AttachmentContent, true
	default:
		return GuardLayerModeConfig{}, false
	}
}

// guardLayerEnforcementThreshold returns the score an enforcing signal of this
// origin must reach. An explicit per-layer override wins; otherwise the current
// user keeps the global threshold, system/developer/instructions use
// max(global, 150) and tool_arguments/tool_output use max(global, 100).
func guardLayerEnforcementThreshold(cfg GuardConfig, origin SegmentOrigin, globalThreshold int) int {
	if layer, ok := guardLayerModeConfig(cfg.Layers, origin); ok && layer.Threshold > 0 {
		return normalizeGuardLayerThreshold(layer.Threshold)
	}
	switch origin {
	case OriginSystem, OriginDeveloper, OriginInstructions:
		return max(globalThreshold, DefaultGuardInstructionLayerThreshold)
	case OriginToolArguments, OriginToolOutput:
		return max(globalThreshold, DefaultGuardAuxiliaryThreshold)
	default:
		return globalThreshold
	}
}

// guardLayerStrictOnly returns whether only Strict rules count for an
// enforcing signal of this origin: auxiliary layers default to true and the
// current user defaults to false.
func guardLayerStrictOnly(cfg GuardConfig, origin SegmentOrigin) bool {
	if layer, ok := guardLayerModeConfig(cfg.Layers, origin); ok && layer.StrictOnly != nil {
		return *layer.StrictOnly
	}
	return origin != OriginCurrentUser
}

// guardLayerHasEnforcementOverride reports whether the administrator set a
// per-layer threshold or strict-only override for the origin.
func guardLayerHasEnforcementOverride(cfg GuardConfig, origin SegmentOrigin) bool {
	layer, ok := guardLayerModeConfig(cfg.Layers, origin)
	return ok && (layer.Threshold > 0 || layer.StrictOnly != nil)
}

func capGuardMode(layerMode string, globalMode string) string {
	layerMode = normalizeGuardMode(layerMode, GuardModeOff)
	globalMode = normalizeGuardMode(globalMode, GuardModeShadow)
	switch globalMode {
	case GuardModeOff:
		return GuardModeOff
	case GuardModeShadow:
		if layerMode == GuardModeOff {
			return GuardModeOff
		}
		return GuardModeShadow
	case GuardModeWarn:
		if layerMode == GuardModeEnforce || layerMode == GuardModeInherit {
			return GuardModeWarn
		}
	}
	return layerMode
}
