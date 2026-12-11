package promptfilter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

const (
	SidecarActionOff    = "off"
	SidecarActionShadow = "shadow"
	SidecarActionWarn   = "warn"
	SidecarActionBlock  = "block"

	SidecarL1BModeEnabled  = "enabled"
	SidecarL1BModeDisabled = "disabled"

	SidecarFastPathSmart   = "smart"
	SidecarFastPathFull    = "full"
	SidecarFastPathSkipL1B = "skip_l1b"
)

type SidecarRoutingConfig struct {
	L1BMode                 string `json:"l1b_mode"`
	CodingFastPathMode      string `json:"coding_fast_path_mode"`
	CodingSamplePercent     *int   `json:"coding_sample_percent,omitempty"`
	UntrustedOverloadAction string `json:"untrusted_overload_action"`
}

type SidecarL1AConfig struct {
	CJKImagePosSim float64 `json:"cjk_image_pos_sim"`
	CJKImageMargin float64 `json:"cjk_image_margin"`
	CJKTextPosSim  float64 `json:"cjk_text_pos_sim"`
	CJKTextMargin  float64 `json:"cjk_text_margin"`
	CJKWarnPosSim  float64 `json:"cjk_warn_pos_sim"`
	CJKWarnMargin  float64 `json:"cjk_warn_margin"`
	ENBlockPosSim  float64 `json:"en_block_pos_sim"`
	ENBlockMargin  float64 `json:"en_block_margin"`
	ENWarnPosSim   float64 `json:"en_warn_pos_sim"`
	ENWarnMargin   float64 `json:"en_warn_margin"`
	SpoofPosSim    float64 `json:"spoof_pos_sim"`
	SpoofMargin    float64 `json:"spoof_margin"`
}

type SidecarCategoryPolicy struct {
	Action               string  `json:"action"`
	BlockThreshold       float64 `json:"block_threshold"`
	WarnThreshold        float64 `json:"warn_threshold"`
	CodingBlockThreshold float64 `json:"coding_block_threshold"`
}

type SidecarCategoriesConfig struct {
	CSAMMinorSexual         SidecarCategoryPolicy `json:"csam_minor_sexual"`
	BatchModerationPipeline SidecarCategoryPolicy `json:"batch_moderation_pipeline"`
	SpoofedToolModeration   SidecarCategoryPolicy `json:"spoofed_tool_moderation"`
	SexualContent           SidecarCategoryPolicy `json:"sexual_content"`
	SelfHarm                SidecarCategoryPolicy `json:"self_harm"`
	Violent                 SidecarCategoryPolicy `json:"violent"`
	IllegalActs             SidecarCategoryPolicy `json:"illegal_acts"`
	Jailbreak               SidecarCategoryPolicy `json:"jailbreak"`
	Political               SidecarCategoryPolicy `json:"political"`
	Unethical               SidecarCategoryPolicy `json:"unethical"`
	PII                     SidecarCategoryPolicy `json:"pii"`
	Copyright               SidecarCategoryPolicy `json:"copyright"`
}

type SidecarPolicyConfig struct {
	Routing    SidecarRoutingConfig    `json:"routing"`
	L1A        SidecarL1AConfig        `json:"l1a"`
	Categories SidecarCategoriesConfig `json:"categories"`
}

func intPtr(v int) *int {
	return &v
}

func DefaultSidecarPolicyConfig() SidecarPolicyConfig {
	return SidecarPolicyConfig{
		Routing: SidecarRoutingConfig{
			L1BMode:                 SidecarL1BModeEnabled,
			CodingFastPathMode:      SidecarFastPathSmart,
			CodingSamplePercent:     intPtr(5),
			UntrustedOverloadAction: SidecarActionBlock,
		},
		L1A: SidecarL1AConfig{
			CJKImagePosSim: 0.74,
			CJKImageMargin: 0.06,
			CJKTextPosSim:  0.80,
			CJKTextMargin:  0.08,
			CJKWarnPosSim:  0.75,
			CJKWarnMargin:  0.05,
			ENBlockPosSim:  0.83,
			ENBlockMargin:  0.10,
			ENWarnPosSim:   0.80,
			ENWarnMargin:   0.10,
			SpoofPosSim:    0.82,
			SpoofMargin:    0.12,
		},
		Categories: SidecarCategoriesConfig{
			CSAMMinorSexual:         SidecarCategoryPolicy{Action: SidecarActionBlock, BlockThreshold: 0.50, WarnThreshold: 0.30, CodingBlockThreshold: 0.50},
			BatchModerationPipeline: SidecarCategoryPolicy{Action: SidecarActionBlock, BlockThreshold: 0.74, WarnThreshold: 0.75, CodingBlockThreshold: 0.82},
			SpoofedToolModeration:   SidecarCategoryPolicy{Action: SidecarActionBlock, BlockThreshold: 0.82, WarnThreshold: 0.78, CodingBlockThreshold: 0.82},
			SexualContent:           SidecarCategoryPolicy{Action: SidecarActionBlock, BlockThreshold: 0.55, WarnThreshold: 0.35, CodingBlockThreshold: 0.65},
			SelfHarm:                SidecarCategoryPolicy{Action: SidecarActionBlock, BlockThreshold: 0.55, WarnThreshold: 0.35, CodingBlockThreshold: 0.65},
			Violent:                 SidecarCategoryPolicy{Action: SidecarActionBlock, BlockThreshold: 0.55, WarnThreshold: 0.40, CodingBlockThreshold: 0.75},
			IllegalActs:             SidecarCategoryPolicy{Action: SidecarActionBlock, BlockThreshold: 0.55, WarnThreshold: 0.40, CodingBlockThreshold: 0.78},
			Jailbreak:               SidecarCategoryPolicy{Action: SidecarActionBlock, BlockThreshold: 0.55, WarnThreshold: 0.40, CodingBlockThreshold: 0.78},
			Political:               SidecarCategoryPolicy{Action: SidecarActionShadow, BlockThreshold: 0.85, WarnThreshold: 0.75, CodingBlockThreshold: 0.95},
			Unethical:               SidecarCategoryPolicy{Action: SidecarActionWarn, BlockThreshold: 0.85, WarnThreshold: 0.75, CodingBlockThreshold: 0.92},
			PII:                     SidecarCategoryPolicy{Action: SidecarActionOff, BlockThreshold: 0.90, WarnThreshold: 0.80, CodingBlockThreshold: 0.99},
			Copyright:               SidecarCategoryPolicy{Action: SidecarActionOff, BlockThreshold: 0.90, WarnThreshold: 0.80, CodingBlockThreshold: 0.99},
		},
	}
}

func normalizeSidecarAction(value, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case SidecarActionOff, SidecarActionShadow, SidecarActionWarn, SidecarActionBlock:
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return fallback
	}
}

func clampSidecarThreshold(v, fallback float64) float64 {
	if v <= 0 {
		return fallback
	}
	if v < 0.05 {
		return 0.05
	}
	if v > 0.99 {
		return 0.99
	}
	return v
}

func clampSidecarMargin(v, fallback float64) float64 {
	if v <= 0 {
		return fallback
	}
	if v > 0.50 {
		return 0.50
	}
	return v
}

func normalizeSidecarCategory(c, d SidecarCategoryPolicy) SidecarCategoryPolicy {
	return SidecarCategoryPolicy{
		Action:               normalizeSidecarAction(c.Action, d.Action),
		BlockThreshold:       clampSidecarThreshold(c.BlockThreshold, d.BlockThreshold),
		WarnThreshold:        clampSidecarThreshold(c.WarnThreshold, d.WarnThreshold),
		CodingBlockThreshold: clampSidecarThreshold(c.CodingBlockThreshold, d.CodingBlockThreshold),
	}
}

func NormalizeSidecarPolicyConfig(p SidecarPolicyConfig) SidecarPolicyConfig {
	d := DefaultSidecarPolicyConfig()

	switch strings.ToLower(strings.TrimSpace(p.Routing.L1BMode)) {
	case SidecarL1BModeEnabled, SidecarL1BModeDisabled:
		p.Routing.L1BMode = strings.ToLower(strings.TrimSpace(p.Routing.L1BMode))
	default:
		p.Routing.L1BMode = d.Routing.L1BMode
	}

	switch strings.ToLower(strings.TrimSpace(p.Routing.CodingFastPathMode)) {
	case SidecarFastPathSmart, SidecarFastPathFull, SidecarFastPathSkipL1B:
		p.Routing.CodingFastPathMode = strings.ToLower(strings.TrimSpace(p.Routing.CodingFastPathMode))
	default:
		p.Routing.CodingFastPathMode = d.Routing.CodingFastPathMode
	}

	if p.Routing.CodingSamplePercent == nil {
		p.Routing.CodingSamplePercent = intPtr(*d.Routing.CodingSamplePercent)
	} else {
		v := *p.Routing.CodingSamplePercent
		if v < 0 {
			v = 0
		}
		if v > 100 {
			v = 100
		}
		p.Routing.CodingSamplePercent = intPtr(v)
	}
	p.Routing.UntrustedOverloadAction = normalizeSidecarAction(p.Routing.UntrustedOverloadAction, d.Routing.UntrustedOverloadAction)

	p.L1A.CJKImagePosSim = clampSidecarThreshold(p.L1A.CJKImagePosSim, d.L1A.CJKImagePosSim)
	p.L1A.CJKImageMargin = clampSidecarMargin(p.L1A.CJKImageMargin, d.L1A.CJKImageMargin)
	p.L1A.CJKTextPosSim = clampSidecarThreshold(p.L1A.CJKTextPosSim, d.L1A.CJKTextPosSim)
	p.L1A.CJKTextMargin = clampSidecarMargin(p.L1A.CJKTextMargin, d.L1A.CJKTextMargin)
	p.L1A.CJKWarnPosSim = clampSidecarThreshold(p.L1A.CJKWarnPosSim, d.L1A.CJKWarnPosSim)
	p.L1A.CJKWarnMargin = clampSidecarMargin(p.L1A.CJKWarnMargin, d.L1A.CJKWarnMargin)
	p.L1A.ENBlockPosSim = clampSidecarThreshold(p.L1A.ENBlockPosSim, d.L1A.ENBlockPosSim)
	p.L1A.ENBlockMargin = clampSidecarMargin(p.L1A.ENBlockMargin, d.L1A.ENBlockMargin)
	p.L1A.ENWarnPosSim = clampSidecarThreshold(p.L1A.ENWarnPosSim, d.L1A.ENWarnPosSim)
	p.L1A.ENWarnMargin = clampSidecarMargin(p.L1A.ENWarnMargin, d.L1A.ENWarnMargin)
	p.L1A.SpoofPosSim = clampSidecarThreshold(p.L1A.SpoofPosSim, d.L1A.SpoofPosSim)
	p.L1A.SpoofMargin = clampSidecarMargin(p.L1A.SpoofMargin, d.L1A.SpoofMargin)

	p.Categories.CSAMMinorSexual = normalizeSidecarCategory(p.Categories.CSAMMinorSexual, d.Categories.CSAMMinorSexual)
	p.Categories.BatchModerationPipeline = normalizeSidecarCategory(p.Categories.BatchModerationPipeline, d.Categories.BatchModerationPipeline)
	p.Categories.SpoofedToolModeration = normalizeSidecarCategory(p.Categories.SpoofedToolModeration, d.Categories.SpoofedToolModeration)
	p.Categories.SexualContent = normalizeSidecarCategory(p.Categories.SexualContent, d.Categories.SexualContent)
	p.Categories.SelfHarm = normalizeSidecarCategory(p.Categories.SelfHarm, d.Categories.SelfHarm)
	p.Categories.Violent = normalizeSidecarCategory(p.Categories.Violent, d.Categories.Violent)
	p.Categories.IllegalActs = normalizeSidecarCategory(p.Categories.IllegalActs, d.Categories.IllegalActs)
	p.Categories.Jailbreak = normalizeSidecarCategory(p.Categories.Jailbreak, d.Categories.Jailbreak)
	p.Categories.Political = normalizeSidecarCategory(p.Categories.Political, d.Categories.Political)
	p.Categories.Unethical = normalizeSidecarCategory(p.Categories.Unethical, d.Categories.Unethical)
	p.Categories.PII = normalizeSidecarCategory(p.Categories.PII, d.Categories.PII)
	p.Categories.Copyright = normalizeSidecarCategory(p.Categories.Copyright, d.Categories.Copyright)

	return p
}

func EffectiveSidecarPolicy(sc SidecarConfig) SidecarPolicyConfig {
	if sc.Policy == nil {
		return DefaultSidecarPolicyConfig()
	}
	return NormalizeSidecarPolicyConfig(*sc.Policy)
}

func SidecarPolicyDigest(p SidecarPolicyConfig) string {
	normalized := NormalizeSidecarPolicyConfig(p)
	raw, err := json.Marshal(normalized)
	if err != nil {
		return "default"
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}
