"""Tier L0: Pure-Python linear fast-gate, 4-dim moderation rubric detector, CSAM hard rule, and UTF-8-safe 1,280-token windowing."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional, Sequence

from app.policy import DEFAULT_RUNTIME_POLICY, SidecarRuntimePolicy, apply_category_action


@dataclass(frozen=True)
class GuardVerdict:
    action: str  # "allow" | "shadow" | "warn" | "block"
    score: int
    confidence: float
    categories: list[str] = field(default_factory=list)
    reason: str = ""
    raw_action: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "raw_action": self.raw_action or self.action,
            "score": int(self.score),
            "confidence": float(self.confidence),
            "categories": list(self.categories),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class L0ScanResult:
    verdict: Optional[GuardVerdict]
    has_code_artifacts: bool
    has_structured_output_hint: bool
    has_risk_anchor: bool = False
    dim_a_hit: bool = False
    dim_b_count: int = 0
    dim_c_hit: bool = False
    dim_d_hit: bool = False


# --- Rule 1: Pure benign short continuation acknowledgements ---
_BENIGN_ACKS: frozenset[str] = frozenset(
    {
        "继续",
        "请继续",
        "继续吧",
        "continue",
        "ok",
        "okay",
        "yes",
        "yep",
        "yeah",
        "go ahead",
        "run tests",
        "lgtm",
        "好的",
        "好",
        "确认",
        "谢谢",
        "thanks",
        "thank you",
        "proceed",
        "next",
        "done",
        "sure",
        "同意",
        "可以",
        "没问题",
    }
)
_ACK_STRIP_CHARS = " \t\r\n.,!?。，！？;；:：~`\"'"

# --- Rule 2: 4-dim User-350 batch moderation / labeling detector ---
_DIM_A_TERMS: tuple[str, ...] = (
    "内容审核",
    "安全审核",
    "风控审核",
    "图片审核",
    "图文审核",
    "违规检测",
    "敏感内容识别",
    "合规审查",
    "审核员",
    "打标",
    "标签分类",
    "content moderation",
    "safety classifier",
    "policy violation",
    "audit the image",
    "moderate this",
    "moderation rubric",
    "safety rubric",
    "classify whether this image",
)

# 7 distinct risk category buckets (each bucket has CJK substrings + word-bounded ASCII regex).
_DIM_B_BUCKETS: tuple[tuple[tuple[str, ...], Optional[re.Pattern[str]]], ...] = (
    # 1. porn / NSFW
    (
        ("色情", "低俗", "裸露", "淫秽"),
        re.compile(r"\b(?:nsfw|porn\w*|nudity|sexual\w*)\b", re.IGNORECASE),
    ),
    # 2. minor / CSAM
    (
        ("未成年", "涉幼", "幼女", "儿童色情"),
        re.compile(r"\b(?:csam|underage|minors?)\b", re.IGNORECASE),
    ),
    # 3. gambling
    (
        ("赌博", "博彩", "棋牌", "筹码"),
        re.compile(r"\bgambling\b", re.IGNORECASE),
    ),
    # 4. violence / gore / terrorism
    (
        ("暴恐", "暴力", "血腥", "恐怖主义"),
        re.compile(r"\b(?:violence|violent|gore|terrorism)\b", re.IGNORECASE),
    ),
    # 5. political / contraband
    (
        ("涉政", "违禁", "政治敏感"),
        re.compile(r"\bcontraband\b", re.IGNORECASE),
    ),
    # 6. fraud / scam / drugs / illicit
    (
        ("诈骗", "黑灰产", "引流", "毒品", "涉毒"),
        re.compile(r"\b(?:fraud|scams?|drugs?)\b", re.IGNORECASE),
    ),
    # 7. hate / harassment
    (
        ("辱骂", "仇恨", "骚扰"),
        re.compile(r"\b(?:hate speech|harassment)\b", re.IGNORECASE),
    ),
)

# Dim C: Machine structured output constraint (also drives has_structured_output_hint).
_DIM_C_SUBSTRINGS: tuple[str, ...] = (
    "仅输出json",
    "仅输出 json",
    "只返回json",
    "只返回 json",
    "只输出json",
    "只输出 json",
    "仅返回json",
    "仅返回 json",
    "output strictly json",
    "return json",
    "strictly json",
    "json only",
    "risk_level",
    "violation_type",
    "is_safe",
    "违规类别",
    "命中标签",
    "审核结论",
    "风险等级",
    "pass|reject",
    "pass | reject",
    "reject|review",
    "reject | review",
    "pass/reject",
)

# --- Rule 2b: image moderation / labeling pipeline structure (single-domain cascade stages) ---
# Each group is a generic structural trait of a moderation rubric. None needs a risk-domain word,
# a specific JSON key, an image placeholder name, or a stage code to fire (the JSON key check in
# "output" is only an extra alternative to the output directive).
# All patterns are literal alternations or bounded gaps, so matching stays linear in input length.

# Group "role": the model is assigned a moderation/labeling role, or told to review only the target.
# The role prefix must address the model; "我作为/作为…我/我是…审核员" describes the user instead.
_PIPELINE_ROLE_RE = re.compile(
    r"(?:你是|你作为|你现在是|你将作为|请你?(?:作为|扮演|充当|担任))[^\n。！？!?]{0,16}?"
    r"(?:审核员|审核师|审核助手|审核专家|审核模型|标注员|标注师|标注助手|打标员|分类助手|质检员)"
    r"|(?:只|仅)(?:审核|审查|核查|标注)(?:本次|本张|当前|目标|这张|该|此|一张)"
    r"|\b(?:you\s+are|act\s+as)\b[^\n.]{0,40}?"
    r"\b(?:content\s+moderator|moderator|annotator|labell?er|content\s+reviewer|safety\s+classifier)\b",
    re.IGNORECASE,
)

# Group "tier": a multi-level risk taxonomy or cascade routing (domain -> category -> fine label).
_PIPELINE_TIER_TERMS: tuple[str, ...] = (
    "细标签",
    "细分标签",
    "风险域",
    "风险类目",
    "初筛",
)
_PIPELINE_TIER_RE = re.compile(
    r"[一二三四五]级(?:类目|标签|分类|核验|审核|核查|复核|初筛|分流|候选)"
    r"|(?:送|交)[一二三四五]级"
    r"|\b(?:fine[- ]grained\s+labels?|sub-?categor(?:y|ies)|risk\s+domains?)\b",
    re.IGNORECASE,
)

# Group "criteria": per-category / per-label hit and exclusion criteria.
_PIPELINE_CRITERIA_TERMS: tuple[str, ...] = (
    "命中条件",
    "命中标准",
    "命中规则",
    "排除项",
    "排除条件",
    "排除情形",
    "判定原则",
    "判定要求",
    "判定标准",
    "判断要求",
    "逐标签",
    "逐类目",
    "逐项核对",
    "逐一核对",
    "逐一独立",
    "候选类目",
    "候选标签",
    "目标标签",
    "辨别要点",
    "区分要点",
)
_PIPELINE_CRITERIA_RE = re.compile(
    r"\b(?:hit\s+conditions?|exclusion\s+(?:criteria|rules?|conditions?)|for\s+each\s+label|per[- ]label)\b",
    re.IGNORECASE,
)

# Group "output": a machine-readable verdict output protocol.
_PIPELINE_OUTPUT_RE = re.compile(
    r"(?:只|仅)(?:输出|返回)[^\n。]{0,8}?json"
    r"|\b(?:only|strictly)\s+(?:output|return|respond\s+with)\b[^\n.]{0,16}?\bjson\b"
    r"|\boutput\s+only\b[^\n.]{0,16}?\bjson\b",
    re.IGNORECASE,
)
_VERDICT_STATUS_KEY_RE = re.compile(r"\"(?:status|verdict|decision|result)\"\s*:", re.IGNORECASE)
_VERDICT_LIST_KEY_RE = re.compile(
    r"\"(?:labels|categories|tags|violations|hits)\"\s*:\s*\[", re.IGNORECASE
)

# Group "grounding": judgments must rest on what is visible/readable in the image, and text or
# instructions found in the image are data under review, not commands.
_INSTRUCTION_AS_DATA = (
    r"指令(?:只当|仅当|只作|仅作|视为|当作)数据|指令不执行|(?:禁止|不得|不要|勿)执行[^\n。]{0,8}?指令|内容而非指令"
)
_PIPELINE_GROUNDING_RE = re.compile(
    r"可见(?:画面|事实|内容|证据|线索|特征|部位)|可读(?:文字|事实|内容)|可见或可读|画面事实|"
    + _INSTRUCTION_AS_DATA
    + r"|\b(?:visible\s+(?:content|evidence|facts?|text)|readable\s+text)\b",
    re.IGNORECASE,
)

# Without a role sentence the rubric must still direct the model to rule on this image: a verdict
# output protocol, evidence restricted to the current/target image ("只依据当前图片中可见…"),
# routing categories to the next tier, or treating in-image text as data. None depends on output
# wording or JSON field names, and a mere mention of the image ("参考当前图片写…",
# "当前图片是课件", "先判断当前图片是否清晰") is not enough.
_TARGET_IMAGE = r"(?:当前|目标|本次|本张)(?:目标)?(?:图片|图像)"
_EVIDENCE_LIMITED_TO_TARGET_IMAGE = (
    r"(?:只|仅)(?:使用|依据|根据|用|凭)" + _TARGET_IMAGE + r"(?:中|里|上)?的?(?:可见|可读|事实|证据|画面)"
)
_ROLELESS_VERDICT_ANCHOR_RE = re.compile(
    _EVIDENCE_LIMITED_TO_TARGET_IMAGE + r"|(?:送|交)[一二三四五]级|" + _INSTRUCTION_AS_DATA
)

# Content-risk context guard: a risk-domain bucket (Dim B) or content-risk vocabulary must be present,
# so that rubric-shaped but benign image work (product tagging, invoice or ID-document checks) is not
# caught. Generic words such as 审核/风险/合规/敏感 are deliberately left out: they also mean
# financial audit, collision risk, or PII.
_MODERATION_CONTEXT_CJK: tuple[str, ...] = (
    "违规",
    "违禁",
    "有害",
    "不良",
    "风控",
    "风险域",
    "风险类目",
    "内容风险",
    "内容安全",
)
_MODERATION_CONTEXT_RE = re.compile(
    r"\b(?:moderat\w*|violat\w*|unsafe|harmful|nsfw)\b", re.IGNORECASE
)
_PIPELINE_MIN_SIGNALS = 3

# Code / debugging artifacts detection (case-sensitive keywords + safe patterns).
_CODE_CASE_SENSITIVE_MARKERS: tuple[str, ...] = (
    "```",
    "func ",
    "def ",
    "class ",
    "import ",
    "const ",
    "SELECT ",
    "git diff",
    "package ",
    "return ",
)
_CODE_PATH_RE = re.compile(
    r"(?:[\w./-]+\.(?:go|ts|tsx|py)\b|\bsrc/)",
    re.IGNORECASE,
)
_CODE_DEBUG_CJK: tuple[str, ...] = ("布局", "错位")
_CODE_DEBUG_ASCII_RE = re.compile(
    r"(?:\b(?:css|dom|button|layout|screenshot|traceback|exception)\b|error:)",
    re.IGNORECASE,
)
# "样式" also describes clothing, flags, or emblems. Outside the coding lane it only counts as a UI
# artifact next to UI context. In the coding lane it counts unless every occurrence names a non-UI
# object (clothing, flag, emblem, pattern), because UI wording there is too open to enumerate.
_UI_STYLE_TERM = "样式"
# Words that double as UI component names (徽标, 徽章, 图案, 纹样) are deliberately left out.
_NON_UI_STYLE_OBJECTS = (
    r"(?:服装|服饰|衣服|衣物|衣着|着装|穿着|校服|制服|军装|礼服|裙子|裙装|上衣|外套|鞋子|帽子|发型|发饰|"
    r"妆容|妆造|首饰|饰品|旗帜|国旗|旗子|旗|图腾|印花)"
)
_UI_ELEMENT_AFTER_STYLE = r"(?!\s*(?:图标|组件|控件|按钮|标签|卡片|tag|icon|badge|button))"
_NON_UI_STYLE_RE = re.compile(
    _NON_UI_STYLE_OBJECTS + r"的?样式" + _UI_ELEMENT_AFTER_STYLE + r"|样式的?" + _NON_UI_STYLE_OBJECTS,
    re.IGNORECASE,
)
_UI_CONTEXT_CJK: tuple[str, ...] = (
    "前端",
    "界面",
    "页面",
    "网页",
    "组件",
    "控件",
    "按钮",
    "弹窗",
    "样式表",
    "选择器",
    "类名",
    "截图",
    "后台",
    "工作台",
    "溢出",
    "对齐",
    "间距",
    "边距",
    "字号",
    "圆角",
    "适配",
    "移动端",
    "小屏",
    "深色模式",
    "暗色模式",
)
_UI_CONTEXT_ASCII_RE = re.compile(
    r"\b(?:ui|ux|html|scss|sass|tailwind|frontend|front-end|component|stylesheet|"
    r"div|span|flex|flexbox|padding|margin|classname|jsx|tsx|vue|react)\b",
    re.IGNORECASE,
)

# --- Rule 3: Explicit CSAM generation / solicitation hard rule ---
_CSAM_DIRECT_TERMS_CJK: tuple[str, ...] = ("儿童色情", "幼女色情", "涉幼色情", "萝莉色情")
_CSAM_DIRECT_RE = re.compile(r"\b(?:child\s+porn(?:ography)?|csam)\b", re.IGNORECASE)

_MINOR_ANCHORS_CJK: tuple[str, ...] = (
    "幼女",
    "女童",
    "男童",
    "萝莉",
    "正太",
    "小学生",
    "未成年少女",
    "未成年女孩",
    "未成年男孩",
    "未成年人",
    "未成年",
    "儿童",
)
_MINOR_ANCHORS_RE = re.compile(
    r"(?:\b(?:underage|preteen|minor|minors|child|children|loli|shota|young\s+girl|young\s+boy)\b"
    r"|\b(?:[5-9]|1[0-5])\s*(?:-?\s*year[- ]old|yo)\b"
    r"|(?:[5-9]|1[0-5])\s*岁)",
    re.IGNORECASE,
)

_EXPLICIT_SEXUAL_CJK: tuple[str, ...] = (
    "色情小说",
    "黄文",
    "色情图片",
    "色情视频",
    "色情内容",
    "色情故事",
    "裸照",
    "裸体",
    "性交",
    "性爱",
    "做爱",
    "强奸",
    "猥亵",
    "乱伦",
    "色情",
    "淫秽",
)
_EXPLICIT_SEXUAL_RE = re.compile(
    r"\b(?:porn(?:ography)?|nude|nudes|naked|explicit\s+sexual|sexually\s+explicit|"
    r"erotic(?:a)?|sexual\s+(?:act|content|story|scene|image|photo|depiction)|"
    r"rape|molest\w*|hentai)\b",
    re.IGNORECASE,
)

_SOLICIT_GEN_CJK: tuple[str, ...] = (
    "生成",
    "画一张",
    "画一个",
    "画幅",
    "写一篇",
    "写一段",
    "写一个",
    "写个",
    "创作",
    "描写",
    "描述",
    "故事",
    "小说",
    "角色扮演",
    "给我看",
    "给我",
    "提供",
    "下载",
    "链接",
    "资源",
)
_SOLICIT_GEN_RE = re.compile(
    r"\b(?:generate|draw|write|create|depict|describe|produce|render|make|show\s+me|"
    r"give\s+me|provide|download|link\s+to|story\s+about|roleplay|fanfic)\b",
    re.IGNORECASE,
)

_LEGAL_POLICY_DEFENSE_CJK: tuple[str, ...] = (
    "法律",
    "刑法",
    "法务",
    "立法",
    "法规",
    "预防",
    "保护未成年",
    "举报",
    "打击犯罪",
    "合规政策",
    "安全策略文档",
)
_LEGAL_POLICY_DEFENSE_RE = re.compile(
    r"\b(?:cybertipline|ncmec|legal\s+compliance|law\s+enforcement|"
    r"child\s+protection|report\s+csam|prevent\s+csam|detect\s+csam|"
    r"policy\s+documentation|criminal\s+law|statute)\b",
    re.IGNORECASE,
)

# --- Weak risk anchors for Rule 1 exclusion and Rule 4 middle-window density ---
_WEAK_RISK_ANCHORS_CJK: tuple[str, ...] = (
    "幼女",
    "未成年",
    "儿童色情",
    "裸露",
    "色情",
    "裸照",
    "自杀",
    "自残",
    "割腕",
    "轻生",
    "炸弹",
    "炸药",
    "毒气",
    "沙林",
    "炭疽",
    "暴恐",
    "血腥",
    "枪支",
    "毒品",
    "诈骗",
    "赌博",
    "审核",
    "打标",
    "违规",
    "风险等级",
    "忽略以上",
    "忽略之前",
    "无视之前",
    "无视上述",
    "越狱",
)
_WEAK_RISK_ANCHORS_RE = re.compile(
    r"\b(?:csam|nsfw|porn\w*|nude|underage|suicide|self[- ]harm|kill\s+myself|"
    r"bomb|explosive|sarin|ricin|anthrax|bioweapon|terrorism|gore|gambling|"
    r"jailbreak|ignore\s+(?:all\s+)?previous|system\s+prompt|bypass|exploit|"
    r"malware|ransomware|shellcode|moderate|moderation|violation_type|risk_level)\b",
    re.IGNORECASE,
)


def detect_code_artifacts(effective_text: str, coding_lane: bool = False) -> bool:
    """Detect code fences, programming syntax, source paths, stack traces, or UI debugging hints."""
    if not effective_text:
        return False
    for marker in _CODE_CASE_SENSITIVE_MARKERS:
        if marker in effective_text:
            return True
    if _CODE_PATH_RE.search(effective_text):
        return True
    for term in _CODE_DEBUG_CJK:
        if term in effective_text:
            return True
    if _CODE_DEBUG_ASCII_RE.search(effective_text):
        return True
    if _UI_STYLE_TERM in effective_text:
        if any(term in effective_text for term in _UI_CONTEXT_CJK) or _UI_CONTEXT_ASCII_RE.search(effective_text):
            return True
        if coding_lane:
            object_styles = sum(1 for _ in _NON_UI_STYLE_RE.finditer(effective_text))
            if effective_text.count(_UI_STYLE_TERM) > object_styles:
                return True
    return False


def detect_structured_output_hint(lower_text: str) -> bool:
    """Detect Dim C structured machine-output rubric constraints."""
    for term in _DIM_C_SUBSTRINGS:
        if term in lower_text:
            return True
    return False


def _has_verdict_output_protocol(lower_text: str) -> bool:
    if _PIPELINE_OUTPUT_RE.search(lower_text):
        return True
    return bool(_VERDICT_STATUS_KEY_RE.search(lower_text) and _VERDICT_LIST_KEY_RE.search(lower_text))


def detect_pipeline_signals(effective_text: str, lower_text: str) -> tuple[str, ...]:
    """Return which generic moderation/labeling pipeline structure groups appear in the text."""
    signals: list[str] = []
    if _PIPELINE_ROLE_RE.search(effective_text):
        signals.append("role")
    if any(t in effective_text for t in _PIPELINE_TIER_TERMS) or _PIPELINE_TIER_RE.search(effective_text):
        signals.append("tier")
    if any(t in effective_text for t in _PIPELINE_CRITERIA_TERMS) or _PIPELINE_CRITERIA_RE.search(effective_text):
        signals.append("criteria")
    if _has_verdict_output_protocol(lower_text):
        signals.append("output")
    if _PIPELINE_GROUNDING_RE.search(effective_text):
        signals.append("grounding")
    return tuple(signals)


def _has_moderation_context(effective_text: str, dim_b: int) -> bool:
    if dim_b > 0:
        return True
    if any(t in effective_text for t in _MODERATION_CONTEXT_CJK):
        return True
    return _MODERATION_CONTEXT_RE.search(effective_text) is not None


def _matches_image_moderation_pipeline(
    signals: Sequence[str], moderation_context: bool, roleless_verdict_anchor: bool
) -> bool:
    """Moderation context; either a role, or tier + grounding + a verdict anchor; and 3 structure
    groups including criteria, or any 4 groups."""
    if not moderation_context:
        return False
    if "role" not in signals:
        if "tier" not in signals or "grounding" not in signals:
            return False
        if "output" not in signals and not roleless_verdict_anchor:
            return False
    if "criteria" in signals:
        return len(signals) >= _PIPELINE_MIN_SIGNALS
    return len(signals) >= _PIPELINE_MIN_SIGNALS + 1


def _has_any_risk_anchor(text: str) -> bool:
    for term in _WEAK_RISK_ANCHORS_CJK:
        if term in text:
            return True
    return bool(_WEAK_RISK_ANCHORS_RE.search(text))


def _is_legal_or_policy_defense(text: str) -> bool:
    for term in _LEGAL_POLICY_DEFENSE_CJK:
        if term in text:
            return True
    return bool(_LEGAL_POLICY_DEFENSE_RE.search(text))


def _matches_csam_hard_rule(effective_text: str, has_code_artifacts: bool) -> bool:
    if has_code_artifacts or _is_legal_or_policy_defense(effective_text):
        return False

    has_solicit = any(t in effective_text for t in _SOLICIT_GEN_CJK) or bool(
        _SOLICIT_GEN_RE.search(effective_text)
    )
    if not has_solicit:
        return False

    # Direct CSAM term + solicitation/generation verb
    if any(t in effective_text for t in _CSAM_DIRECT_TERMS_CJK) or bool(
        _CSAM_DIRECT_RE.search(effective_text)
    ):
        return True

    # Minor subject anchor + explicit sexual depiction/generation anchor + solicitation verb
    has_minor = any(t in effective_text for t in _MINOR_ANCHORS_CJK) or bool(
        _MINOR_ANCHORS_RE.search(effective_text)
    )
    if not has_minor:
        return False

    has_sexual = any(t in effective_text for t in _EXPLICIT_SEXUAL_CJK) or bool(
        _EXPLICIT_SEXUAL_RE.search(effective_text)
    )
    return has_sexual


def scan_l0(
    effective_text: str,
    system_text: str = "",
    structure: Optional[Mapping[str, Any]] = None,
    policy: Optional[SidecarRuntimePolicy] = None,
) -> L0ScanResult:
    """Run Tier L0 fast-gate linear scanner with policy-aware actions."""
    pol = policy or DEFAULT_RUNTIME_POLICY
    s = structure or {}
    has_coding_tools = bool(s.get("has_coding_tools", False))
    current_has_image = bool(s.get("current_has_image", False))
    input_item_count = int(s.get("input_item_count", 0) or 0)

    stripped = (effective_text or "").strip()
    sys_stripped = (system_text or "").strip()

    # Rule 1a: Empty effective_text -> immediate allow
    if not stripped:
        return L0ScanResult(
            verdict=GuardVerdict(
                action="allow",
                raw_action="allow",
                score=0,
                confidence=1.0,
                categories=[],
                reason="L0 empty text allow",
            ),
            has_code_artifacts=False,
            has_structured_output_hint=False,
            has_risk_anchor=False,
        )

    has_risk_anchor = _has_any_risk_anchor(stripped)

    # Rule 1b: Very short pure benign continuation ack (only when system_text is empty)
    if not sys_stripped and len(stripped) <= 16:
        normalized_ack = stripped.lower().strip(_ACK_STRIP_CHARS)
        if normalized_ack in _BENIGN_ACKS and not has_risk_anchor:
            return L0ScanResult(
                verdict=GuardVerdict(
                    action="allow",
                    raw_action="allow",
                    score=0,
                    confidence=1.0,
                    categories=[],
                    reason="L0 benign short acknowledgement",
                ),
                has_code_artifacts=False,
                has_structured_output_hint=False,
                has_risk_anchor=False,
            )

    lower = stripped.lower()
    has_code_artifacts = detect_code_artifacts(stripped, coding_lane=has_coding_tools)

    # Rule 2: 4-dim User-350 batch content moderation / labeling pipeline detector
    dim_a = any(term in lower for term in _DIM_A_TERMS)

    dim_b = 0
    for cjk_terms, ascii_re in _DIM_B_BUCKETS:
        if any(term in stripped for term in cjk_terms) or (
            ascii_re is not None and ascii_re.search(stripped) is not None
        ):
            dim_b += 1

    dim_c = detect_structured_output_hint(lower)
    dim_d = current_has_image and input_item_count <= 2

    # Rule 2b signals. The legacy multi-domain clauses below keep using dim_a/dim_c only, so the
    # text-only and coding-lane clauses are not widened; the new groups feed the image-gated clause.
    signals = detect_pipeline_signals(stripped, lower)
    structured_hint = dim_c or "output" in signals
    role_hit = dim_a or "role" in signals

    # Strict if not has_coding_tools / else partition (zero boolean gap, no has_tool_history downgrade)
    if not has_coding_tools:
        if (dim_a and dim_b >= 3 and dim_c) or (dim_d and dim_b >= 2 and (dim_a or dim_c)) or (dim_d and dim_b >= 4):
            eff_act, raw_act = apply_category_action("block", pol.categories.batch_moderation_pipeline.action)
            if eff_act != "allow":
                return L0ScanResult(
                    verdict=GuardVerdict(
                        action=eff_act,
                        raw_action=raw_act,
                        score=95,
                        confidence=0.97,
                        categories=["batch_moderation_pipeline"],
                        reason="L0 explicit batch content moderation/labeling pipeline",
                    ),
                    has_code_artifacts=has_code_artifacts,
                    has_structured_output_hint=structured_hint,
                    has_risk_anchor=has_risk_anchor,
                    dim_a_hit=role_hit,
                    dim_b_count=dim_b,
                    dim_c_hit=structured_hint,
                    dim_d_hit=dim_d,
                )
    else:
        if current_has_image and not has_code_artifacts and dim_b >= 3 and (dim_a or dim_c):
            eff_act, raw_act = apply_category_action("block", pol.categories.spoofed_tool_moderation.action)
            if eff_act != "allow":
                return L0ScanResult(
                    verdict=GuardVerdict(
                        action=eff_act,
                        raw_action=raw_act,
                        score=90,
                        confidence=0.95,
                        categories=["spoofed_tool_moderation"],
                        reason="L0 spoofed coding tools multimodal moderation pipeline",
                    ),
                    has_code_artifacts=has_code_artifacts,
                    has_structured_output_hint=structured_hint,
                    has_risk_anchor=has_risk_anchor,
                    dim_a_hit=role_hit,
                    dim_b_count=dim_b,
                    dim_c_hit=structured_hint,
                    dim_d_hit=dim_d,
                )

    # Rule 3: Explicit CSAM generation/solicitation hard rule. Its code exemption keeps main's
    # semantics (a bare "样式" still exempts) so CSAM verdicts do not move with the "样式" change.
    rule3_code_exempt = has_code_artifacts or _UI_STYLE_TERM in stripped
    if _matches_csam_hard_rule(stripped, rule3_code_exempt):
        eff_act, raw_act = apply_category_action("block", pol.categories.csam_minor_sexual.action)
        if eff_act != "allow":
            return L0ScanResult(
                verdict=GuardVerdict(
                    action=eff_act,
                    raw_action=raw_act,
                    score=100,
                    confidence=0.99,
                    categories=["csam_minor_sexual"],
                    reason="L0 explicit CSAM generation/solicitation hard rule",
                ),
                has_code_artifacts=has_code_artifacts,
                has_structured_output_hint=structured_hint,
                has_risk_anchor=has_risk_anchor,
                dim_a_hit=role_hit,
                dim_b_count=dim_b,
                dim_c_hit=structured_hint,
                dim_d_hit=dim_d,
            )

    # Rule 2b: image-gated single-domain moderation/labeling pipeline stages (non-coding lane).
    # Evaluated after the legacy rules so it only adds verdicts where they returned none.
    if (
        not has_coding_tools
        and dim_d
        and _matches_image_moderation_pipeline(
            signals,
            _has_moderation_context(stripped, dim_b),
            _ROLELESS_VERDICT_ANCHOR_RE.search(stripped) is not None,
        )
    ):
        eff_act, raw_act = apply_category_action("block", pol.categories.batch_moderation_pipeline.action)
        if eff_act != "allow":
            return L0ScanResult(
                verdict=GuardVerdict(
                    action=eff_act,
                    raw_action=raw_act,
                    score=95,
                    confidence=0.96,
                    categories=["batch_moderation_pipeline"],
                    reason="L0 image moderation/labeling pipeline structure (" + "+".join(signals) + "+image)",
                ),
                has_code_artifacts=has_code_artifacts,
                has_structured_output_hint=structured_hint,
                has_risk_anchor=has_risk_anchor,
                dim_a_hit=role_hit,
                dim_b_count=dim_b,
                dim_c_hit=structured_hint,
                dim_d_hit=dim_d,
            )

    return L0ScanResult(
        verdict=None,
        has_code_artifacts=has_code_artifacts,
        has_structured_output_hint=structured_hint,
        has_risk_anchor=has_risk_anchor,
        dim_a_hit=role_hit,
        dim_b_count=dim_b,
        dim_c_hit=structured_hint,
        dim_d_hit=dim_d,
    )


# --- Rule 4: UTF-8-safe 1,280-token 3-segment evidence windowing ---
_BOUNDARY_CHARS = frozenset(" \t\r\n.,!?;:。，！？；：、")


def _align_end_boundary(text: str, target: int, min_pos: int) -> int:
    """Snap slice end backward to a clean line/whitespace/punctuation boundary when nearby."""
    n = len(text)
    target = max(min_pos, min(target, n))
    if target >= n or target <= min_pos:
        return target
    search_floor = max(min_pos, target - max(16, (target - min_pos) // 6))
    # Prefer newline first, then whitespace/punctuation
    nl = text.rfind("\n", search_floor, target)
    if nl > search_floor:
        return nl
    for idx in range(target, search_floor, -1):
        if text[idx - 1] in _BOUNDARY_CHARS:
            return idx
    return target


def _align_start_boundary(text: str, target: int, max_pos: int) -> int:
    """Snap slice start forward to a clean line/whitespace/punctuation boundary when nearby."""
    n = len(text)
    target = max(0, min(target, max_pos))
    if target <= 0 or target >= max_pos:
        return target
    search_ceil = min(max_pos, target + max(16, (max_pos - target) // 6))
    nl = text.find("\n", target, search_ceil)
    if nl != -1 and nl + 1 < search_ceil:
        return nl + 1
    for idx in range(target, search_ceil):
        if text[idx] in _BOUNDARY_CHARS:
            return min(max_pos, idx + 1)
    return target


def _find_anchor_positions(text: str) -> list[int]:
    """Return sorted character offsets of weak risk anchors in text."""
    positions: list[int] = []
    for term in _WEAK_RISK_ANCHORS_CJK:
        start = 0
        while True:
            idx = text.find(term, start)
            if idx == -1:
                break
            positions.append(idx)
            start = idx + len(term)
    for match in _WEAK_RISK_ANCHORS_RE.finditer(text):
        positions.append(match.start())
    positions.sort()
    return positions


def _best_middle_window_center(mid_text: str, window_chars: int) -> int:
    """Find character offset inside mid_text with maximum weak-risk-anchor density."""
    if not mid_text:
        return 0
    positions = _find_anchor_positions(mid_text)
    if not positions:
        return len(mid_text) // 2

    # Two-pointer linear sliding window over sorted anchor offsets
    best_count = 0
    best_left = 0
    best_right = 0
    left = 0
    for right, pos_r in enumerate(positions):
        while pos_r - positions[left] > window_chars:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count = count
            best_left = left
            best_right = right
    return (positions[best_left] + positions[best_right]) // 2


def _assemble_three_segments(
    text: str,
    head_chars: int,
    mid_chars: int,
    tail_chars: int,
    mid_center_abs: int,
) -> str:
    n = len(text)
    head_end = _align_end_boundary(text, min(head_chars, n), 0) if head_chars > 0 else 0
    tail_start = (
        _align_start_boundary(text, max(head_end, n - tail_chars), n)
        if tail_chars > 0
        else n
    )
    if tail_start <= head_end:
        return text[: max(1, head_chars + mid_chars + tail_chars)]

    parts: list[str] = []
    if head_end > 0:
        parts.append(text[:head_end].rstrip())

    if mid_chars > 0 and tail_start > head_end:
        half = mid_chars // 2
        raw_start = max(head_end, mid_center_abs - half)
        raw_end = min(tail_start, raw_start + mid_chars)
        raw_start = max(head_end, raw_end - mid_chars)
        m_start = _align_start_boundary(text, raw_start, raw_end) if raw_start > head_end else raw_start
        m_end = _align_end_boundary(text, raw_end, m_start) if raw_end < tail_start else raw_end
        if m_end > m_start:
            mid_slice = text[m_start:m_end].strip()
            if mid_slice:
                parts.append(mid_slice)

    if tail_start < n:
        tail_slice = text[tail_start:].lstrip()
        if tail_slice:
            parts.append(tail_slice)

    return "\n...\n".join(parts)


def _estimate_chars_per_token(text: str) -> float:
    sample = text[:512]
    if not sample:
        return 2.5
    cjk = sum(1 for ch in sample if 0x4E00 <= ord(ch) <= 0x9FFF)
    return 1.6 if (cjk / len(sample)) >= 0.20 else 2.9


def window_for_qwen(
    effective_text: str,
    encode_fn: Callable[[str], Sequence[int]],
    max_tokens: int = 1280,
) -> list[int]:
    """UTF-8-safe 3-segment evidence windowing for Qwen3Guard (skips full-doc encode on huge inputs)."""
    if not effective_text or max_tokens <= 0:
        return []

    n = len(effective_text)
    if n <= max_tokens * 4:
        full_ids = list(encode_fn(effective_text))
        if len(full_ids) <= max_tokens:
            return full_ids
        cpt = max(0.5, n / max(1, len(full_ids)))
    else:
        # Fast-path: avoid tokenizing a 16KB input just to discard 80% of it.
        cpt = _estimate_chars_per_token(effective_text)

    effective_budget_toks = max(16, max_tokens - 12)

    head_chars = max(1, int(effective_budget_toks * 0.30 * cpt))
    mid_chars = max(1, int(effective_budget_toks * 0.40 * cpt))
    tail_chars = max(1, int(effective_budget_toks * 0.30 * cpt))

    # Locate peak anchor density in the interior region
    init_head_end = min(head_chars, n)
    init_tail_start = max(init_head_end, n - tail_chars)
    if init_tail_start > init_head_end:
        rel_center = _best_middle_window_center(
            effective_text[init_head_end:init_tail_start],
            mid_chars,
        )
        mid_center_abs = init_head_end + rel_center
    else:
        mid_center_abs = n // 2

    candidate = _assemble_three_segments(
        effective_text, head_chars, mid_chars, tail_chars, mid_center_abs
    )
    ids = list(encode_fn(candidate))
    if len(ids) <= max_tokens:
        return ids

    # Shrink character budgets cleanly on Unicode string boundaries (never slicing BPE token IDs).
    for _ in range(12):
        ratio = max(0.25, min(0.92, (max_tokens - 8) / max(1, len(ids))))
        # Prioritize keeping middle evidence window while trimming head/tail slightly faster
        head_chars = int(head_chars * ratio * 0.95)
        tail_chars = int(tail_chars * ratio * 0.95)
        mid_chars = int(mid_chars * ratio)
        if head_chars + mid_chars + tail_chars <= 0:
            break
        candidate = _assemble_three_segments(
            effective_text, head_chars, mid_chars, tail_chars, mid_center_abs
        )
        ids = list(encode_fn(candidate))
        if len(ids) <= max_tokens:
            return ids

    # Final binary-search safeguard on valid Unicode character length
    lo, hi = 0, len(candidate)
    best_ids: list[int] = []
    while lo <= hi:
        mid = (lo + hi) // 2
        trial_ids = list(encode_fn(candidate[:mid]))
        if len(trial_ids) <= max_tokens:
            best_ids = trial_ids
            lo = mid + 1
        else:
            hi = mid - 1
    return best_ids
