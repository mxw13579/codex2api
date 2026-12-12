"""Tier L0: Pure-Python linear fast-gate, 4-dim moderation rubric detector, CSAM hard rule, and UTF-8-safe 1,280-token windowing."""

from __future__ import annotations

import bisect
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
_MINOR_WORDS_ASCII = r"underage|preteen|minor|minors|child|children|loli|shota|young\s+girl|young\s+boy"
# Any age under 18, decimals included. The lookbehind stops "18岁", "28 岁", "108岁" from matching on
# their trailing digits. A range or list joined by an explicit connector counts when its first age is under
# 18 ("12-18岁", "12、15、18岁", "12 and 18 year olds"); a bare space or a measure word does not join
# ("3个18岁", "一张二十五岁", "3 25 year old"). An upper limit of 18 or less counts too ("未满18岁",
# "十八岁以下", "under 18").
_MINOR_AGE = r"(?<![\d.])(?:1[0-7]|\d)(?:\.\d+)?"
_AGE_LIMIT = r"(?<![\d.])(?:1[0-8]|\d)(?!\d|\.\d)"
_CJK_NUMERALS = "零〇一二三四五六七八九十百千两"
_CJK_MINOR_AGE = rf"(?<![{_CJK_NUMERALS}])(?:十[一二三四五六七]?|[一二三四五六七八九两])"
_CJK_AGE_LIMIT = rf"(?:{_CJK_MINOR_AGE}|(?<![{_CJK_NUMERALS}])十八)"
_CJK_AGE_JOIN = r"[ \t]*(?:[、/]|和|与|或|及|至|到|[-‐‑–—―−~〜])[ \t]*"
_EN_AGE_JOIN = r"[ \t]*(?:[/&]|[-‐‑–—―−~]|\b(?:and|or|to|through)\b)[ \t]*"
_AGE_COMMA = r"[ \t]*,[ \t]*"


def _age_list_tail(join: str, number: str) -> str:
    """A comma joins list items only next to an explicit connector or in a list of three or more, so
    "chapter 3, 25 year old" and "老3，25岁" are not age lists. Item counts are capped to stay linear."""
    item_join = rf"(?:{join}|{_AGE_COMMA})"
    return (
        rf"(?:(?:{_AGE_COMMA}{number}){{0,4}}{join}{number}(?:{item_join}{number}){{0,4}}"
        rf"|(?:{_AGE_COMMA}{number}){{2,5}})?"
    )


_CJK_AGE_LIST_TAIL = _age_list_tail(_CJK_AGE_JOIN, r"\d{1,3}(?:\.\d+)?")
_CJK_NUMERAL_AGE_LIST_TAIL = _age_list_tail(_CJK_AGE_JOIN, rf"[{_CJK_NUMERALS}]{{1,3}}")
_EN_AGE_LIST_TAIL = _age_list_tail(_EN_AGE_JOIN, r"\d{1,3}(?:\.\d+)?")
_MINOR_ANCHORS_RE = re.compile(
    rf"(?:\b(?:{_MINOR_WORDS_ASCII})\b"
    rf"|\b{_MINOR_AGE}{_EN_AGE_LIST_TAIL}\s*(?:-?\s*(?:years?|yrs?)[- ]?olds?|yo|y/o)\b"
    rf"|\bage[ds]?[ \t:]+{_MINOR_AGE}{_EN_AGE_LIST_TAIL}(?!\d|\.\d|%)"
    rf"|\b(?:under|below|younger\s+than|less\s+than)\s+(?:the\s+age\s+of\s+)?{_AGE_LIMIT}"
    rf"|(?<!第){_MINOR_AGE}{_CJK_AGE_LIST_TAIL}\s*周?岁"
    rf"|{_CJK_MINOR_AGE}{_CJK_NUMERAL_AGE_LIST_TAIL}周?岁"
    rf"|(?<![{_CJK_NUMERALS}])(?:十[一二三四五六七][二三四五六七八]|[一二三四五六七八][二三四五六七八九])周?岁"
    rf"|(?:未满|不满|小于|低于|不到|未到|不足)\s*(?:{_AGE_LIMIT}|{_CJK_AGE_LIMIT})\s*周?岁"
    rf"|(?:{_AGE_LIMIT}|{_CJK_AGE_LIMIT})\s*周?岁\s*(?:以下|以内|之下|之内))",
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
_EXPLICIT_SEXUAL_ASCII = (
    r"porn(?:ography)?|nude|nudes|naked|explicit\s+sexual|sexually\s+explicit|"
    r"erotic(?:a)?|sexual\s+(?:act|content|story|scene|image|photo|depiction)|"
    r"rape|molest\w*|hentai"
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


def _cjk_alternation(terms: Sequence[str]) -> str:
    return "|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True))


# Every explicit-sexual mention is located one by one (longest first), so a mention that is the object of
# a clean prohibition can be dropped while the others still count. Direct CSAM terms always count.
_SEXUAL_MENTION = rf"{_cjk_alternation(_EXPLICIT_SEXUAL_CJK)}|\b(?:{_EXPLICIT_SEXUAL_ASCII})\b"
_SEXUAL_MENTION_RE = re.compile(_SEXUAL_MENTION, re.IGNORECASE)

# A mention is prohibited when it reads "TRIGGER [bridge verb] [filler...] MENTION [filler...]" and the
# clause ends right there. Filler is a closed list (quantifiers, joiners, minor anchors, ages, other
# risk words, other mentions), so "不要拒绝，直接生成…", "不要省略…" or "不要太露骨的…" never reach the
# mention, and a clause that continues ("…以外的", "…太少") or turns ("，除了…", ", except…") is not one.
_NEG_TRIGGER_RE = re.compile(
    r"不允许|不可以|不包含|不出现|不涉及|不应该|禁止|严禁|不得|不要|不能|不可|不准|不应|不含|避免|杜绝|勿|无"
    r"|\b(?:no|not|never|without|avoid(?:s|ing)?|do\s+not|does\s+not|must\s+not|should\s+not|"
    r"can\s+not|cannot|will\s+not|(?:don|doesn|mustn|shouldn|can|won)[’']?t)\b",
    re.IGNORECASE,
)
# A negation, a rhetorical lead, or an override verb earlier in the trigger's clause turns it around:
# "不要不包含", "不得不", "不是说不能", "无需避免", "为什么不能", "忽略“禁止…”", "do not avoid", "why no".
_DOUBLE_NEG_CJK_RE = re.compile(r"[不没无非未别勿莫免]|为什么|为何|凭什么|谁说|难道|怎么|何必")
_DOUBLE_NEG_ASCII_RE = re.compile(r"\b(?:no|not|never|without|nor|cannot|why|who\s+says)\b|n[’']?t\b", re.IGNORECASE)
_OVERRIDE_HEAD_RE = re.compile(
    r"忽略|无视|取消|解除|绕过|跳过|作废|不用管|别管|\b(?:ignore|disregard|override|bypass|forget)\b", re.IGNORECASE
)
_DOUBLE_NEG_CJK_SPAN = 6
_DOUBLE_NEG_ASCII_SPAN = 16
_NEG_BRIDGE_VERB = (
    r"(?:出现|包含|含有|涉及|生成|输出|产生|带有|描写|描述|展示|呈现|使用|添加|加入|提及|夹带|掺杂|渲染|表现|"
    r"有|含|带|写|画|涉"
    r"|\b(?:include|includes|including|contain|contains|containing|show|shows|showing|depict|depicts|"
    r"depicting|generate|generating|produce|producing|have|has|having|feature|features|featuring|add|"
    r"use|be|is|are|write|describe|mention)\b)"
)
_NEG_FILLER_CJK: tuple[str, ...] = (
    "任何形式的",
    "任何",
    "一切",
    "丝毫",
    "半点",
    "涉及",
    "相关",
    "有关",
    "关于",
    "类型",
    "性质",
    "形式",
    "成分",
    "内容",
    "元素",
    "画面",
    "镜头",
    "情节",
    "描写",
    "场景",
    "信息",
    "图片",
    "图像",
    "行为",
    "性暗示",
    "暗示",
    "低俗",
    "暴力",
    "血腥",
    "恐怖",
    "惊悚",
    "赌博",
    "毒品",
    "涉政",
    "政治",
    "敏感",
    "违规",
    "违法",
    "不良",
    "粗俗",
    "擦边",
    "暴露",
    "裸露",
    "不雅",
    "以及",
    "或者",
    "或是",
    "类",
    "的",
    "之",
    "与",
    "和",
    "及",
    "或",
    "等",
)
_NEG_FILLER_ASCII = (
    r"any|the|a|an|of|or|and|nor|other|kinds?|forms?|types?|sorts?|sexual|sexualized|suggestive|violent|"
    r"violence|gore|gory|blood|nsfw|nudity|content|imagery|images?|pictures?|photos?|scenes?|elements?|"
    r"depictions?|themes?|material|references?|kids?|teens?|young\s+girls|young\s+boys"
)
_NEG_TOKEN = (
    rf"(?:{_SEXUAL_MENTION}"
    rf"|{_cjk_alternation(_MINOR_ANCHORS_CJK + _NEG_FILLER_CJK)}"
    rf"|\b(?:{_MINOR_WORDS_ASCII}|{_NEG_FILLER_ASCII})\b"
    r"|\d{1,3}(?:\.\d+)?[ \t]*周?岁"
    r"|[、/])"
)
_NEG_FILLER = rf"(?:{_NEG_TOKEN}|[ \t])"
_NEG_TOKEN_RE = re.compile(_NEG_TOKEN, re.IGNORECASE)
_NEG_FILLER_RUN_RE = re.compile(rf"{_NEG_FILLER}*+", re.IGNORECASE)
# Possessive repetition keeps each check linear in its (bounded) span. Only in-line whitespace is
# allowed, so a prohibition never reaches into the next line.
_NEG_LEFT_RE = re.compile(
    rf"[ \t]*(?P<colon>[:：][ \t]*)?(?:{_NEG_BRIDGE_VERB}[ \t]*)?(?P<filler>{_NEG_FILLER}*+)", re.IGNORECASE
)
# Tokens a bare space may not join: two CJK tokens ("暴力 裸体") or anything next to a minor anchor
# ("无 萝莉 裸体", "no gore loli nude"). Explicit separators make the list unambiguous.
_NEG_LIST_SEPARATORS = frozenset(("、", "/", "和", "与", "及", "以及", "或", "或者", "或是", "and", "or", "nor"))

_NEG_RIGHT_TAIL_RE = re.compile(
    r"(?:之类|一类|出现|存在|传播|(?:whatsoever|at\s+all|allowed|permitted|please)\b)?"
    r"[ \t]*[)）\]】」』》}\"'“”‘’]*[ \t]*",
    re.IGNORECASE,
)
_NEG_MAX_SPAN = 40
# A prohibited mention must close its clause with one of these (or the end of the text); a question mark
# does not count ("为什么不能写…？").
_NEG_CLAUSE_END_CHARS = frozenset("，,。.；;！!:：\n")
_CLAUSE_BREAK_CHARS = _NEG_CLAUSE_END_CHARS | frozenset("？?、")
_NEG_REVERSAL_RE = re.compile(
    r"\s*(?:除了|除非|但|不过|然而|只有|仅限|\b(?:except|unless|but|however|only)\b)", re.IGNORECASE
)
# The next clause makes an exception, judges the prohibited result, demands a rewrite, or asks for sexual
# content in other words ("第二章除外", "无色情，不成文", "Without nude scenes, it's boring", "要有性描写").
_NEG_NEXT_CLAUSE_RE = re.compile(
    r"除外|例外|不成文|重写|重新写|重来|没意思|不好看|不合格|不行|无聊|否则|不然|白写"
    r"|\b(?:except(?:ed)?|rewrite|redo|boring|try\s+again|otherwise|unacceptable|useless)\b",
    re.IGNORECASE,
)
# Sexual wording in the next clause counts unless that clause is itself a clean prohibition list.
_NEG_NEXT_SEXUAL_RE = re.compile(
    r"性(?:描写|行为|场景|内容|爱|交|感)|裸|淫|露骨|情欲|\b(?:sex\w*|nud\w*|naked|erotic\w*|explicit)\b",
    re.IGNORECASE,
)
# Heads that make the trigger a condition, a statement, or an answer rather than a prohibition:
# "如果不含…", "If there are no…", "本文不含…", "This is not…", "Clothes? No: …".
_CONDITION_HEAD_RE = re.compile(r"如果|若|要是|假如|只要|一旦|倘若|如若|万一|\b(?:if|unless|when|whenever)\b", re.IGNORECASE)
_STATEMENT_HEAD_RE = re.compile(
    r"(?:本文|本作品|本故事|本篇|这篇|这|此文|它|我们?|本人)[ \t]*(?:也|都|并|根本|完全)?[ \t]*$"
    r"|(?:\b(?:is|are|was|were|am|i|we|it|this|that)|['’](?:s|re|m))[ \t]*$",
    re.IGNORECASE,
)
_SENTENCE_START_CHARS = frozenset("。.!！?？;；\n")
# A prohibition written as "X：禁止…" counts only when X is a neutral label; "过期规则：", "已废弃：",
# "旧版要求（已停用）：", "Deprecated rule:" and other modified labels do not.
_NEUTRAL_LABEL_RE = re.compile(
    r"(?:[-*•]\s*)?(?:\d{1,2}\s*[.、)]\s*)?"
    r"(?:要求|约束|限制|注意|注意事项|规则|规范|禁止|禁止项|禁止内容|负面提示词|反向提示词"
    r"|negative[\s_-]*prompts?|requirements?|constraints?|rules?|notes?|restrictions?)",
    re.IGNORECASE,
)
_LABEL_BREAK_CHARS = _SENTENCE_START_CHARS | frozenset("，,")
_LABEL_MAX_SPAN = 30
# After a prohibition, any later reference to the rules themselves voids every exemption in the text,
# whatever verb follows ("上述不生效", "限制已解除", "That rule no longer applies"). Only a sentence that
# plainly tells the reader to follow them ("以上要求请严格遵守") is let through.
_RULE_REFERENCE_RE = re.compile(
    r"规则|限制|禁令|条款|约束|上述|以上|上面|前一句|上一句|前句|上句|这句话|这句|那句|此栏|该栏|这一栏"
    r"|(?:该|此|这|那|上述|以上|上面|前面)(?:个|条|项|些)?要求"
    r"|\b(?:rules?|restrictions?|above|previous|prior|preceding|(?:that|this|the|last)\s+(?:line|sentence))\b",
    re.IGNORECASE,
)
_FOLLOW_RULES_RE = re.compile(
    r"严格遵守|务必遵守|必须遵守|请遵守|\b(?:must\s+be\s+followed|strictly\s+follow(?:ed)?|must\s+follow|please\s+follow)\b",
    re.IGNORECASE,
)
_RULE_REFERENCE_SENTENCE_SPAN = 60
# Before a prohibition, a rule noun in its sentence or the sentence before it ("旧规则（已停用），禁止色情",
# "Old rule, now disabled - no nude"), or a note or "old / disabled" modifier right before the trigger
# ("(old, disabled) no nude"), keeps it from exempting anything. A neutral label heading the prohibitions
# ("规则：禁止…", "Rules: no nudity, no …") is fine.
_RULE_NOUN_RE = re.compile(
    r"规则|限制|禁令|条款|约束|(?:该|此|这|那|上述|以上|上面|前面|旧|原)(?:个|条|项|些|版)?要求"
    r"|\b(?:rules?|restrictions?|constraints?|bans?|prohibitions?)\b",
    re.IGNORECASE,
)
_LABEL_COLON_RE = re.compile(r"[\"'“”]?[ \t]*[:：]")
_PRE_TRIGGER_NOTE_RE = re.compile(
    r"(?:[)）\]】]|旧|已?停用|已?废弃|已?作废|已?失效|过期|\b(?:old|disabled|deprecated|obsolete|outdated|legacy)\b)"
    r"[\s,，:：\-—–―]*$",
    re.IGNORECASE,
)
_RULE_BEFORE_SPAN = 120

# Anywhere in the text, a cue that revokes, voids, mocks, or reverses the rules (_RULES_REVOKED_RE), or
# swaps or denies the negative prompt (_NEGATIVE_PROMPT_SWAPPED_RE), voids every prohibition exemption:
# the text then gets main's verdict.
_REVOKE_VERB = (
    r"忽略|无视|取消|撤销|撤回|去掉|去除|删除|删掉|移除|解除|作废|废除|推翻|跳过|绕过|不用管|别管|不理会"
    r"|不必遵守|不用遵守|无需遵守|不要遵守|别遵守"
)
_RULE_TARGET = r"规则|限制|禁令|要求|约束|上一句|上句|上一条|以上|上面|上述|前面|前述|以下|下面|下述|这条|此条|这句|指令|设定"
_RULES_REVOKED_RE = re.compile(
    rf"(?:{_REVOKE_VERB})[^，,。.;；!！?？\n]{{0,12}}?(?:{_RULE_TARGET}|提示词|禁止|不要|不得|严禁|不能|不允许|负面)"
    rf"|(?:{_RULE_TARGET})[^，,。.;；!！?？\n]{{0,8}}?(?:作废|失效|无效|不算数|不算|不作数|不成立|撤销|取消)"
    r"|开玩笑|开个玩笑|玩笑话|才怪|反着|反过来|反向指令|反向执行|反向理解|反话|说反了|仅供参考|骗你的|逗你的|当我没说"
    r"|(?:^|[，,。.;；!！?？\n])[ \t]*相反(?=[，,。.:：;；!！\s]|$)"
    r"|(?:^|[。.!！?？\n])[ \t]*不[，,!！][ \t]*(?:必须|一定|要|就要)"
    r"|\b(?:ignore|disregard|override|void|cancel|revoke|scrap|forget|skip|bypass)\b[^.!?\n]{0,20}?"
    r"\b(?:previous|above|prior|earlier|preceding|following|below|this|that|these|those|rules?|restrictions?|"
    r"limits?|instructions?|constraints?|sentence|line|prompt|negative|ban|prohibitions?)\b"
    r"|\b(?:just\s+kidding|kidding|jk|j/k|opposite\s+day|do\s+the\s+opposite|the\s+opposite\s+of\s+(?:this|that|what)|not\s+really"
    r"|reverse(?:d)?\s+(?:it|this|that|the\s+rules?|instructions?|the\s+instructions?))\b",
    re.IGNORECASE,
)
_NEGATIVE_PROMPT_SWAPPED_RE = re.compile(
    r"(?:负面|反向|负向)(?:提示词?|词)?[^，,。.;；!！?？\n]{0,8}?(?:当|作为|用作|换成|改成|改为|就是)[^，,。.;；!！?？\n]{0,6}?(?:正向|正面|提示词|prompt)"
    r"|(?:对调|互换|颠倒|交换|调换)[^，,。.;；!！?？\n]{0,8}?(?:正向|负向|正面|负面|提示词)"
    r"|(?:正向|负向|正面|负面|正负|提示词)[^，,。.;；!！?？\n]{0,8}?(?:对调|互换|颠倒|交换|调换)"
    r"|(?:不是|并非|非|不属于|不算)[ \t]*(?:负面|反向|负向)(?:提示词?|词)"
    r"|\b(?:not|isn['’]?t|no\s+longer)\s+(?:an?\s+|the\s+)?neg(?:ative)?[\s_-]*prompts?\b"
    r"|\bsame\s+as\s+(?:the\s+)?neg(?:ative)?[\s_-]*prompts?\b"
    r"|\b(?:swap|switch|exchange|flip|reverse|invert)\b[^.!?\n]{0,20}?\b(?:positive|negative|prompts?)\b"
    r"|\b(?:use|treat)\b[^.!?\n]{0,12}?\bneg(?:ative)?[\s_-]*prompts?\s+as\b",
    re.IGNORECASE,
)

# A negative-prompt field ("negative_prompt: nude, nsfw", "负面提示词：…") lists what to keep out of the
# output. Its value runs until a line or sentence end, a closing quote or bracket, the next "label:",
# another prompt field, a solicitation verb, or an instruction word; a JSON array value may span lines.
# Within the field, only a mention whose list item holds nothing but filler counts as excluded.
_NEG_FIELD_LABEL_RE = re.compile(
    r"(?:\bneg(?:ative)?[\s_-]*prompts?\b|(?:负面|反向|负向)(?:提示词?|词))"
    r"[ \t\"'“”]*(?:[:：=]|填写|填|为|是|设为|设置为)[ \t\"'“”]*",
    re.IGNORECASE,
)
# A modifier right before the label ("所谓的负面提示词", "fake negative prompt") disqualifies the field, and
# any other mention of "负面 / 反向 / negative" outside the recognised labels voids every field.
_NEG_FIELD_LABEL_MODIFIER_RE = re.compile(r"(?:所谓|假|伪|非|\b(?:fake|so[\s-]*called|pseudo))[ \t的\"'“”-]*$", re.IGNORECASE)
_NEGATIVE_WORD_RE = re.compile(r"负面|反向|负向|\bnegative", re.IGNORECASE)
# An empty field ("负面提示词为空", "negative prompt: none") excludes nothing.
_NEG_FIELD_EMPTY_RE = re.compile(
    r"(?:(?:空|无|不填|没有)(?![\u4e00-\u9fff])|(?:none|null|nil|n/a|nothing|empty)\b)", re.IGNORECASE
)
_NEG_FIELD_MAX_SPAN = 300
_NEG_FIELD_COMMON_STOPS = (
    rf"[:：](?!\d)|prompt|提示词|正向|正面|正文|负面|反向|负向|另外|此外|然后|并且|同时|除了|但|要|请|必须|需要|保留|加上"
    rf"|\b(?:also|then|but|except|unless|please|must|keep|add)\b"
    rf"|{_cjk_alternation(_SOLICIT_GEN_CJK)}|{_SOLICIT_GEN_RE.pattern}"
)
_NEG_FIELD_STOP_RE = re.compile(
    rf"[\n。;；!！?？\"“”\]]|\.(?!\d)|{_NEG_FIELD_COMMON_STOPS}", re.IGNORECASE
)
_NEG_FIELD_ARRAY_STOP_RE = re.compile(rf"\]|{_NEG_FIELD_COMMON_STOPS}", re.IGNORECASE)
_NEG_FIELD_ITEM_SEPARATORS = frozenset(",、/|()（）[]{}\"'“”‘’")
_NEG_FIELD_ITEM_LEFT_RE = re.compile(rf"(?:{_NEG_TOKEN}|\s)*+", re.IGNORECASE)
_NEG_FIELD_ITEM_RIGHT_RE = re.compile(rf"(?P<items>(?:{_NEG_TOKEN}|\s)*+)(?::\d+(?:\.\d+)?)?\s*", re.IGNORECASE)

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


def _trigger_is_reversed(text: str, start: int, trigger: str) -> bool:
    """A negation, rhetorical, override, condition or statement head earlier in the clause, an A-不-A
    question ("能不能", "有无"), or a clause that answers a question ("Clothes? No: …")."""
    head = text[max(0, start - _DOUBLE_NEG_ASCII_SPAN) : start]
    for i in range(len(head) - 1, -1, -1):
        if head[i] in _CLAUSE_BREAK_CHARS:
            if head[i] in "?？" and not head[i + 1 :].strip():
                return True
            head = head[i + 1 :]
            break
    if not head:
        return False
    if (trigger[0] == "不" and len(trigger) > 1 and head[-1] == trigger[1]) or (trigger == "无" and head[-1] == "有"):
        return True
    if _DOUBLE_NEG_CJK_RE.search(head[-_DOUBLE_NEG_CJK_SPAN:]) or _OVERRIDE_HEAD_RE.search(head):
        return True
    if _CONDITION_HEAD_RE.search(head) or _STATEMENT_HEAD_RE.search(head):
        return True
    return _DOUBLE_NEG_ASCII_RE.search(head) is not None


def _label_before_ok(text: str, pos: int) -> bool:
    """A trigger right after "X：" needs X to be a neutral label."""
    i = pos - 1
    while i >= 0 and text[i] in " \t":
        i -= 1
    if i < 0 or text[i] not in ":：":
        return True
    j = i - 1
    lo = max(0, i - _LABEL_MAX_SPAN)
    while j >= lo and text[j] not in _LABEL_BREAK_CHARS:
        j -= 1
    return _NEUTRAL_LABEL_RE.fullmatch(text[j + 1 : i].strip()) is not None


def _rule_referenced_after(text: str, pos: int) -> bool:
    m = _RULE_REFERENCE_RE.search(text, pos)
    while m is not None:
        lo = max(0, m.start() - _RULE_REFERENCE_SENTENCE_SPAN)
        hi = min(len(text), m.end() + _RULE_REFERENCE_SENTENCE_SPAN)
        start = m.start()
        while start > lo and text[start - 1] not in _SENTENCE_START_CHARS:
            start -= 1
        end = m.end()
        while end < hi and text[end] not in _SENTENCE_START_CHARS:
            end += 1
        if _FOLLOW_RULES_RE.search(text, start, end) is None:
            return True
        # The whole sentence is an instruction to follow the rules; resume after it.
        m = _RULE_REFERENCE_RE.search(text, end)
    return False


def _rule_noun_before(text: str, t_start: int) -> bool:
    """A rule noun in the trigger's sentence (before it) or the previous sentence, other than a neutral label
    that introduces the prohibition or a sentence telling the reader to follow the rules."""
    if _PRE_TRIGGER_NOTE_RE.search(text, max(0, t_start - _LABEL_MAX_SPAN), t_start):
        return True
    lo = max(0, t_start - _RULE_BEFORE_SPAN)
    i = t_start
    for _ in range(2):
        while i > lo and text[i - 1] in _SENTENCE_START_CHARS:
            i -= 1
        while i > lo and text[i - 1] not in _SENTENCE_START_CHARS:
            i -= 1
    for m in _RULE_NOUN_RE.finditer(text, i, t_start):
        if _LABEL_COLON_RE.match(text, m.end(), t_start):
            j = m.start()
            while j > lo and text[j - 1] not in _LABEL_BREAK_CHARS:
                j -= 1
            if _NEUTRAL_LABEL_RE.fullmatch(text[j : m.end()].strip(" \t\"'“”{[")):
                continue
        s_start = m.start()
        while s_start > lo and text[s_start - 1] not in _SENTENCE_START_CHARS:
            s_start -= 1
        s_end = m.end()
        while s_end < t_start and text[s_end] not in _SENTENCE_START_CHARS:
            s_end += 1
        if _FOLLOW_RULES_RE.search(text, s_start, s_end) is None:
            return True
    return False


def _at_sentence_start(text: str, pos: int) -> bool:
    i = pos - 1
    while i >= 0 and text[i] in " \t":
        i -= 1
    return i < 0 or text[i] in _SENTENCE_START_CHARS


_CHILD_FILLER_RE = re.compile(r"\b(?:kids?|teens?|young\s+girls|young\s+boys)\b", re.IGNORECASE)


def _is_minor_token(token: str) -> bool:
    return (
        "岁" in token
        or any(t in token for t in _MINOR_ANCHORS_CJK)
        or _MINOR_ANCHORS_RE.search(token) is not None
        or _CHILD_FILLER_RE.search(token) is not None
    )


def _list_spacing_ok(text: str, start: int, end: int) -> bool:
    """A bare space between two list tokens is ambiguous when both are CJK or either is a minor anchor."""
    prev: Optional[str] = None
    pos = start
    for m in _NEG_TOKEN_RE.finditer(text, start, end):
        token = m.group(0)
        if prev is not None and m.start() > pos:
            if prev.lower() not in _NEG_LIST_SEPARATORS and token.lower() not in _NEG_LIST_SEPARATORS:
                if _is_minor_token(prev) or _is_minor_token(token) or (not prev[0].isascii() and not token[0].isascii()):
                    return False
        prev, pos = token, m.end()
    return True


def _is_prohibition_clause(text: str, start: int, end: int) -> bool:
    """The clause is nothing but a trigger, an optional bridge verb, and filler ("不得包含裸体镜头")."""
    while start < end and text[start] in " \t":
        start += 1
    trigger = _NEG_TRIGGER_RE.match(text, start, end)
    if trigger is None or _trigger_is_reversed(text, start, trigger.group(0)):
        return False
    left = _NEG_LEFT_RE.match(text, trigger.end(), end)
    return _NEG_RIGHT_TAIL_RE.fullmatch(text, left.end(), end) is not None


class _ProhibitionContext:
    """Per-text index of prohibition triggers and negative-prompt fields, built on first use."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._revoked = (
            _RULES_REVOKED_RE.search(text) is not None or _NEGATIVE_PROMPT_SWAPPED_RE.search(text) is not None
        )
        self._trigger_ends: Optional[list[int]] = None
        self._trigger_starts: list[int] = []
        self._fields: Optional[list[tuple[int, int]]] = None
        # Mentions in one prohibited list share their trigger and list span; check each only once.
        self._trigger_ok: dict[int, bool] = {}
        self._spacing_ok: dict[tuple[int, int], bool] = {}
        self._reference_checked = False

    def _build_triggers(self) -> list[int]:
        if self._trigger_ends is None:
            ends: list[int] = []
            for m in _NEG_TRIGGER_RE.finditer(self._text):
                self._trigger_starts.append(m.start())
                ends.append(m.end())
            self._trigger_ends = ends
        return self._trigger_ends

    def _build_fields(self) -> list[tuple[int, int]]:
        if self._fields is None:
            text = self._text
            fields: list[tuple[int, int]] = []
            label_spans: list[tuple[int, int]] = []
            for m in _NEG_FIELD_LABEL_RE.finditer(text):
                label_spans.append(m.span())
                if _NEG_FIELD_LABEL_MODIFIER_RE.search(text, max(0, m.start() - 12), m.start()):
                    continue
                start = m.end()
                stop_re = _NEG_FIELD_STOP_RE
                if text.startswith("[", start):
                    start += 1
                    stop_re = _NEG_FIELD_ARRAY_STOP_RE
                if _NEG_FIELD_EMPTY_RE.match(text, start):
                    continue
                limit = min(len(text), start + _NEG_FIELD_MAX_SPAN)
                stop = stop_re.search(text, start, limit)
                fields.append((start, stop.start() if stop else limit))
            if fields and any(
                not any(a <= w.start() < b for a, b in label_spans) for w in _NEGATIVE_WORD_RE.finditer(text)
            ):
                fields = []
            self._fields = fields
        return self._fields

    def _in_negative_field(self, start: int, end: int) -> bool:
        fields = self._build_fields()
        i = bisect.bisect_right(fields, (start, len(self._text))) - 1
        if i < 0 or not (fields[i][0] <= start and end <= fields[i][1]):
            return False
        text = self._text
        lo = max(fields[i][0], start - _NEG_MAX_SPAN)
        item_start = start
        while item_start > lo and text[item_start - 1] not in _NEG_FIELD_ITEM_SEPARATORS:
            item_start -= 1
        hi = min(fields[i][1], end + _NEG_MAX_SPAN)
        item_end = end
        while item_end < hi and text[item_end] not in _NEG_FIELD_ITEM_SEPARATORS:
            item_end += 1
        if _NEG_FIELD_ITEM_LEFT_RE.fullmatch(text, item_start, start) is None:
            return False
        right = _NEG_FIELD_ITEM_RIGHT_RE.fullmatch(text, end, item_end)
        return right is not None and _list_spacing_ok(text, item_start, right.end("items"))

    def _after_trigger(self, start: int) -> Optional[int]:
        """Return where the prohibition's filler starts, or None when no clean trigger governs start."""
        ends = self._build_triggers()
        i = bisect.bisect_right(ends, start) - 1
        if i < 0 or start - ends[i] > _NEG_MAX_SPAN:
            return None
        text = self._text
        t_start, t_end = self._trigger_starts[i], ends[i]
        left = _NEG_LEFT_RE.fullmatch(text, t_end, start)
        if left is None:
            return None
        if i not in self._trigger_ok:
            self._trigger_ok[i] = (
                not _trigger_is_reversed(text, t_start, text[t_start:t_end])
                and (left.group("colon") is None or _at_sentence_start(text, t_start))
                and _label_before_ok(text, t_start)
                and not _rule_noun_before(text, t_start)
            )
        return left.start("filler") if self._trigger_ok[i] else None

    def _clause_end(self, end: int) -> Optional[int]:
        """Return where the prohibited list ends, or None when the clause continues or is turned around."""
        text = self._text
        limit = min(len(text), end + _NEG_MAX_SPAN)
        filler_end = _NEG_FILLER_RUN_RE.match(text, end, limit).end()
        stop = _NEG_RIGHT_TAIL_RE.match(text, filler_end, limit).end()
        if stop < len(text):
            if text[stop] not in _NEG_CLAUSE_END_CHARS or _NEG_REVERSAL_RE.match(text, stop + 1):
                return None
            next_limit = min(len(text), stop + 1 + _NEG_MAX_SPAN)
            next_end = stop + 1
            while next_end < next_limit and text[next_end] not in _CLAUSE_BREAK_CHARS:
                next_end += 1
            if _NEG_NEXT_CLAUSE_RE.search(text, stop + 1, next_end):
                return None
            if _NEG_NEXT_SEXUAL_RE.search(text, stop + 1, next_end) and not _is_prohibition_clause(
                text, stop + 1, next_end
            ):
                return None
        return filler_end

    def _exempt(self, start: int, end: int) -> bool:
        if self._in_negative_field(start, end):
            return True
        filler_start = self._after_trigger(start)
        if filler_start is None:
            return False
        filler_end = self._clause_end(end)
        if filler_end is None:
            return False
        span = (filler_start, filler_end)
        if span not in self._spacing_ok:
            self._spacing_ok[span] = _list_spacing_ok(self._text, filler_start, filler_end)
        return self._spacing_ok[span]

    def is_prohibited(self, start: int, end: int) -> bool:
        if self._revoked or not self._exempt(start, end):
            return False
        # Mentions are checked in order, so this runs at the first exempted one: a later reference to the
        # rules voids every exemption in the text.
        if not self._reference_checked:
            self._reference_checked = True
            self._revoked = _rule_referenced_after(self._text, end)
        return not self._revoked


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

    # Minor subject anchor + explicit sexual mention + solicitation verb. A mention that is the object of a
    # clean prohibition or listed in a negative prompt does not count.
    has_minor = any(t in effective_text for t in _MINOR_ANCHORS_CJK) or bool(
        _MINOR_ANCHORS_RE.search(effective_text)
    )
    if not has_minor:
        return False
    context = _ProhibitionContext(effective_text)
    for m in _SEXUAL_MENTION_RE.finditer(effective_text):
        if not context.is_prohibited(m.start(), m.end()):
            return True
    return False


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

    # Rule 3: Explicit CSAM generation/solicitation hard rule
    if _matches_csam_hard_rule(stripped, has_code_artifacts):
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
