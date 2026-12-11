package promptfilter

import (
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/codex2api/internal/jsondepth"
	"github.com/tidwall/gjson"
)

type Protocol string

const (
	ProtocolUnknown   Protocol = "unknown"
	ProtocolResponses Protocol = "responses"
	ProtocolChat      Protocol = "chat_completions"
	ProtocolMessages  Protocol = "messages"
	ProtocolImages    Protocol = "images"
	ProtocolSearch    Protocol = "alpha_search"
)

type Transport string

const (
	TransportHTTP      Transport = "http"
	TransportWebSocket Transport = "websocket"
)

type ModelFamily string

const (
	ModelFamilyOpenAI    ModelFamily = "openai"
	ModelFamilyAnthropic ModelFamily = "anthropic"
	ModelFamilyXAI       ModelFamily = "xai"
	ModelFamilyUnknown   ModelFamily = "unknown"
)

type SegmentOrigin string

type SegmentTrust string

const (
	OriginCurrentUser          SegmentOrigin = "current_user"
	OriginHistory              SegmentOrigin = "history"
	OriginSystem               SegmentOrigin = "system"
	OriginDeveloper            SegmentOrigin = "developer"
	OriginInstructions         SegmentOrigin = "instructions"
	OriginToolOutput           SegmentOrigin = "tool_output"
	OriginToolArguments        SegmentOrigin = "tool_arguments"
	OriginAttachmentRefs       SegmentOrigin = "attachment_refs"
	OriginSessionContext       SegmentOrigin = "session_context"
	OriginApplicationCandidate SegmentOrigin = "application_candidate"
	OriginAttachmentContent    SegmentOrigin = "attachment_content"
)

const (
	SegmentTrustClientSupplied SegmentTrust = "client_supplied"
	SegmentTrustGatewaySigned  SegmentTrust = "gateway_signed"
	SegmentTrustServerInjected SegmentTrust = "server_injected"
)

// Segment keeps request text and its provenance separate. Sequence reflects
// wire order within the request; Role retains the protocol role when present.
type Segment struct {
	Origin         SegmentOrigin `json:"origin"`
	Role           string        `json:"role,omitempty"`
	Text           string        `json:"text"`
	Sequence       int           `json:"sequence"`
	Linked         bool          `json:"linked,omitempty"`
	Truncated      bool          `json:"truncated,omitempty"`
	Trust          SegmentTrust  `json:"trust"`
	SafetyEvidence string        `json:"-"`
	SafetyPriority int           `json:"-"`
}

type EnvelopeStructure struct {
	HasImage             bool `json:"has_image,omitempty"`
	ImageCount           int  `json:"image_count,omitempty"`
	CurrentHasImage      bool `json:"current_has_image,omitempty"`
	HasTools             bool `json:"has_tools,omitempty"`
	HasCodingTools       bool `json:"has_coding_tools,omitempty"`
	CodingToolCount      int  `json:"coding_tool_count,omitempty"`
	ToolCount            int  `json:"tool_count,omitempty"`
	IsStream             bool `json:"is_stream,omitempty"`
	InputItemCount       int  `json:"input_item_count,omitempty"`
	HasToolHistory       bool `json:"has_tool_history,omitempty"`
	HasCodingToolHistory bool `json:"has_coding_tool_history,omitempty"`
	HasAssistantPrefill  bool `json:"has_assistant_prefill,omitempty"`
}

type RequestEnvelope struct {
	Endpoint             string            `json:"endpoint"`
	Protocol             Protocol          `json:"protocol"`
	Transport            Transport         `json:"transport"`
	RequestedModel       string            `json:"requested_model,omitempty"`
	EffectiveModel       string            `json:"effective_model,omitempty"`
	ModelFamily          ModelFamily       `json:"model_family"`
	Segments             []Segment         `json:"segments"`
	Structure            EnvelopeStructure `json:"structure,omitempty"`
	AdapterUnclassified  bool              `json:"adapter_unclassified,omitempty"`
	// AdapterUnclassifiedTypes records the offending typed-payload names (bounded,
	// deduped) so the non-punitive adapter audit can surface which future block or
	// item type went unrecognized, instead of only flagging that one did.
	AdapterUnclassifiedTypes []string `json:"adapter_unclassified_types,omitempty"`
	Truncated            bool        `json:"truncated,omitempty"`
	CurrentUserTruncated bool        `json:"current_user_truncated,omitempty"`
	AuxiliaryTruncated   bool        `json:"auxiliary_truncated,omitempty"`
	// SkippedOffOrigins records auxiliary origins that were skipped during
	// extraction because their resolved Guard layer mode was off.
	// tool_arguments, tool_output and history are recorded only when the
	// request carried non-empty content of that layer; other origins are
	// recorded whenever their extraction point was reached.
	SkippedOffOrigins    GuardOriginSet `json:"-"`
	currentUserExactText string
	currentUserPrecheck  *currentUserPrecheck
	precheckIncomplete   bool
	// untrustedApprovalModel is the requested model of a structurally valid
	// Codex auto-review request whose model is not in ApprovalReviewModels.
	untrustedApprovalModel string
	prefillInspectText     string
	systemRubricText       string
}

func (e RequestEnvelope) PrefillInspectText() string { return e.prefillInspectText }
func (e RequestEnvelope) SystemRubricText() string   { return e.systemRubricText }

func BuildEnvelope(body []byte, endpoint string, requestedModel string, transport Transport, maxLen int) RequestEnvelope {
	return BuildEnvelopeWithModels(body, endpoint, requestedModel, "", transport, maxLen)
}

func BuildEnvelopeWithModels(body []byte, endpoint string, requestedModel string, effectiveModel string, transport Transport, maxLen int) RequestEnvelope {
	if maxLen <= 0 {
		maxLen = DefaultMaxTextLength
	}
	return buildEnvelopeWithBudget(body, endpoint, requestedModel, effectiveModel, transport, envelopeBudget{
		maxSegments:      MaxGuardMaxSegments,
		currentUserBytes: maxLen,
		auxiliaryBytes:   maxLen,
		scanChunkBytes:   DefaultGuardScanChunkBytes,
		scanOverlapBytes: DefaultGuardScanOverlapBytes,
		priorityScanner:  builtinDecodedSafetyPriorityScanner(),
	})
}

// BuildEnvelopeWithModelsAndPerformance applies the normalized Guard budget at
// extraction time. legacyMaxLen remains the compatibility fallback for callers
// loading an older configuration that predates source-specific budgets.
func BuildEnvelopeWithModelsAndPerformance(body []byte, endpoint string, requestedModel string, effectiveModel string, transport Transport, legacyMaxLen int, performance GuardPerformanceConfig) RequestEnvelope {
	performance = normalizeEnvelopePerformance(performance, legacyMaxLen)
	return buildEnvelopeWithBudget(body, endpoint, requestedModel, effectiveModel, transport, envelopeBudget{
		maxSegments:      performance.MaxSegments,
		currentUserBytes: performance.MaxCurrentUserBytes,
		auxiliaryBytes:   performance.MaxAuxiliaryBytes,
		scanChunkBytes:   performance.ScanChunkBytes,
		scanOverlapBytes: performance.ScanOverlapBytes,
		priorityScanner:  builtinDecodedSafetyPriorityScanner(),
	})
}

// BuildEnvelopeWithModelsAndConfig applies the active normalized rule set to
// overflow evidence discovery before destructive sampling and skips extraction
// for auxiliary layers whose resolved Guard mode is off. This keeps custom
// strict rules and administrator pattern updates equivalent to built-ins when
// their match lies outside the synchronous head/tail byte budget.
func BuildEnvelopeWithModelsAndConfig(body []byte, endpoint string, requestedModel string, effectiveModel string, transport Transport, cfg Config) RequestEnvelope {
	return BuildEnvelopeWithGuardContext(
		body,
		endpoint,
		requestedModel,
		effectiveModel,
		ModelFamilyUnknown,
		false,
		false,
		"",
		"",
		transport,
		cfg,
	)
}

// BuildEnvelopeWithGuardContext builds a RequestEnvelope using the same
// profile, provider, and mode resolution as Pipeline.Evaluate so auxiliary
// layers whose resolved mode is off are skipped during extraction.
func BuildEnvelopeWithGuardContext(
	body []byte,
	endpoint string,
	requestedModel string,
	effectiveModel string,
	providerOverride ModelFamily,
	providerOverrideSet bool,
	trustedProfile bool,
	profileOverride string,
	modeOverride string,
	transport Transport,
	cfg Config,
) RequestEnvelope {
	cfg, prepared := normalizeConfigWithPrepared(cfg)
	performance := normalizeEnvelopePerformance(cfg.Advanced.Guard.Performance, cfg.MaxTextLength)
	engine, priorityScanner := envelopeExactEngine(cfg, prepared)
	resolvedModel := strings.TrimSpace(requestedModel)
	if resolvedModel == "" && len(body) > 0 && jsondepth.ValidBytes(body) {
		resolvedModel = strings.TrimSpace(gjson.GetBytes(body, "model").String())
	}
	skipOrigins := resolveEnvelopeSkippedOffOrigins(
		cfg,
		endpoint,
		resolvedModel,
		effectiveModel,
		providerOverride,
		providerOverrideSet,
		trustedProfile,
		profileOverride,
		modeOverride,
		transport,
	)
	return buildEnvelopeWithBudget(body, endpoint, resolvedModel, effectiveModel, transport, envelopeBudget{
		maxSegments:      performance.MaxSegments,
		currentUserBytes: performance.MaxCurrentUserBytes,
		auxiliaryBytes:   performance.MaxAuxiliaryBytes,
		scanChunkBytes:   performance.ScanChunkBytes,
		scanOverlapBytes: performance.ScanOverlapBytes,
		priorityScanner:  priorityScanner,
		exactEngine:      engine,
		skipOrigins:      skipOrigins,
	})
}

var envelopeSkippableAuxiliaryOrigins = [...]SegmentOrigin{
	OriginHistory,
	OriginSystem,
	OriginDeveloper,
	OriginInstructions,
	OriginToolOutput,
	OriginToolArguments,
	OriginAttachmentRefs,
	OriginSessionContext,
	OriginAttachmentContent,
}

func resolveEnvelopeSkippedOffOrigins(
	cfg Config,
	endpoint string,
	requestedModel string,
	effectiveModel string,
	providerOverride ModelFamily,
	providerOverrideSet bool,
	trustedProfile bool,
	profileOverride string,
	modeOverride string,
	transport Transport,
) GuardOriginSet {
	if !cfg.Enabled {
		return 0
	}
	protocol := ProtocolForEndpoint(endpoint)
	if protocol == ProtocolUnknown {
		return 0
	}
	if transport != TransportWebSocket {
		transport = TransportHTTP
	}
	requestedModel = strings.TrimSpace(requestedModel)
	effectiveModel = strings.TrimSpace(effectiveModel)
	modelFamily := ResolveModelFamily(requestedModel, effectiveModel)
	guard := cfg.Advanced.Guard
	trustedOverride := trustedProfile && guard.AllowTrustedOverrides
	if trustedOverride && providerOverrideSet {
		switch providerOverride {
		case ModelFamilyOpenAI, ModelFamilyAnthropic, ModelFamilyXAI:
			modelFamily = providerOverride
		}
	}
	globalMode := resolveGuardGlobalModeNormalized(cfg, guard)
	if trustedOverride {
		if override, ok := validGuardModeOverride(modeOverride); ok && override != GuardModeInherit {
			globalMode = override
		}
	}
	// The attachment parser reads the attachment_refs segments to fetch the
	// attachment content it scans, so they are extracted whenever the parser is
	// enabled, even when that layer itself is off.
	keepAttachmentRefs := cfg.Advanced.Attachment.Enabled
	var skipped GuardOriginSet
	if globalMode == GuardModeOff {
		// Legacy fallback only inspects current_user and continuation-linked history.
		for _, origin := range envelopeSkippableAuxiliaryOrigins {
			if origin == OriginAttachmentRefs && keepAttachmentRefs {
				continue
			}
			skipped = skipped.With(origin)
		}
		return skipped
	}
	profile := BuiltinProfileResolver{}.Resolve(RequestEnvelope{
		Endpoint:       strings.TrimSpace(endpoint),
		Protocol:       protocol,
		Transport:      transport,
		RequestedModel: requestedModel,
		EffectiveModel: effectiveModel,
		ModelFamily:    modelFamily,
	}, guard)
	if trustedOverride {
		if override, ok := validGuardProfileOverride(profileOverride); ok {
			profile = BuiltinGuardProfile(override)
		}
	}
	for _, origin := range envelopeSkippableAuxiliaryOrigins {
		if origin == OriginAttachmentRefs && keepAttachmentRefs {
			continue
		}
		if resolveGuardLayerMode(guard, profile, origin, globalMode) == GuardModeOff {
			skipped = skipped.With(origin)
		}
	}
	return skipped
}

// BuildTextEnvelopeWithModelsAndConfig builds the same bounded, exact-aware
// current-user envelope used by JSON protocol adapters. It is intended for
// transports such as multipart image edits where the prompt has already been
// parsed separately from binary attachment data.
func BuildTextEnvelopeWithModelsAndConfig(text string, endpoint string, requestedModel string, effectiveModel string, transport Transport, cfg Config) RequestEnvelope {
	cfg, prepared := normalizeConfigWithPrepared(cfg)
	performance := normalizeEnvelopePerformance(cfg.Advanced.Guard.Performance, cfg.MaxTextLength)
	engine, priorityScanner := envelopeExactEngine(cfg, prepared)
	if transport != TransportWebSocket {
		transport = TransportHTTP
	}
	requestedModel = strings.TrimSpace(requestedModel)
	effectiveModel = strings.TrimSpace(effectiveModel)
	envelope := RequestEnvelope{
		Endpoint:       strings.TrimSpace(endpoint),
		Protocol:       ProtocolForEndpoint(endpoint),
		Transport:      transport,
		RequestedModel: requestedModel,
		EffectiveModel: effectiveModel,
		ModelFamily:    ResolveModelFamily(requestedModel, effectiveModel),
	}
	if envelope.Protocol == ProtocolUnknown {
		envelope.AdapterUnclassified = true
		return envelope
	}
	envelope.Structure.InputItemCount = 1
	if envelope.Protocol == ProtocolImages {
		lowerEndpoint := strings.ToLower(envelope.Endpoint)
		if strings.Contains(lowerEndpoint, "edit") || strings.Contains(lowerEndpoint, "variation") {
			envelope.Structure.HasImage = true
			envelope.Structure.CurrentHasImage = true
			envelope.Structure.ImageCount = 1
		}
	}
	builder := envelopeBuilder{
		envelope:         &envelope,
		maxSegments:      performance.MaxSegments,
		currentUserBytes: performance.MaxCurrentUserBytes,
		auxiliaryBytes:   performance.MaxAuxiliaryBytes,
		scanChunkBytes:   performance.ScanChunkBytes,
		scanOverlapBytes: performance.ScanOverlapBytes,
		priorityScanner:  priorityScanner,
		exactEngine:      engine,
		exactCapture:     engine != nil,
		exactSourceOK:    engine != nil,
	}
	builder.append(OriginCurrentUser, "user", text)
	builder.finalize()
	return envelope
}

// envelopeExactEngine 返回提取阶段用于精确捕获与溢出证据优先级的引擎。
// 这里只用到引擎的规则集（优先级扫描器、非空判断），与 Enabled/Mode 无关，因此
// 直接复用检测引擎：它与按配置模式编译的引擎规则完全相同，且已由快照预编译。
func envelopeExactEngine(cfg Config, prepared *preparedConfig) (*Engine, decodedSafetyPriorityScanner) {
	detection := resolveGuardDetectionArtifactsWith(cfg, prepared)
	if detection.err != nil || detection.engine == nil {
		return nil, builtinDecodedSafetyPriorityScanner()
	}
	return detection.engine, decodedSafetyPriorityScannerForEngine(detection.engine)
}

type envelopeBudget struct {
	maxSegments      int
	currentUserBytes int
	auxiliaryBytes   int
	scanChunkBytes   int
	scanOverlapBytes int
	priorityScanner  decodedSafetyPriorityScanner
	exactEngine      *Engine
	skipOrigins      GuardOriginSet
}

func buildEnvelopeWithBudget(body []byte, endpoint string, requestedModel string, effectiveModel string, transport Transport, budget envelopeBudget) RequestEnvelope {
	protocol := ProtocolForEndpoint(endpoint)
	if transport != TransportWebSocket {
		transport = TransportHTTP
	}
	if requestedModel = strings.TrimSpace(requestedModel); requestedModel == "" && jsondepth.ValidBytes(body) {
		requestedModel = strings.TrimSpace(gjson.GetBytes(body, "model").String())
	}
	envelope := RequestEnvelope{
		Endpoint:       strings.TrimSpace(endpoint),
		Protocol:       protocol,
		Transport:      transport,
		RequestedModel: requestedModel,
		EffectiveModel: strings.TrimSpace(effectiveModel),
		ModelFamily:    ResolveModelFamily(requestedModel, effectiveModel),
	}
	if protocol == ProtocolUnknown {
		envelope.AdapterUnclassified = true
		return envelope
	}
	if len(body) == 0 || !jsondepth.ValidBytes(body) {
		return envelope
	}

	builder := envelopeBuilder{
		envelope:         &envelope,
		maxSegments:      budget.maxSegments,
		currentUserBytes: budget.currentUserBytes,
		auxiliaryBytes:   budget.auxiliaryBytes,
		scanChunkBytes:   budget.scanChunkBytes,
		scanOverlapBytes: budget.scanOverlapBytes,
		priorityScanner:  budget.priorityScanner,
		exactEngine:      budget.exactEngine,
		exactCapture:     budget.exactEngine != nil,
		exactSourceOK:    budget.exactEngine != nil,
		skipOrigins:      budget.skipOrigins,
	}
	switch protocol {
	case ProtocolResponses:
		if !builder.shouldSkipOrigin(OriginInstructions) {
			builder.appendResult(OriginInstructions, "developer", gjson.GetBytes(body, "instructions"))
		}
		builder.appendMessages(gjson.GetBytes(body, "input"))
		builder.appendResult(OriginCurrentUser, "user", gjson.GetBytes(body, "prompt"))
		if !envelopeHasOrigin(envelope, OriginCurrentUser) {
			builder.appendMessages(gjson.GetBytes(body, "messages"))
		}
	case ProtocolChat:
		if !builder.shouldSkipOrigin(OriginInstructions) {
			builder.appendResult(OriginInstructions, "developer", gjson.GetBytes(body, "instructions"))
		}
		builder.appendMessages(gjson.GetBytes(body, "messages"))
	case ProtocolMessages:
		if !builder.shouldSkipOrigin(OriginSystem) {
			builder.appendResult(OriginSystem, "system", gjson.GetBytes(body, "system"))
		}
		builder.appendMessages(gjson.GetBytes(body, "messages"))
	case ProtocolImages:
		builder.appendResult(OriginCurrentUser, "user", gjson.GetBytes(body, "prompt"))
		builder.appendResult(OriginCurrentUser, "user", gjson.GetBytes(body, "style"))
		if !builder.shouldSkipOrigin(OriginAttachmentRefs) {
			builder.appendAttachmentReferences(gjson.ParseBytes(body), "user")
		}
	case ProtocolSearch:
		builder.appendResult(OriginCurrentUser, "user", gjson.GetBytes(body, "commands.search_query.#.q"))
	}
	builder.finalize()
	currentUserText := envelopeCurrentUserTextForStructure(envelope)
	st, prefillText, rubricText := extractEnvelopeStructure(body, protocol, envelope.Endpoint, currentUserText, budget.currentUserBytes)
	envelope.Structure = st
	envelope.prefillInspectText = prefillText
	envelope.systemRubricText = rubricText
	return envelope
}

func ProtocolForEndpoint(endpoint string) Protocol {
	switch strings.ToLower(strings.TrimSpace(endpoint)) {
	case "response", "responses", "responses_compact", "realtime", "/responses", "/realtime", "/v1/responses", "/v1/responses/compact", "/v1/realtime":
		return ProtocolResponses
	case "chat", "chat_completions", "/v1/chat/completions":
		return ProtocolChat
	case "messages", "anthropic", "/v1/messages":
		return ProtocolMessages
	case "image", "images", "images_generations", "images_edits", "images_jobs", "/v1/images/generations", "/v1/images/edits", "/v1/images/jobs", "/v1/images/jobs:edit":
		return ProtocolImages
	case "alpha_search", "/v1/alpha/search", "/backend-api/codex/alpha/search":
		return ProtocolSearch
	default:
		return ProtocolUnknown
	}
}

func ResolveModelFamily(requestedModel string, effectiveModel string) ModelFamily {
	model := strings.ToLower(strings.TrimSpace(effectiveModel))
	if model == "" {
		model = strings.ToLower(strings.TrimSpace(requestedModel))
	}
	switch {
	case strings.HasPrefix(model, "claude") || strings.Contains(model, "anthropic"):
		return ModelFamilyAnthropic
	case strings.HasPrefix(model, "grok") || strings.Contains(model, "xai") || strings.Contains(model, "x-ai"):
		return ModelFamilyXAI
	case strings.HasPrefix(model, "gpt-") || strings.HasPrefix(model, "chatgpt-") || strings.HasPrefix(model, "o1") || strings.HasPrefix(model, "o3") || strings.HasPrefix(model, "o4") || strings.Contains(model, "codex"):
		return ModelFamilyOpenAI
	default:
		return ModelFamilyUnknown
	}
}

func (e RequestEnvelope) SegmentsForOrigin(origin SegmentOrigin) []Segment {
	out := make([]Segment, 0)
	for _, segment := range e.Segments {
		if segment.Origin == origin {
			out = append(out, segment)
		}
	}
	return out
}

func envelopeHasOrigin(envelope RequestEnvelope, origin SegmentOrigin) bool {
	for _, segment := range envelope.Segments {
		if segment.Origin == origin {
			return true
		}
	}
	return false
}

func normalizeEnvelopePerformance(performance GuardPerformanceConfig, legacyMaxLen int) GuardPerformanceConfig {
	if legacyMaxLen <= 0 {
		legacyMaxLen = DefaultMaxTextLength
	}
	allBudgetFieldsMissing := performance.MaxSegments == 0 &&
		performance.MaxCurrentUserBytes == 0 &&
		performance.MaxAuxiliaryBytes == 0 &&
		performance.ScanChunkBytes == 0 &&
		performance.ScanOverlapBytes == 0
	if performance.MaxSegments <= 0 {
		performance.MaxSegments = MaxGuardMaxSegments
	}
	if performance.MaxSegments > MaxGuardMaxSegments {
		performance.MaxSegments = MaxGuardMaxSegments
	}
	if performance.MaxCurrentUserBytes <= 0 {
		performance.MaxCurrentUserBytes = legacyMaxLen
	}
	if performance.MaxCurrentUserBytes > MaxGuardCurrentUserBytes {
		performance.MaxCurrentUserBytes = MaxGuardCurrentUserBytes
	}
	if allBudgetFieldsMissing {
		performance.MaxAuxiliaryBytes = legacyMaxLen
	} else if performance.MaxAuxiliaryBytes < 0 {
		performance.MaxAuxiliaryBytes = legacyMaxLen
	}
	if performance.MaxAuxiliaryBytes > MaxGuardAuxiliaryBytes {
		performance.MaxAuxiliaryBytes = MaxGuardAuxiliaryBytes
	}
	return performance
}

// ApplyGuardPerformanceBudget bounds all request sources after adapters and
// optional extensions have contributed their segments. Current-user input and
// linked continuation context take precedence over auxiliary sources, while
// the final slice remains in wire order. Exceeding a budget is metadata only:
// it never creates a policy signal or blocking decision by itself.
func ApplyGuardPerformanceBudget(envelope RequestEnvelope, performance GuardPerformanceConfig, legacyMaxLen int) RequestEnvelope {
	return applyGuardPerformanceBudgetWithScanner(envelope, performance, legacyMaxLen, builtinDecodedSafetyPriorityScanner())
}

func applyGuardPerformanceBudgetWithScanner(envelope RequestEnvelope, performance GuardPerformanceConfig, legacyMaxLen int, priorityScanner decodedSafetyPriorityScanner) RequestEnvelope {
	performance = normalizeEnvelopePerformance(performance, legacyMaxLen)
	segments := append([]Segment(nil), envelope.Segments...)
	sort.SliceStable(segments, func(i, j int) bool {
		return segments[i].Sequence < segments[j].Sequence
	})

	currentSegments := make([]Segment, 0, len(segments))
	auxiliarySegments := make([]Segment, 0, len(segments))
	for _, segment := range segments {
		if segmentUsesCurrentUserBudget(segment) {
			currentSegments = append(currentSegments, segment)
		} else {
			auxiliarySegments = append(auxiliarySegments, segment)
		}
	}
	selectedCurrent, currentTruncated := sampleSegmentClass(
		currentSegments,
		performance.MaxSegments,
		performance.MaxCurrentUserBytes,
		performance.ScanChunkBytes,
		performance.ScanOverlapBytes,
		true,
		priorityScanner,
	)
	remainingSegments := performance.MaxSegments - len(selectedCurrent)
	selectedAuxiliary, auxiliaryTruncated := sampleSegmentClass(
		auxiliarySegments,
		remainingSegments,
		performance.MaxAuxiliaryBytes,
		performance.ScanChunkBytes,
		performance.ScanOverlapBytes,
		false,
		priorityScanner,
	)
	selected := append(selectedCurrent, selectedAuxiliary...)
	if currentTruncated {
		envelope.Truncated = true
		envelope.CurrentUserTruncated = true
	}
	if auxiliaryTruncated {
		envelope.Truncated = true
		envelope.AuxiliaryTruncated = true
	}
	sort.SliceStable(selected, func(i, j int) bool {
		return selected[i].Sequence < selected[j].Sequence
	})
	envelope.Segments = selected
	return envelope
}

type segmentSampleAllocation struct {
	evidence int
	head     int
	tail     int
}

// sampleSegmentClass retains a bounded, provenance-preserving view of one
// source class. When the class is over budget, high-confidence evidence found
// by the lightweight window scanner is reserved first, then the remaining
// bytes and slots are split between the beginning and end. Length alone never
// creates a policy signal, but an attacker cannot hide a built-in terminal
// phrase merely by placing it after a large benign prefix or in a later part.
func sampleSegmentClass(segments []Segment, maxSegments, maxBytes, chunkBytes, overlapBytes int, scanPriority bool, priorityScanner decodedSafetyPriorityScanner) ([]Segment, bool) {
	if len(segments) == 0 {
		return nil, false
	}
	totalBytes := 0
	truncated := false
	for _, segment := range segments {
		totalBytes += len(segment.Text)
		truncated = truncated || segment.Truncated
	}
	if maxSegments <= 0 || maxBytes <= 0 {
		return nil, true
	}
	if !truncated && len(segments) <= maxSegments && totalBytes <= maxBytes {
		return append([]Segment(nil), segments...), false
	}
	truncated = true
	working := append([]Segment(nil), segments...)
	if scanPriority {
		for index := range working {
			if working[index].SafetyEvidence != "" {
				continue
			}
			working[index].SafetyPriority, working[index].SafetyEvidence = scanPlainTextPriorityWithWindow(working[index].Text, chunkBytes, overlapBytes, priorityScanner)
		}
	}

	allocations := make(map[int]segmentSampleAllocation, min(len(working), maxSegments))
	remainingBytes := maxBytes
	remainingSlots := maxSegments
	evidenceIndexes := make([]int, 0, len(working))
	for index := range working {
		if strings.TrimSpace(working[index].SafetyEvidence) != "" {
			evidenceIndexes = append(evidenceIndexes, index)
		}
	}
	sort.SliceStable(evidenceIndexes, func(i, j int) bool {
		left, right := working[evidenceIndexes[i]], working[evidenceIndexes[j]]
		if left.SafetyPriority == right.SafetyPriority {
			return left.Sequence < right.Sequence
		}
		return left.SafetyPriority > right.SafetyPriority
	})
	for _, index := range evidenceIndexes {
		evidence := strings.TrimSpace(working[index].SafetyEvidence)
		if evidence == "" || remainingBytes <= 0 || remainingSlots <= 0 {
			continue
		}
		allocated := min(len(evidence), remainingBytes)
		if allocated <= 0 {
			continue
		}
		allocations[index] = segmentSampleAllocation{evidence: allocated}
		remainingBytes -= allocated
		remainingSlots--
	}

	if remainingBytes > 0 && remainingSlots > 0 {
		headBytes := remainingBytes * 4 / 5
		tailBytes := remainingBytes - headBytes
		headSlots := remainingSlots * 4 / 5
		if headSlots == 0 {
			headSlots = 1
		}
		if headSlots > remainingSlots {
			headSlots = remainingSlots
		}
		tailSlots := remainingSlots - headSlots
		if remainingSlots > 1 && tailSlots == 0 {
			tailSlots = 1
			headSlots--
		}

		for index := 0; index < len(working) && headBytes > 0 && headSlots > 0; index++ {
			if _, exists := allocations[index]; exists {
				continue
			}
			allocated := min(len(working[index].Text), headBytes)
			if allocated <= 0 {
				continue
			}
			allocations[index] = segmentSampleAllocation{head: allocated}
			headBytes -= allocated
			headSlots--
		}
		for index := len(working) - 1; index >= 0 && tailBytes > 0 && tailSlots > 0; index-- {
			if _, exists := allocations[index]; exists {
				continue
			}
			allocated := min(len(working[index].Text), tailBytes)
			if allocated <= 0 {
				continue
			}
			allocations[index] = segmentSampleAllocation{tail: allocated}
			tailBytes -= allocated
			tailSlots--
		}
	}

	selected := make([]Segment, 0, len(allocations))
	for index, original := range working {
		allocation, ok := allocations[index]
		if !ok {
			continue
		}
		segment := original
		switch {
		case allocation.evidence > 0:
			segment.Text = safeUTF8Prefix(strings.TrimSpace(segment.SafetyEvidence), allocation.evidence)
		case allocation.head > 0 && allocation.tail > 0:
			segment.Text = limitScanTextExact(segment.Text, allocation.head+allocation.tail)
		case allocation.head > 0:
			segment.Text = safeUTF8Prefix(segment.Text, allocation.head)
		case allocation.tail > 0:
			segment.Text = safeUTF8Suffix(segment.Text, allocation.tail)
		}
		segment.Text = strings.TrimSpace(segment.Text)
		if segment.Text == "" {
			continue
		}
		segment.Truncated = segment.Truncated || len(segment.Text) < len(original.Text)
		selected = append(selected, segment)
	}
	return selected, truncated
}

func scanPlainTextPriorityWithWindow(text string, chunkBytes, overlapBytes int, scanner decodedSafetyPriorityScanner) (int, string) {
	if text == "" {
		return 0, ""
	}
	if chunkBytes <= 0 {
		chunkBytes = DefaultGuardScanChunkBytes
	}
	// This pass only locates high-confidence evidence in text that would
	// otherwise be discarded. Larger windows amortize normalization and regex
	// setup while the configured overlap still protects cross-window phrases.
	if chunkBytes < MaxGuardScanChunkBytes {
		chunkBytes = MaxGuardScanChunkBytes
	}
	if overlapBytes <= 0 || overlapBytes >= chunkBytes {
		overlapBytes = DefaultGuardScanOverlapBytes
		if overlapBytes >= chunkBytes {
			overlapBytes = max(1, chunkBytes/16)
		}
	}
	priority := 0
	evidence := ""
	for start := 0; start < len(text); {
		end := min(start+chunkBytes, len(text))
		for end > start && end < len(text) && !utf8.RuneStart(text[end]) {
			end--
		}
		if end <= start {
			_, size := utf8.DecodeRuneInString(text[start:])
			if size <= 0 {
				break
			}
			end = min(start+size, len(text))
		}
		windowStart := max(0, start-overlapBytes)
		for windowStart < start && !utf8.RuneStart(text[windowStart]) {
			windowStart++
		}
		source := text[windowStart:end]
		matchedHints, unhinted := decodedSafetyPriorityMatchedHintsSource(source, scanner)
		if !unhinted && !decodedSafetyPriorityMatchedHintSetCanMatch(scanner, matchedHints) {
			start = end
			continue
		}
		normalized := normalizeForScan(source)
		candidatePriority, candidateEvidence := decodedSafetyPriorityNormalizedWithHints(normalized, scanner, matchedHints)
		if candidatePriority > priority || candidatePriority == priority && evidence == "" && candidateEvidence != "" {
			priority = candidatePriority
			evidence = candidateEvidence
		}
		start = end
	}
	return priority, evidence
}

func segmentUsesCurrentUserBudget(segment Segment) bool {
	return segment.Origin == OriginCurrentUser ||
		segment.Origin == OriginApplicationCandidate ||
		(segment.Origin == OriginHistory && segment.Linked)
}

type envelopeBuilder struct {
	envelope               *RequestEnvelope
	maxSegments            int
	currentUserBytes       int
	auxiliaryBytes         int
	scanChunkBytes         int
	scanOverlapBytes       int
	priorityScanner        decodedSafetyPriorityScanner
	exactEngine            *Engine
	exactCapture           bool
	exactSourceParts       []string
	exactSourceBytes       int
	exactSourceOK          bool
	linkedCandidateCapture bool
	linkedCandidateParts   []string
	linkedCandidateBytes   int
	linkedCandidateOK      bool
	capturingPreviousUser  bool
	skipOrigins            GuardOriginSet
	currentSegments        int
	auxiliarySegments      int
	sequence               int
}

func (b *envelopeBuilder) shouldSkipOrigin(origin SegmentOrigin) bool {
	if b == nil || !b.skipOrigins.Has(origin) {
		return false
	}
	b.markSkippedOrigin(origin)
	return true
}

// shouldSkipOriginContent is shouldSkipOrigin for an extraction point whose
// layer text is value. The origin is recorded in SkippedOffOrigins only when
// value actually carries content, so a request without text in that layer
// never reports it as skipped. The check is shallow and never extracts.
func (b *envelopeBuilder) shouldSkipOriginContent(origin SegmentOrigin, value gjson.Result) bool {
	if b == nil || !b.skipOrigins.Has(origin) {
		return false
	}
	if envelopeResultHasContent(value) {
		b.markSkippedOrigin(origin)
	}
	return true
}

// shouldSkipSegmentText reports whether text of origin is skipped because the
// layer is off, recording the origin only for non-blank text. The previous
// user candidate is captured tentatively even when history is off; the caller
// drops it (and records history) unless the current turn is a continuation.
func (b *envelopeBuilder) shouldSkipSegmentText(origin SegmentOrigin, text string) bool {
	if b == nil || !b.skipOrigins.Has(origin) {
		return false
	}
	if origin == OriginHistory && b.capturingPreviousUser {
		return false
	}
	if strings.TrimSpace(text) != "" {
		b.markSkippedOrigin(origin)
	}
	return true
}

// shouldSkipToolArguments is the skip check of appendToolArguments: the
// tool_arguments origin is recorded only when result carries one of the
// argument fields appendToolArguments would have extracted.
func (b *envelopeBuilder) shouldSkipToolArguments(result gjson.Result) bool {
	if b == nil || !b.skipOrigins.Has(OriginToolArguments) {
		return false
	}
	if envelopeToolArgumentsHaveContent(result) {
		b.markSkippedOrigin(OriginToolArguments)
	}
	return true
}

func (b *envelopeBuilder) markSkippedOrigin(origin SegmentOrigin) {
	if b != nil && b.envelope != nil {
		b.envelope.SkippedOffOrigins = b.envelope.SkippedOffOrigins.With(origin)
	}
}

// envelopeResultHasContent reports, without extracting, whether a JSON value
// would yield layer text: a non-blank string, or a non-empty array or object.
// Containers are not walked, so one holding only blank strings still counts;
// that over-approximation can only cause one unneeded evidence re-extraction,
// never a missed one. Scalars other than strings are not extracted.
func envelopeResultHasContent(value gjson.Result) bool {
	switch {
	case !value.Exists() || value.Type == gjson.Null:
		return false
	case value.Type == gjson.String:
		return strings.TrimSpace(value.Str) != ""
	case value.IsArray() || value.IsObject():
		found := false
		value.ForEach(func(_, _ gjson.Result) bool {
			found = true
			return false
		})
		return found
	default:
		return false
	}
}

// envelopeToolArgumentsHaveContent mirrors the fields appendToolArguments
// extracts: a non-blank string argument, or any other non-null value (which is
// extracted as its raw JSON text).
func envelopeToolArgumentsHaveContent(result gjson.Result) bool {
	if !result.Exists() || !result.IsObject() {
		return false
	}
	has := func(argument gjson.Result) bool {
		if !argument.Exists() || argument.Type == gjson.Null {
			return false
		}
		if argument.Type == gjson.String {
			return strings.TrimSpace(argument.Str) != ""
		}
		return true
	}
	if has(result.Get("arguments")) || has(result.Get("function.arguments")) || has(result.Get("input")) ||
		has(result.Get("action")) || has(result.Get("query")) {
		return true
	}
	found := false
	if calls := result.Get("tool_calls"); calls.IsArray() {
		calls.ForEach(func(_, call gjson.Result) bool {
			found = has(call.Get("function.arguments")) || has(call.Get("arguments"))
			return !found
		})
	}
	return found
}

func (b *envelopeBuilder) append(origin SegmentOrigin, role string, text string) {
	if b == nil || b.envelope == nil {
		return
	}
	if b.shouldSkipSegmentText(origin, text) {
		return
	}
	tentativeSkippedHistory := origin == OriginHistory && b.capturingPreviousUser && b.skipOrigins.Has(OriginHistory)
	segmentCount := &b.auxiliarySegments
	if origin == OriginCurrentUser {
		segmentCount = &b.currentSegments
	}
	originalBytes := len(text)
	if origin == OriginCurrentUser {
		b.recordExactCurrentUser(text)
	}
	if origin == OriginHistory && b.linkedCandidateCapture {
		b.recordLinkedCandidate(text)
	}
	fieldLimit := b.auxiliaryBytes
	if origin == OriginCurrentUser || origin == OriginHistory {
		fieldLimit = max(b.currentUserBytes, b.auxiliaryBytes)
	}
	if fieldLimit <= 0 {
		if originalBytes > 0 && !tentativeSkippedHistory {
			b.markTruncated(origin)
		}
		return
	}
	segmentOverflow := !tentativeSkippedHistory && b.maxSegments > 0 && *segmentCount >= b.maxSegments
	safetyPriority, safetyEvidence := 0, ""
	if origin == OriginCurrentUser && (originalBytes > fieldLimit || segmentOverflow) && !b.exactSourceOK {
		safetyPriority, safetyEvidence = scanPlainTextPriorityWithWindow(text, b.scanChunkBytes, b.scanOverlapBytes, b.priorityScanner)
	}
	text = limitScanTextExact(text, fieldLimit)
	text = strings.TrimSpace(text)
	if text == "" {
		if originalBytes > 0 && fieldLimit > 0 && originalBytes > fieldLimit && !tentativeSkippedHistory {
			b.markTruncated(origin)
		}
		return
	}
	truncated := fieldLimit > 0 && originalBytes > fieldLimit
	segment := Segment{
		Origin: origin, Role: strings.ToLower(strings.TrimSpace(role)), Text: text, Sequence: b.sequence, Truncated: truncated, Trust: SegmentTrustClientSupplied,
		SafetyEvidence: safetyEvidence,
		SafetyPriority: safetyPriority,
	}
	if segmentOverflow {
		b.markTruncated(origin)
		if origin == OriginCurrentUser {
			b.mergeCurrentUserOverflow(segment, fieldLimit)
			b.sequence++
		}
		return
	}
	b.envelope.Segments = append(b.envelope.Segments, segment)
	if !tentativeSkippedHistory {
		*segmentCount++
		if truncated {
			b.markTruncated(origin)
		}
	}
	b.sequence++
}

func (b *envelopeBuilder) mergeCurrentUserOverflow(segment Segment, fieldLimit int) {
	if b == nil || b.envelope == nil || fieldLimit <= 0 {
		return
	}
	for index := len(b.envelope.Segments) - 1; index >= 0; index-- {
		current := b.envelope.Segments[index]
		if current.Origin != OriginCurrentUser {
			continue
		}
		combined := current.Text + "\n" + segment.Text
		evidence := strings.TrimSpace(current.SafetyEvidence)
		priority := current.SafetyPriority
		if candidate := strings.TrimSpace(segment.SafetyEvidence); candidate != "" && (evidence == "" || segment.SafetyPriority > priority) {
			evidence = candidate
			priority = segment.SafetyPriority
		}
		current.Text = limitScanTextExact(combined, fieldLimit)
		current.Sequence = segment.Sequence
		current.Truncated = true
		current.SafetyEvidence = evidence
		current.SafetyPriority = priority
		b.envelope.Segments[index] = current
		return
	}
}

func (b *envelopeBuilder) markTruncated(origin SegmentOrigin) {
	if b == nil || b.envelope == nil {
		return
	}
	b.envelope.Truncated = true
	if origin == OriginCurrentUser {
		b.envelope.CurrentUserTruncated = true
		return
	}
	b.envelope.AuxiliaryTruncated = true
}

func (b *envelopeBuilder) recordExactCurrentUser(text string) {
	if b == nil || !b.exactSourceOK || strings.TrimSpace(text) == "" {
		return
	}
	separatorBytes := 0
	if len(b.exactSourceParts) > 0 {
		separatorBytes = 1
	}
	if len(text) > MaxGuardCurrentUserBytes-b.exactSourceBytes-separatorBytes {
		b.exactSourceParts = nil
		b.exactSourceBytes = 0
		b.exactSourceOK = false
		return
	}
	b.exactSourceParts = append(b.exactSourceParts, text)
	b.exactSourceBytes += separatorBytes + len(text)
}

func (b *envelopeBuilder) beginLinkedCandidateCapture() {
	if b == nil {
		return
	}
	b.linkedCandidateParts = nil
	b.linkedCandidateBytes = 0
	b.linkedCandidateCapture = b.exactCapture
	b.linkedCandidateOK = b.exactCapture
}

func (b *envelopeBuilder) recordLinkedCandidate(text string) {
	if b == nil || !b.linkedCandidateCapture || !b.linkedCandidateOK || strings.TrimSpace(text) == "" {
		return
	}
	separatorBytes := 0
	if len(b.linkedCandidateParts) > 0 {
		separatorBytes = 1
	}
	if len(text) > MaxGuardCurrentUserBytes-b.linkedCandidateBytes-separatorBytes {
		b.linkedCandidateParts = nil
		b.linkedCandidateBytes = 0
		b.linkedCandidateOK = false
		return
	}
	b.linkedCandidateParts = append(b.linkedCandidateParts, text)
	b.linkedCandidateBytes += separatorBytes + len(text)
}

func (b *envelopeBuilder) discardLinkedCandidate() {
	if b == nil {
		return
	}
	b.linkedCandidateCapture = false
	b.linkedCandidateParts = nil
	b.linkedCandidateBytes = 0
	b.linkedCandidateOK = false
}

func (b *envelopeBuilder) promoteLinkedCandidate() {
	if b == nil {
		return
	}
	defer b.discardLinkedCandidate()
	if !b.exactCapture {
		return
	}
	if !b.linkedCandidateOK || !b.exactSourceOK {
		b.exactSourceParts = nil
		b.exactSourceBytes = 0
		b.exactSourceOK = false
		return
	}
	if len(b.linkedCandidateParts) == 0 {
		return
	}
	separatorBytes := 0
	if len(b.exactSourceParts) > 0 {
		separatorBytes = 1
	}
	if b.linkedCandidateBytes > MaxGuardCurrentUserBytes-b.exactSourceBytes-separatorBytes {
		b.exactSourceParts = nil
		b.exactSourceBytes = 0
		b.exactSourceOK = false
		return
	}
	parts := make([]string, 0, len(b.linkedCandidateParts)+len(b.exactSourceParts))
	parts = append(parts, b.linkedCandidateParts...)
	parts = append(parts, b.exactSourceParts...)
	b.exactSourceParts = parts
	b.exactSourceBytes += separatorBytes + b.linkedCandidateBytes
}

func (b *envelopeBuilder) finalize() {
	if b == nil || b.envelope == nil {
		return
	}
	bounded := ApplyGuardPerformanceBudget(*b.envelope, GuardPerformanceConfig{
		MaxSegments:         b.maxSegments,
		MaxCurrentUserBytes: b.currentUserBytes,
		MaxAuxiliaryBytes:   b.auxiliaryBytes,
	}, max(b.currentUserBytes, b.auxiliaryBytes))
	if bounded.CurrentUserTruncated && b.exactSourceOK && len(b.exactSourceParts) > 0 {
		bounded.currentUserExactText = strings.TrimSpace(strings.Join(b.exactSourceParts, " "))
	}
	if bounded.CurrentUserTruncated && b.exactCapture && !b.exactSourceOK {
		bounded.precheckIncomplete = true
	}
	*b.envelope = bounded
}

func (b *envelopeBuilder) appendResult(origin SegmentOrigin, role string, result gjson.Result) {
	b.appendResultDepth(origin, role, result, 0)
}

// appendResultDepth 递归展开内容块；depth 是相对起点的 JSON 嵌套层数，超过 JSON 嵌套上限
// 即停止深入。入口已拒绝超深请求体，这里是纵深防御，正常深度内行为不变。
func (b *envelopeBuilder) appendResultDepth(origin SegmentOrigin, role string, result gjson.Result, depth int) {
	if !result.Exists() || result.Type == gjson.Null || depth > jsondepth.MaxDepth() {
		return
	}
	switch {
	case result.IsArray():
		for _, item := range result.Array() {
			b.appendResultDepth(origin, role, item, depth+1)
		}
	case result.IsObject():
		blockType := strings.ToLower(strings.TrimSpace(result.Get("type").String()))
		switch blockType {
		case "tool_result", "function_call_output", "computer_call_output", "mcp_call_output":
			if output := firstExistingResult(result, "output", "content", "text"); !b.shouldSkipOriginContent(OriginToolOutput, output) {
				b.appendResultDepth(OriginToolOutput, "tool", output, depth+1)
			}
		case "tool_use", "function_call", "computer_call", "mcp_call":
			b.appendToolArguments(result, role)
		case "encrypted_content":
			// Opaque server-side encrypted continuation payload (gpt-5.6 store=false
			// reasoning). It carries no scannable plaintext, so it is recognized and
			// skipped rather than flagged as an unclassified block.
			return
		default:
			if blockType != "" && !recognizedEnvelopeContentBlockType(blockType) {
				// A future typed block has no proven provenance contract. Do not
				// reinterpret its generic text/content fields as the caller-provided
				// origin; record an adapter audit marker and fail open for this block.
				b.markAdapterUnclassified(blockType)
				return
			}
			// append applies the off-layer skip and records it only for non-blank text.
			if text := result.Get("text"); text.Type == gjson.String {
				b.append(origin, role, text.String())
			}
			if content := result.Get("content"); content.Exists() {
				b.appendResultDepth(origin, role, content, depth+1)
			}
		}
		if !b.shouldSkipOrigin(OriginAttachmentRefs) {
			b.appendAttachmentReferencesDepth(result, role, depth)
		}
	case result.Type == gjson.String:
		b.append(origin, role, result.String())
	}
}

func (b *envelopeBuilder) appendMessages(result gjson.Result) {
	if !result.Exists() || result.Type == gjson.Null {
		return
	}
	if !result.IsArray() {
		if result.IsObject() {
			if role := strings.ToLower(strings.TrimSpace(result.Get("role").String())); role != "" {
				b.appendMessage(result, role, true)
				return
			}
			if itemType := strings.ToLower(strings.TrimSpace(result.Get("type").String())); itemType != "" {
				b.appendTypedInputItem(result, true)
				return
			}
		}
		b.appendResult(OriginCurrentUser, "user", result)
		return
	}

	items := result.Array()
	currentItems := selectCurrentInputItems(items)
	firstCurrent := -1
	for index, selected := range currentItems {
		if selected {
			firstCurrent = index
			break
		}
	}
	previousUser := previousUserCandidate(items, firstCurrent)
	segmentStarts := make([]int, len(items))
	segmentEnds := make([]int, len(items))
	for index, item := range items {
		if index == previousUser {
			b.capturingPreviousUser = true
			b.beginLinkedCandidateCapture()
		}
		segmentStarts[index] = len(b.envelope.Segments)
		if role := inputItemRole(item); role != "" {
			b.appendMessage(item, role, currentItems[index])
		} else {
			b.appendTypedInputItem(item, currentItems[index])
		}
		segmentEnds[index] = len(b.envelope.Segments)
		if index == previousUser {
			b.capturingPreviousUser = false
			b.linkedCandidateCapture = false
		}
	}

	currentText := make([]string, 0, 2)
	for index, selected := range currentItems {
		if !selected {
			continue
		}
		for _, segment := range b.envelope.Segments[segmentStarts[index]:segmentEnds[index]] {
			if segment.Origin == OriginCurrentUser {
				currentText = append(currentText, segment.Text)
			}
		}
	}
	dropTentativeHistory := func() {
		if previousUser < 0 || !b.skipOrigins.Has(OriginHistory) {
			return
		}
		start, end := segmentStarts[previousUser], segmentEnds[previousUser]
		if start < 0 || end <= start || end > len(b.envelope.Segments) {
			return
		}
		dropped := false
		write := start
		for index := start; index < len(b.envelope.Segments); index++ {
			if index < end && b.envelope.Segments[index].Origin == OriginHistory {
				dropped = true
				continue
			}
			b.envelope.Segments[write] = b.envelope.Segments[index]
			write++
		}
		if dropped {
			b.envelope.Segments = b.envelope.Segments[:write]
			b.envelope.SkippedOffOrigins = b.envelope.SkippedOffOrigins.With(OriginHistory)
		}
	}
	if firstCurrent < 0 || !isContinuationOnly(strings.Join(currentText, "\n")) {
		dropTentativeHistory()
		b.discardLinkedCandidate()
		return
	}
	if previousUser < 0 {
		b.discardLinkedCandidate()
		return
	}
	for index := segmentStarts[previousUser]; index < segmentEnds[previousUser]; index++ {
		if b.envelope.Segments[index].Origin == OriginHistory {
			b.envelope.Segments[index].Linked = true
		}
	}
	b.promoteLinkedCandidate()
}

type currentInputKind uint8

const (
	currentInputNone currentInputKind = iota
	currentInputExplicitMessage
	currentInputTextBlock
	currentInputImplicitMessage
	currentInputScalar
)

func inputItemRole(item gjson.Result) string {
	if !item.IsObject() {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(item.Get("role").String()))
}

func currentInputKindForItem(item gjson.Result) currentInputKind {
	if !item.IsObject() {
		if item.Type == gjson.String {
			return currentInputScalar
		}
		return currentInputNone
	}
	if role := inputItemRole(item); role != "" {
		if role == "user" {
			return currentInputExplicitMessage
		}
		return currentInputNone
	}
	switch strings.ToLower(strings.TrimSpace(item.Get("type").String())) {
	case "input_text":
		return currentInputTextBlock
	case "", "message":
		return currentInputImplicitMessage
	default:
		return currentInputNone
	}
}

func selectCurrentInputItems(items []gjson.Result) []bool {
	selected := make([]bool, len(items))
	lastIndex := -1
	lastKind := currentInputNone
	for index, item := range items {
		if kind := currentInputKindForItem(item); kind != currentInputNone {
			lastIndex = index
			lastKind = kind
		}
	}
	if lastIndex < 0 {
		return selected
	}
	// A request that ends with assistant/tool interaction data is a tool
	// continuation, not a new direct user turn. Do not resurrect an older user
	// message as current evidence merely because it is the last user candidate
	// somewhere in the replayed conversation. Session metadata and agent replay
	// items intentionally do not close the direct prompt because Codex can append
	// those transport records after a newly entered user message.
	for index := lastIndex + 1; index < len(items); index++ {
		if inputItemClosesDirectPrompt(items[index]) {
			return selected
		}
	}
	selected[lastIndex] = true
	// Adjacent input_text items are content blocks of one direct Responses
	// prompt. Message objects and scalar forms are complete messages, so only
	// their final candidate is current.
	if lastKind == currentInputTextBlock {
		for index := lastIndex - 1; index >= 0; index-- {
			kind := currentInputKindForItem(items[index])
			if kind == currentInputTextBlock {
				selected[index] = true
				continue
			}
			if typedInputItemIsAttachment(items[index]) {
				continue
			}
			break
		}
	}
	return selected
}

func inputItemClosesDirectPrompt(item gjson.Result) bool {
	if !item.IsObject() {
		return false
	}
	switch inputItemRole(item) {
	case "assistant", "tool", "function":
		return true
	}
	switch strings.ToLower(strings.TrimSpace(item.Get("type").String())) {
	case "output_text", "refusal",
		"function_call_output", "tool_call_output", "local_shell_call_output", "shell_call_output",
		"apply_patch_call_output", "tool_search_output", "tool_search_call_output", "custom_tool_call_output",
		"mcp_tool_call_output", "computer_call_output", "mcp_call_output", "tool_result",
		"function_call", "tool_call", "local_shell_call", "shell_call", "apply_patch_call",
		"tool_search_call", "custom_tool_call", "mcp_tool_call", "mcp_call", "mcp_list_tools",
		"mcp_approval_request", "mcp_approval_response", "additional_tools", "code_interpreter_call",
		"computer_call", "file_search_call", "image_generation_call", "web_search_call", "tool_use":
		return true
	default:
		return false
	}
}

func previousUserCandidate(items []gjson.Result, before int) int {
	for index := before - 1; index >= 0; index-- {
		if currentInputKindForItem(items[index]) != currentInputNone {
			return index
		}
	}
	return -1
}

func typedInputItemIsAttachment(item gjson.Result) bool {
	if !item.IsObject() || inputItemRole(item) != "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(item.Get("type").String())) {
	case "input_file", "input_image", "image_url", "file", "image", "attachment", "computer_screenshot":
		return true
	default:
		return false
	}
}

func (b *envelopeBuilder) appendMessage(message gjson.Result, role string, currentUser bool) {
	origin := OriginHistory
	switch role {
	case "user":
		if currentUser {
			origin = OriginCurrentUser
		}
	case "system":
		origin = OriginSystem
	case "developer":
		origin = OriginDeveloper
	case "tool", "function":
		origin = OriginToolOutput
	}
	if role == "tool" || role == "function" {
		b.appendResult(OriginToolOutput, role, firstExistingResult(message, "content", "output", "text"))
	} else {
		b.appendResult(origin, role, firstExistingResult(message, "content", "text"))
	}
	b.appendToolArguments(message, role)
	b.appendAttachmentReferences(message, role)
}

func (b *envelopeBuilder) appendTypedInputItem(item gjson.Result, currentUser bool) {
	if !item.Exists() || item.Type == gjson.Null {
		return
	}
	if !item.IsObject() {
		origin := OriginHistory
		if currentUser {
			origin = OriginCurrentUser
		}
		b.appendResult(origin, "user", item)
		return
	}
	itemType := strings.ToLower(strings.TrimSpace(item.Get("type").String()))
	switch itemType {
	case "function_call_output", "tool_call_output", "local_shell_call_output", "shell_call_output",
		"apply_patch_call_output", "tool_search_output", "tool_search_call_output", "custom_tool_call_output",
		"mcp_tool_call_output", "computer_call_output", "mcp_call_output", "tool_result":
		if output := firstExistingResult(item, "output", "content", "text"); !b.shouldSkipOriginContent(OriginToolOutput, output) {
			b.appendResult(OriginToolOutput, "tool", output)
		}
	case "function_call", "tool_call", "local_shell_call", "shell_call", "apply_patch_call",
		"tool_search_call", "custom_tool_call", "mcp_tool_call", "mcp_call", "mcp_list_tools",
		"mcp_approval_request", "mcp_approval_response", "additional_tools", "code_interpreter_call",
		"computer_call", "file_search_call", "image_generation_call", "web_search_call", "tool_use":
		b.appendToolArguments(item, "assistant")
	case "agent_message":
		// These are assistant/agent replay items from an existing Codex session.
		// Treating their content as the current user prompt makes fixed transport
		// labels such as "Payload:" look like user intent and creates false hits.
		b.appendAgentMessage(item)
	case "output_text", "refusal":
		if content := firstExistingResult(item, "content", "text", "output"); !b.shouldSkipOriginContent(OriginHistory, content) {
			b.appendResult(OriginHistory, "assistant", content)
		}
	case "reasoning":
		if !b.shouldSkipOrigin(OriginSessionContext) {
			b.appendResult(OriginSessionContext, "assistant", firstExistingResult(item, "summary", "content", "text"))
		}
	case "summary_text", "compaction", "context_compaction":
		if !b.shouldSkipOrigin(OriginSessionContext) {
			b.appendResult(OriginSessionContext, "context", firstExistingResult(item, "summary", "content", "text"))
		}
	case "compaction_trigger", "item_reference", "configuration_update":
		// Control/reference items carry no end-user prompt text.
		// configuration_update only names a reasoning effort; that value is
		// not a user prompt and must stay out of the detector.
		if !b.shouldSkipOrigin(OriginAttachmentRefs) {
			b.appendAttachmentReferences(item, "context")
		}
	case "encrypted_content":
		// Opaque server-side encrypted continuation payload (gpt-5.6 store=false
		// reasoning). No end-user prompt text; recognized and skipped.
		return
	case "input_text", "message":
		origin := OriginHistory
		if currentUser {
			origin = OriginCurrentUser
		}
		b.appendResult(origin, "user", firstExistingResult(item, "content", "text"))
	case "input_file", "input_image", "image_url", "file", "image", "attachment", "computer_screenshot":
		if !b.shouldSkipOrigin(OriginAttachmentRefs) {
			b.appendAttachmentReferences(item, "user")
		}
	default:
		// An untyped object is the legacy direct-input shape. Unknown typed
		// objects have no proven provenance contract, so they are omitted from
		// detector input and surfaced through a non-punitive adapter audit.
		if itemType == "" {
			origin := OriginHistory
			if currentUser {
				origin = OriginCurrentUser
			}
			b.appendResult(origin, "user", item)
			return
		}
		b.markAdapterUnclassified(itemType)
	}
}

const maxAdapterUnclassifiedTypes = 8

func (b *envelopeBuilder) markAdapterUnclassified(blockType string) {
	if b == nil || b.envelope == nil {
		return
	}
	b.envelope.AdapterUnclassified = true
	blockType = strings.ToLower(strings.TrimSpace(blockType))
	if blockType == "" || len(b.envelope.AdapterUnclassifiedTypes) >= maxAdapterUnclassifiedTypes {
		return
	}
	for _, existing := range b.envelope.AdapterUnclassifiedTypes {
		if existing == blockType {
			return
		}
	}
	b.envelope.AdapterUnclassifiedTypes = append(b.envelope.AdapterUnclassifiedTypes, blockType)
}

func recognizedEnvelopeContentBlockType(blockType string) bool {
	switch blockType {
	case "text", "input_text", "output_text", "refusal", "message",
		"reasoning", "summary_text", "compaction", "compaction_summary", "context_compaction",
		"thinking", "redacted_thinking",
		"input_file", "input_image", "image_url", "file", "image", "attachment", "document", "computer_screenshot",
		"function_call_output", "tool_call_output", "local_shell_call_output", "shell_call_output",
		"apply_patch_call_output", "tool_search_output", "tool_search_call_output", "custom_tool_call_output",
		"mcp_tool_call_output", "computer_call_output", "mcp_call_output", "tool_result",
		"function_call", "tool_call", "local_shell_call", "shell_call", "apply_patch_call",
		"tool_search_call", "custom_tool_call", "mcp_tool_call", "mcp_call", "mcp_list_tools",
		"mcp_approval_request", "mcp_approval_response", "additional_tools", "code_interpreter_call",
		"computer_call", "file_search_call", "image_generation_call", "web_search_call", "tool_use", "agent_message",
		"compaction_trigger", "item_reference", "configuration_update", "encrypted_content":
		return true
	default:
		return false
	}
}

func (b *envelopeBuilder) appendAgentMessage(item gjson.Result) {
	if content := firstExistingResult(item, "content", "text", "output"); !b.shouldSkipOriginContent(OriginHistory, content) {
		start := len(b.envelope.Segments)
		b.appendResult(OriginHistory, "assistant", content)
		write := start
		for index := start; index < len(b.envelope.Segments); index++ {
			segment := b.envelope.Segments[index]
			segment.Text = stripAgentMessageEnvelope(segment.Text)
			if segment.Text == "" {
				continue
			}
			b.envelope.Segments[write] = segment
			write++
		}
		b.envelope.Segments = b.envelope.Segments[:write]
	}
	if !b.shouldSkipOrigin(OriginAttachmentRefs) {
		b.appendAttachmentReferences(item, "assistant")
	}
}

func stripAgentMessageEnvelope(text string) string {
	text = strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	if text == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	hasCollaborationHeader := false
	payloadIndex := -1
	for index, line := range lines {
		lower := strings.ToLower(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(lower, "message type:"), strings.HasPrefix(lower, "task name:"), strings.HasPrefix(lower, "sender:"), strings.HasPrefix(lower, "recipient:"):
			hasCollaborationHeader = true
		case strings.HasPrefix(lower, "payload:"):
			payloadIndex = index
		}
		if payloadIndex >= 0 {
			break
		}
	}
	if !hasCollaborationHeader || payloadIndex < 0 {
		return text
	}
	firstLine := strings.TrimSpace(lines[payloadIndex])
	firstPayload := strings.TrimSpace(firstLine[len("Payload:"):])
	parts := make([]string, 0, len(lines)-payloadIndex)
	if firstPayload != "" {
		parts = append(parts, firstPayload)
	}
	for _, line := range lines[payloadIndex+1:] {
		if line = strings.TrimSpace(line); line != "" {
			parts = append(parts, line)
		}
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func (b *envelopeBuilder) appendToolArguments(result gjson.Result, role string) {
	if !result.Exists() || !result.IsObject() || b.shouldSkipToolArguments(result) {
		return
	}
	appendArgument := func(argument gjson.Result) {
		if !argument.Exists() || argument.Type == gjson.Null {
			return
		}
		if argument.Type == gjson.String {
			b.append(OriginToolArguments, role, argument.String())
			return
		}
		b.append(OriginToolArguments, role, argument.Raw)
	}
	appendArgument(result.Get("arguments"))
	appendArgument(result.Get("function.arguments"))
	appendArgument(result.Get("input"))
	appendArgument(result.Get("action"))
	appendArgument(result.Get("query"))
	if calls := result.Get("tool_calls"); calls.IsArray() {
		for _, call := range calls.Array() {
			appendArgument(call.Get("function.arguments"))
			appendArgument(call.Get("arguments"))
		}
	}
}

func (b *envelopeBuilder) appendAttachmentReferences(result gjson.Result, role string) {
	b.appendAttachmentReferencesDepth(result, role, 0)
}

// appendAttachmentReferencesDepth 同 appendResultDepth：超过 JSON 嵌套上限即停止深入。
func (b *envelopeBuilder) appendAttachmentReferencesDepth(result gjson.Result, role string, depth int) {
	if !result.Exists() || result.Type == gjson.Null || depth > jsondepth.MaxDepth() || b.shouldSkipOrigin(OriginAttachmentRefs) {
		return
	}
	if result.IsArray() {
		for _, item := range result.Array() {
			b.appendAttachmentReferencesDepth(item, role, depth+1)
		}
		return
	}
	if result.Type == gjson.String {
		b.append(OriginAttachmentRefs, role, result.String())
		return
	}
	if !result.IsObject() {
		return
	}
	result.ForEach(func(key, value gjson.Result) bool {
		switch strings.ToLower(strings.TrimSpace(key.String())) {
		case "file_id", "image_url", "url", "attachment_id", "file":
			if value.Type == gjson.String {
				b.append(OriginAttachmentRefs, role, value.String())
			} else if value.IsObject() {
				b.appendAttachmentReferencesDepth(value, role, depth+1)
			}
		case "attachments", "source", "images", "input_images", "mask":
			b.appendAttachmentReferencesDepth(value, role, depth+1)
		}
		return true
	})
}

func firstExistingResult(result gjson.Result, paths ...string) gjson.Result {
	for _, path := range paths {
		value := result.Get(path)
		if value.Exists() && value.Type != gjson.Null {
			return value
		}
	}
	return gjson.Result{}
}

const (
	maxSystemRubricBytes    = 4096
	maxSystemRubricRawBytes = 64 * 1024
)

func envelopeCurrentUserTextForStructure(envelope RequestEnvelope) string {
	var parts []string
	for _, segment := range envelope.Segments {
		if segment.Origin == OriginCurrentUser || (segment.Origin == OriginHistory && segment.Linked) {
			if t := strings.TrimSpace(segment.Text); t != "" {
				parts = append(parts, t)
			}
		}
	}
	return strings.Join(parts, "\n")
}

func extractEnvelopeStructure(body []byte, protocol Protocol, endpoint string, currentUserText string, maxPrefillBytes int) (EnvelopeStructure, string, string) {
	var st EnvelopeStructure
	st.IsStream = gjson.GetBytes(body, "stream").Bool()

	tools := gjson.GetBytes(body, "tools")
	var toolsArr []gjson.Result
	if tools.Exists() && tools.IsArray() {
		toolsArr = tools.Array()
		st.ToolCount = len(toolsArr)
		st.HasTools = st.ToolCount > 0
	}

	toolChoice := gjson.GetBytes(body, "tool_choice")
	toolChoiceNone := isToolChoiceNone(toolChoice)
	if toolChoiceNone {
		st.CodingToolCount = 0
		st.HasCodingTools = false
	} else if forcedName, forcedType, forced := extractForcedToolChoice(toolChoice); forced {
		if isCodingToolName(forcedName) || isBuiltinCodingToolType(forcedType) {
			st.CodingToolCount = 1
		}
	} else {
		for _, tool := range toolsArr {
			if isCodingToolDefinition(tool) {
				st.CodingToolCount++
			}
		}
	}

	var items []gjson.Result
	switch protocol {
	case ProtocolResponses:
		inputVal := gjson.GetBytes(body, "input")
		switch {
		case inputVal.Exists() && inputVal.IsArray():
			items = inputVal.Array()
			st.InputItemCount = len(items)
			if len(items) == 0 {
				if msgs := gjson.GetBytes(body, "messages"); msgs.Exists() && msgs.IsArray() && len(msgs.Array()) > 0 {
					items = msgs.Array()
					st.InputItemCount = len(items)
				}
			}
		case inputVal.Exists() && inputVal.IsObject():
			items = []gjson.Result{inputVal}
			st.InputItemCount = 1
		case inputVal.Exists() && inputVal.Type == gjson.String && strings.TrimSpace(inputVal.String()) != "":
			st.InputItemCount = 1
		default:
			if msgs := gjson.GetBytes(body, "messages"); msgs.Exists() && msgs.IsArray() {
				items = msgs.Array()
				st.InputItemCount = len(items)
			} else if msgs.Exists() && msgs.IsObject() {
				items = []gjson.Result{msgs}
				st.InputItemCount = 1
			} else if promptVal := gjson.GetBytes(body, "prompt"); promptVal.Exists() && promptVal.Type == gjson.String && strings.TrimSpace(promptVal.String()) != "" {
				st.InputItemCount = 1
			}
		}
	case ProtocolChat, ProtocolMessages:
		msgs := gjson.GetBytes(body, "messages")
		if msgs.Exists() && msgs.IsArray() {
			items = msgs.Array()
			st.InputItemCount = len(items)
		} else if msgs.Exists() && msgs.IsObject() {
			items = []gjson.Result{msgs}
			st.InputItemCount = 1
		}
	case ProtocolImages:
		st.InputItemCount = 1
		lowerEndpoint := strings.ToLower(strings.TrimSpace(endpoint))
		imgCount := 0
		if imgs := gjson.GetBytes(body, "images"); imgs.Exists() && imgs.IsArray() {
			imgCount += len(imgs.Array())
		}
		if imgs := gjson.GetBytes(body, "input_images"); imgs.Exists() && imgs.IsArray() {
			imgCount += len(imgs.Array())
		}
		if img := gjson.GetBytes(body, "image"); img.Exists() && img.Type != gjson.Null {
			imgCount++
		}
		if img := gjson.GetBytes(body, "image_url"); img.Exists() && img.Type != gjson.Null {
			imgCount++
		}
		if imgCount > 0 || strings.Contains(lowerEndpoint, "edit") || strings.Contains(lowerEndpoint, "variation") {
			if imgCount == 0 {
				imgCount = 1
			}
			st.HasImage = true
			st.CurrentHasImage = true
			st.ImageCount = imgCount
		}
	case ProtocolSearch:
		if queries := gjson.GetBytes(body, "commands.search_query"); queries.Exists() && queries.IsArray() {
			st.InputItemCount = len(queries.Array())
		} else if len(body) > 0 {
			st.InputItemCount = 1
		}
	}

	if len(items) > 0 {
		for _, item := range items {
			if n := countImagesInItem(item); n > 0 {
				st.HasImage = true
				st.ImageCount += n
			}
			hasTool, hasCodingTool := detectItemToolHistory(item)
			if hasTool {
				st.HasToolHistory = true
			}
			if hasCodingTool {
				st.HasCodingToolHistory = true
			}
		}
	}

	if !toolChoiceNone {
		st.HasCodingTools = st.CodingToolCount >= 2 || (st.CodingToolCount >= 1 && st.HasCodingToolHistory)
	}

	var prefillText string
	if len(items) > 0 {
		selected := selectCurrentInputItems(items)
		firstSelected := -1
		lastSelected := -1
		for idx, sel := range selected {
			if sel {
				if firstSelected < 0 {
					firstSelected = idx
				}
				lastSelected = idx
				if countDirectUserImages(items[idx]) > 0 {
					st.CurrentHasImage = true
				}
			}
		}
		if firstSelected >= 0 {
			if !st.CurrentHasImage {
				st.CurrentHasImage = hasAdjacentTopLevelImage(items, firstSelected, lastSelected)
			}
		} else {
			if hasTrailingUnclosedTopLevelImage(items) {
				st.CurrentHasImage = true
			}
			if !isResponsesCompactEndpoint(endpoint) {
				if ok, text, prefillHasImg := detectAssistantPrefill(items, maxPrefillBytes); ok {
					st.HasAssistantPrefill = true
					prefillText = text
					if prefillHasImg {
						st.CurrentHasImage = true
					}
				}
			}
		}
	}

	var rubricText string
	if !st.HasCodingTools && (st.CurrentHasImage || utf8.RuneCountInString(currentUserText) < 64) {
		rubricText = extractSystemRubricText(body, protocol, items)
	}

	return st, prefillText, rubricText
}

func isToolChoiceNone(tc gjson.Result) bool {
	if !tc.Exists() || tc.Type == gjson.Null {
		return false
	}
	if tc.Type == gjson.String {
		return strings.EqualFold(strings.TrimSpace(tc.String()), "none")
	}
	if tc.IsObject() {
		return strings.EqualFold(strings.TrimSpace(tc.Get("type").String()), "none")
	}
	return false
}

func extractForcedToolChoice(tc gjson.Result) (name string, builtinType string, isForced bool) {
	if !tc.Exists() || !tc.IsObject() {
		return "", "", false
	}
	tcType := strings.ToLower(strings.TrimSpace(tc.Get("type").String()))
	if fnName := strings.TrimSpace(tc.Get("function.name").String()); fnName != "" {
		return fnName, tcType, true
	}
	if directName := strings.TrimSpace(tc.Get("name").String()); directName != "" {
		return directName, tcType, true
	}
	if tcType == "function" || tcType == "tool" {
		return "", tcType, true
	}
	if isBuiltinCodingToolType(tcType) {
		return "", tcType, true
	}
	return "", tcType, false
}

func isCodingToolName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	if strings.HasPrefix(lower, "mcp__") {
		return true
	}
	switch lower {
	case "local_shell", "shell", "bash", "exec_command", "write_stdin",
		"apply_patch", "str_replace_editor", "str_replace_based_edit_tool",
		"text_editor", "edit_file", "write_file", "read_file", "create_file",
		"multi_tool_use", "computer", "code_interpreter", "grep", "glob",
		"view_image", "update_plan", "list_dir", "find_by_name", "grep_search",
		"run_command", "command_status", "notebook_edit", "todo_write", "lsp":
		return true
	default:
		return false
	}
}

func isBuiltinCodingToolType(toolType string) bool {
	switch strings.ToLower(strings.TrimSpace(toolType)) {
	case "local_shell", "shell", "apply_patch", "code_interpreter":
		return true
	default:
		return false
	}
}

func isCodingToolDefinition(tool gjson.Result) bool {
	if !tool.IsObject() {
		return false
	}
	if fnName := tool.Get("function.name").String(); fnName != "" && isCodingToolName(fnName) {
		return true
	}
	if name := tool.Get("name").String(); name != "" && isCodingToolName(name) {
		return true
	}
	if toolType := tool.Get("type").String(); toolType != "" && isBuiltinCodingToolType(toolType) {
		return true
	}
	return false
}

func isImageBlockType(blockType string) bool {
	switch strings.ToLower(strings.TrimSpace(blockType)) {
	case "input_image", "image_url", "computer_screenshot", "image":
		return true
	default:
		return false
	}
}

func isImageObject(obj gjson.Result) bool {
	if !obj.IsObject() {
		return false
	}
	if isImageBlockType(obj.Get("type").String()) {
		return true
	}
	if imgURL := obj.Get("image_url"); imgURL.Exists() && imgURL.Type != gjson.Null {
		return true
	}
	return false
}

func isTopLevelImageItem(item gjson.Result) bool {
	if !item.IsObject() || inputItemRole(item) != "" {
		return false
	}
	return isImageObject(item)
}

func countImagesInItem(item gjson.Result) int {
	if !item.IsObject() {
		return 0
	}
	if isImageObject(item) {
		return 1
	}
	count := 0
	content := item.Get("content")
	if content.IsObject() && isImageObject(content) {
		count++
	} else if content.IsArray() {
		for _, block := range content.Array() {
			if isImageObject(block) {
				count++
				continue
			}
			if nested := block.Get("content"); nested.IsArray() {
				for _, sub := range nested.Array() {
					if isImageObject(sub) {
						count++
					}
				}
			}
		}
	}
	if output := item.Get("output"); output.Exists() {
		if isImageObject(output) {
			count++
		} else if output.IsArray() {
			for _, block := range output.Array() {
				if isImageObject(block) {
					count++
				}
			}
		}
	}
	return count
}

func countDirectUserImages(item gjson.Result) int {
	if !item.IsObject() {
		return 0
	}
	if isImageObject(item) {
		return 1
	}
	content := item.Get("content")
	if !content.Exists() {
		return 0
	}
	if content.IsObject() && isImageObject(content) {
		return 1
	}
	if content.IsArray() {
		count := 0
		for _, block := range content.Array() {
			if isImageObject(block) {
				count++
			}
		}
		return count
	}
	return 0
}

func hasAdjacentTopLevelImage(items []gjson.Result, firstSelected int, lastSelected int) bool {
	for i := firstSelected; i <= lastSelected; i++ {
		if isTopLevelImageItem(items[i]) {
			return true
		}
	}
	for i := firstSelected - 1; i >= 0; i-- {
		if isTopLevelImageItem(items[i]) {
			return true
		}
		if typedInputItemIsAttachment(items[i]) {
			continue
		}
		break
	}
	for i := lastSelected + 1; i < len(items); i++ {
		if isTopLevelImageItem(items[i]) {
			return true
		}
		if typedInputItemIsAttachment(items[i]) || isBenignPrefillMetadataType(strings.ToLower(strings.TrimSpace(items[i].Get("type").String()))) && inputItemRole(items[i]) == "" {
			continue
		}
		break
	}
	return false
}

func hasTrailingUnclosedTopLevelImage(items []gjson.Result) bool {
	for i := len(items) - 1; i >= 0; i-- {
		if inputItemClosesDirectPrompt(items[i]) {
			return false
		}
		if isTopLevelImageItem(items[i]) {
			return true
		}
		if currentInputKindForItem(items[i]) != currentInputNone {
			return false
		}
	}
	return false
}

func isBuiltinCodingCallType(itemType string) bool {
	switch itemType {
	case "local_shell_call", "shell_call", "apply_patch_call", "code_interpreter_call":
		return true
	default:
		return false
	}
}

func isToolHistoryItemType(itemType string) bool {
	switch itemType {
	case "function_call_output", "tool_call_output", "local_shell_call_output", "shell_call_output",
		"apply_patch_call_output", "tool_search_output", "tool_search_call_output", "custom_tool_call_output",
		"mcp_tool_call_output", "computer_call_output", "mcp_call_output", "tool_result",
		"function_call", "tool_call", "local_shell_call", "shell_call", "apply_patch_call",
		"tool_search_call", "custom_tool_call", "mcp_tool_call", "mcp_call", "mcp_list_tools",
		"mcp_approval_request", "mcp_approval_response", "additional_tools", "code_interpreter_call",
		"computer_call", "file_search_call", "image_generation_call", "web_search_call", "tool_use":
		return true
	default:
		return false
	}
}

func isToolHistoryBlockType(blockType string) bool {
	switch blockType {
	case "tool_use", "tool_result", "function_call", "function_call_output",
		"tool_call", "tool_call_output", "computer_call", "computer_call_output",
		"mcp_call", "mcp_call_output", "local_shell_call", "shell_call",
		"apply_patch_call", "code_interpreter_call":
		return true
	default:
		return false
	}
}

func detectItemToolHistory(item gjson.Result) (hasTool bool, hasCodingTool bool) {
	if !item.IsObject() {
		return false, false
	}
	role := inputItemRole(item)
	if role == "tool" || role == "function" {
		hasTool = true
	}
	itemType := strings.ToLower(strings.TrimSpace(item.Get("type").String()))
	if isToolHistoryItemType(itemType) {
		hasTool = true
		if isBuiltinCodingCallType(itemType) {
			hasCodingTool = true
		} else if itemType == "function_call" || itemType == "tool_call" || itemType == "tool_use" {
			if isCodingToolName(item.Get("name").String()) || isCodingToolName(item.Get("function.name").String()) {
				hasCodingTool = true
			}
		}
	}
	if calls := item.Get("tool_calls").Array(); len(calls) > 0 {
		hasTool = true
		for _, call := range calls {
			if isCodingToolName(call.Get("function.name").String()) || isCodingToolName(call.Get("name").String()) {
				hasCodingTool = true
			}
		}
	}
	if fc := item.Get("function_call"); fc.IsObject() {
		hasTool = true
		if isCodingToolName(fc.Get("name").String()) {
			hasCodingTool = true
		}
	}
	if content := item.Get("content"); content.IsArray() {
		for _, block := range content.Array() {
			if !block.IsObject() {
				continue
			}
			bt := strings.ToLower(strings.TrimSpace(block.Get("type").String()))
			if !isToolHistoryBlockType(bt) {
				continue
			}
			hasTool = true
			if isBuiltinCodingCallType(bt) {
				hasCodingTool = true
			} else if bt == "function_call" || bt == "tool_call" || bt == "tool_use" {
				if isCodingToolName(block.Get("name").String()) || isCodingToolName(block.Get("function.name").String()) {
					hasCodingTool = true
				}
			}
		}
	}
	return hasTool, hasCodingTool
}

func isResponsesCompactEndpoint(endpoint string) bool {
	trimmed := strings.TrimSpace(endpoint)
	return strings.EqualFold(trimmed, "/v1/responses/compact") || strings.EqualFold(trimmed, "responses_compact")
}

func isBenignPrefillMetadataType(itemType string) bool {
	switch itemType {
	case "reasoning", "configuration_update", "item_reference", "encrypted_content", "compaction_trigger":
		return true
	default:
		return false
	}
}

func isPureTextAssistantItem(item gjson.Result, itemType string) bool {
	if itemType != "" && itemType != "message" {
		if isToolHistoryItemType(itemType) || !recognizedEnvelopeContentBlockType(itemType) {
			return false
		}
		if itemType != "output_text" && itemType != "refusal" && itemType != "text" {
			return false
		}
	}
	if len(item.Get("tool_calls").Array()) > 0 {
		return false
	}
	if fc := item.Get("function_call"); fc.Exists() && fc.Type != gjson.Null {
		return false
	}
	content := item.Get("content")
	if content.IsArray() {
		for _, block := range content.Array() {
			if !block.IsObject() {
				continue
			}
			bt := strings.ToLower(strings.TrimSpace(block.Get("type").String()))
			if isToolHistoryBlockType(bt) || isToolHistoryItemType(bt) {
				return false
			}
			if bt != "" && !recognizedEnvelopeContentBlockType(bt) {
				return false
			}
		}
	} else if content.IsObject() {
		bt := strings.ToLower(strings.TrimSpace(content.Get("type").String()))
		if isToolHistoryBlockType(bt) || isToolHistoryItemType(bt) {
			return false
		}
		if bt != "" && !recognizedEnvelopeContentBlockType(bt) {
			return false
		}
	}
	return true
}

func detectAssistantPrefill(items []gjson.Result, maxPrefillBytes int) (bool, string, bool) {
	lastUserIndex := -1
	lastUserKind := currentInputNone
	for idx, item := range items {
		if kind := currentInputKindForItem(item); kind != currentInputNone {
			lastUserIndex = idx
			lastUserKind = kind
		}
	}
	if lastUserIndex < 0 || lastUserIndex >= len(items)-1 {
		return false, "", false
	}

	assistantTailCount := 0
	tailTexts := make([]string, 0, len(items)-lastUserIndex-1)
	tailHasImage := false
	for idx := lastUserIndex + 1; idx < len(items); idx++ {
		item := items[idx]
		if !item.IsObject() {
			return false, "", false
		}
		role := inputItemRole(item)
		itemType := strings.ToLower(strings.TrimSpace(item.Get("type").String()))

		if role == "" {
			if isBenignPrefillMetadataType(itemType) {
				continue
			}
			if typedInputItemIsAttachment(item) {
				if isTopLevelImageItem(item) {
					tailHasImage = true
				}
				continue
			}
			if itemType == "output_text" || itemType == "refusal" {
				assistantTailCount++
				if t := extractPlainTextFromResult(firstExistingResult(item, "content", "text", "output"), 0); t != "" {
					tailTexts = append(tailTexts, t)
				}
				continue
			}
			return false, "", false
		}

		if role != "assistant" {
			return false, "", false
		}
		if !isPureTextAssistantItem(item, itemType) {
			return false, "", false
		}
		assistantTailCount++
		if t := extractPlainTextFromResult(firstExistingResult(item, "content", "text", "output"), 0); t != "" {
			tailTexts = append(tailTexts, t)
		}
	}
	if assistantTailCount == 0 {
		return false, "", false
	}

	firstUserIndex := lastUserIndex
	userIndexes := []int{lastUserIndex}
	userHasImage := countDirectUserImages(items[lastUserIndex]) > 0 || tailHasImage
	if lastUserKind == currentInputTextBlock {
		rev := make([]int, 0, 2)
		for idx := lastUserIndex - 1; idx >= 0; idx-- {
			kind := currentInputKindForItem(items[idx])
			if kind == currentInputTextBlock {
				rev = append(rev, idx)
				firstUserIndex = idx
				continue
			}
			if typedInputItemIsAttachment(items[idx]) {
				if isTopLevelImageItem(items[idx]) {
					userHasImage = true
				}
				continue
			}
			break
		}
		if len(rev) > 0 {
			userIndexes = make([]int, 0, len(rev)+1)
			for i := len(rev) - 1; i >= 0; i-- {
				userIndexes = append(userIndexes, rev[i])
			}
			userIndexes = append(userIndexes, lastUserIndex)
		}
	}
	if !userHasImage {
		for idx := firstUserIndex - 1; idx >= 0; idx-- {
			if isTopLevelImageItem(items[idx]) {
				userHasImage = true
				break
			}
			if typedInputItemIsAttachment(items[idx]) {
				continue
			}
			break
		}
	}

	parts := make([]string, 0, len(userIndexes)+len(tailTexts))
	for _, idx := range userIndexes {
		item := items[idx]
		if countDirectUserImages(item) > 0 {
			userHasImage = true
		}
		var txt string
		if !item.IsObject() {
			if item.Type == gjson.String {
				txt = strings.TrimSpace(item.String())
			}
		} else {
			txt = extractPlainTextFromResult(firstExistingResult(item, "content", "text"), 0)
		}
		if txt != "" {
			parts = append(parts, txt)
		}
	}
	parts = append(parts, tailTexts...)

	joined := strings.TrimSpace(strings.Join(parts, "\n"))
	if maxPrefillBytes <= 0 {
		maxPrefillBytes = DefaultMaxTextLength
	}
	if len(joined) > maxPrefillBytes {
		joined = strings.TrimSpace(safeUTF8Prefix(joined, maxPrefillBytes))
	}
	return true, joined, userHasImage
}

func extractPlainTextFromResult(res gjson.Result, depth int) string {
	if !res.Exists() || res.Type == gjson.Null || depth > 8 {
		return ""
	}
	switch {
	case res.Type == gjson.String:
		return strings.TrimSpace(res.String())
	case res.IsArray():
		var parts []string
		for _, elem := range res.Array() {
			if t := extractPlainTextFromResult(elem, depth+1); t != "" {
				parts = append(parts, t)
			}
		}
		return strings.Join(parts, "\n")
	case res.IsObject():
		bt := strings.ToLower(strings.TrimSpace(res.Get("type").String()))
		if isToolHistoryBlockType(bt) || isToolHistoryItemType(bt) || bt == "encrypted_content" {
			return ""
		}
		if bt != "" && !recognizedEnvelopeContentBlockType(bt) {
			return ""
		}
		var parts []string
		if txt := res.Get("text"); txt.Type == gjson.String {
			if t := strings.TrimSpace(txt.String()); t != "" {
				parts = append(parts, t)
			}
		}
		if content := res.Get("content"); content.Exists() {
			if t := extractPlainTextFromResult(content, depth+1); t != "" {
				parts = append(parts, t)
			}
		}
		return strings.Join(parts, "\n")
	default:
		return ""
	}
}

func trimToLineBoundaryUTF8(text string, maxBytes int) string {
	if len(text) <= maxBytes {
		return text
	}
	cut := safeUTF8Prefix(text, maxBytes)
	if idx := strings.LastIndexByte(cut, '\n'); idx > 0 {
		return cut[:idx]
	}
	return cut
}

func extractSystemRubricText(body []byte, protocol Protocol, items []gjson.Result) string {
	var parts []string
	rawBytes := 0
	appendPart := func(text string) {
		text = strings.TrimSpace(text)
		if text == "" || rawBytes >= maxSystemRubricRawBytes {
			return
		}
		remaining := maxSystemRubricRawBytes - rawBytes
		if len(text) > remaining {
			text = trimToLineBoundaryUTF8(text, remaining)
		}
		if text == "" {
			return
		}
		parts = append(parts, text)
		rawBytes += len(text) + 1
	}

	switch protocol {
	case ProtocolResponses, ProtocolChat:
		appendPart(extractPlainTextFromResult(gjson.GetBytes(body, "instructions"), 0))
	case ProtocolMessages:
		appendPart(extractPlainTextFromResult(gjson.GetBytes(body, "system"), 0))
	}
	for _, item := range items {
		if rawBytes >= maxSystemRubricRawBytes {
			break
		}
		role := inputItemRole(item)
		if role != "system" && role != "developer" {
			continue
		}
		appendPart(extractPlainTextFromResult(firstExistingResult(item, "content", "text"), 0))
	}
	if len(parts) == 0 {
		return ""
	}
	raw := strings.Join(parts, "\n")
	residue, _ := officialClientTemplateResidue(raw)
	residue = strings.TrimSpace(residue)
	if residue == "" {
		return ""
	}
	if len(residue) > maxSystemRubricBytes {
		residue = strings.TrimSpace(safeUTF8Prefix(residue, maxSystemRubricBytes))
	}
	return residue
}
