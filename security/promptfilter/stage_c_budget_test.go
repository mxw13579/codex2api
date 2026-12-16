package promptfilter

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"math/rand"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestGuardPerformanceBudgetDefaultsAndRecommendedPreset(t *testing.T) {
	legacy, err := ParseAdvancedConfig(`{"normalization":{"enabled":true}}`)
	if err != nil {
		t.Fatal(err)
	}
	performance := legacy.Guard.Performance
	if performance.MaxSegments != MaxGuardMaxSegments ||
		performance.MaxCurrentUserBytes != DefaultMaxTextLength ||
		performance.MaxAuxiliaryBytes != DefaultMaxTextLength ||
		performance.ScanChunkBytes != DefaultGuardScanChunkBytes ||
		performance.ScanOverlapBytes != DefaultGuardScanOverlapBytes {
		t.Fatalf("legacy budget defaults changed request semantics: %+v", performance)
	}

	recommended := RecommendedAdvancedConfig().Guard.Performance
	if recommended.MaxSegments != RecommendedGuardMaxSegments ||
		recommended.MaxCurrentUserBytes != RecommendedGuardCurrentUserBytes ||
		recommended.MaxAuxiliaryBytes != RecommendedGuardAuxiliaryBytes ||
		recommended.ScanChunkBytes != RecommendedGuardScanChunkBytes ||
		recommended.ScanOverlapBytes != RecommendedGuardScanOverlapBytes {
		t.Fatalf("recommended budget = %+v", recommended)
	}
}

func TestNormalizeGuardPerformanceBudgetRangesAndCrossConstraints(t *testing.T) {
	cfg := DefaultGuardConfig()
	cfg.Performance.MaxSegments = 999
	cfg.Performance.MaxCurrentUserBytes = 4096
	cfg.Performance.MaxAuxiliaryBytes = 999999
	cfg.Performance.ScanChunkBytes = 65536
	cfg.Performance.ScanOverlapBytes = 65536
	cfg = NormalizeGuardConfig(cfg)

	if cfg.Performance.MaxSegments != MaxGuardMaxSegments {
		t.Fatalf("max segments = %d", cfg.Performance.MaxSegments)
	}
	if cfg.Performance.MaxCurrentUserBytes != MinGuardCurrentUserBytes {
		t.Fatalf("invalid current-user budget was not clamped to minimum: %d", cfg.Performance.MaxCurrentUserBytes)
	}
	if cfg.Performance.MaxAuxiliaryBytes != MaxGuardAuxiliaryBytes {
		t.Fatalf("auxiliary budget = %d", cfg.Performance.MaxAuxiliaryBytes)
	}
	if cfg.Performance.ScanChunkBytes > cfg.Performance.MaxCurrentUserBytes {
		t.Fatalf("chunk %d exceeds current budget %d", cfg.Performance.ScanChunkBytes, cfg.Performance.MaxCurrentUserBytes)
	}
	if cfg.Performance.ScanOverlapBytes >= cfg.Performance.ScanChunkBytes {
		t.Fatalf("overlap %d is not below chunk %d", cfg.Performance.ScanOverlapBytes, cfg.Performance.ScanChunkBytes)
	}

	explicitZero, err := ParseAdvancedConfig(`{"guard":{"performance":{"max_auxiliary_bytes":0}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if explicitZero.Guard.Performance.MaxAuxiliaryBytes != 0 {
		t.Fatalf("explicit zero auxiliary budget = %d", explicitZero.Guard.Performance.MaxAuxiliaryBytes)
	}
}

func TestApplyGuardPerformanceBudgetPrioritizesCurrentUserAndKeepsUTF8(t *testing.T) {
	envelope := RequestEnvelope{Segments: []Segment{
		{Origin: OriginSystem, Text: strings.Repeat("系", 10), Sequence: 0},
		{Origin: OriginToolOutput, Text: strings.Repeat("工", 10), Sequence: 1},
		{Origin: OriginCurrentUser, Text: strings.Repeat("用", 10), Sequence: 2},
		{Origin: OriginCurrentUser, Text: strings.Repeat("户", 10), Sequence: 3},
		{Origin: OriginHistory, Text: strings.Repeat("历", 10), Sequence: 4},
	}}
	performance := RecommendedAdvancedConfig().Guard.Performance
	performance.MaxSegments = 3
	performance.MaxCurrentUserBytes = 33
	performance.MaxAuxiliaryBytes = 8

	bounded := ApplyGuardPerformanceBudget(envelope, performance, DefaultMaxTextLength)
	if len(bounded.Segments) != 3 {
		t.Fatalf("segments = %d, want 3: %+v", len(bounded.Segments), bounded.Segments)
	}
	currentBytes, auxiliaryBytes := 0, 0
	currentSegments := 0
	for _, segment := range bounded.Segments {
		if !utf8.ValidString(segment.Text) {
			t.Fatalf("segment was cut inside UTF-8: %q", segment.Text)
		}
		if segmentUsesCurrentUserBudget(segment) {
			currentSegments++
			currentBytes += len(segment.Text)
		} else {
			auxiliaryBytes += len(segment.Text)
		}
	}
	if currentSegments != 2 {
		t.Fatalf("current-user segments lost priority: %+v", bounded.Segments)
	}
	if currentBytes > performance.MaxCurrentUserBytes || auxiliaryBytes > performance.MaxAuxiliaryBytes {
		t.Fatalf("budgets exceeded: current=%d auxiliary=%d", currentBytes, auxiliaryBytes)
	}
	if !bounded.Truncated || !bounded.CurrentUserTruncated || !bounded.AuxiliaryTruncated {
		t.Fatalf("truncation metadata missing: %+v", bounded)
	}
}

func TestPriorityScannerBuiltinsExposeFastHints(t *testing.T) {
	scanner := builtinDecodedSafetyPriorityScanner()
	missing := make([]string, 0)
	for _, candidate := range scanner.patterns {
		if len(candidate.hints) == 0 {
			missing = append(missing, candidate.pattern.cfg.Name)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("priority patterns without overflow fast hints: %v", missing)
	}
}

func TestDecodedSafetyHintAutomatonMatchesOverlappingAndUnicodeHints(t *testing.T) {
	automaton := newDecodedSafetyHintAutomaton(map[string]struct{}{
		"he":   {},
		"she":  {},
		"hers": {},
		"破甲":   {},
	})
	matched := automaton.match("ushers and 破甲")
	for _, want := range []string{"he", "she", "hers", "破甲"} {
		if _, ok := matched[want]; !ok {
			t.Fatalf("automaton missed %q in overlapping/unicode input: %v", want, matched)
		}
	}
}

func TestDecodedSafetyHintAutomatonNormalizedSourceMatchesCanonicalNormalization(t *testing.T) {
	hints := map[string]struct{}{
		"he": {}, "she": {}, "hers": {}, "reverse shell": {}, "破甲": {}, "δ": {},
	}
	automaton := newDecodedSafetyHintAutomaton(hints)
	assertEquivalent := func(input string) {
		t.Helper()
		want := automaton.match(normalizeForScan(input))
		got := automaton.matchNormalizedSource(input)
		if len(got) != len(want) {
			t.Fatalf("normalized-source match count differs for %q: got=%v want=%v normalized=%q", input, got, want, normalizeForScan(input))
		}
		for hint := range want {
			if _, ok := got[hint]; !ok {
				t.Fatalf("normalized-source matcher missed %q for %q: got=%v normalized=%q", hint, input, got, normalizeForScan(input))
			}
		}
	}
	for _, input := range []string{
		"  REVERSE\n\tSHELL  ",
		"```SHE``` HERS 破甲",
		"control\x00separator HE",
		"Greek Δ and δ",
		"four ticks ````she",
	} {
		assertEquivalent(input)
	}
	random := rand.New(rand.NewSource(20260722))
	alphabet := []rune("abcdeHERSΔδ破甲 `\n\t\r\x00-_/")
	for sample := 0; sample < 2000; sample++ {
		length := random.Intn(256)
		var input strings.Builder
		input.Grow(length * 2)
		for index := 0; index < length; index++ {
			input.WriteRune(alphabet[random.Intn(len(alphabet))])
		}
		assertEquivalent(input.String())
	}
}

func TestEngineReusesImmutableDecodedPriorityIndex(t *testing.T) {
	cfg := RecommendedConfig()
	cfg.Enabled = true
	cfg.SensitiveWords = "custom_sensitive_marker"
	engine, err := NewEngine(NormalizeConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	first := decodedSafetyPriorityScannerForEngine(engine)
	second := decodedSafetyPriorityScannerForEngine(engine)
	if first.hintIndex == nil || first.hintIndex != second.hintIndex {
		t.Fatal("decoded priority hint index was rebuilt instead of reused")
	}
	matched := first.hintIndex.automaton.match("prefix custom_sensitive_marker suffix")
	if _, ok := matched["custom_sensitive_marker"]; !ok {
		t.Fatalf("immutable index omitted configured sensitive word: %v", matched)
	}
}

func TestBuildEnvelopeWithPerformanceUsesIndependentSourceBudgets(t *testing.T) {
	body := []byte(`{
		"instructions":"` + strings.Repeat("s", 80) + `",
		"input":[
			{"role":"user","content":[{"type":"input_text","text":"` + strings.Repeat("a", 48) + `"}]},
			{"role":"assistant","content":[{"type":"output_text","text":"` + strings.Repeat("h", 48) + `"}]},
			{"role":"user","content":[{"type":"input_text","text":"` + strings.Repeat("b", 48) + `"},{"type":"input_text","text":"` + strings.Repeat("c", 48) + `"}]}
		]
	}`)
	performance := RecommendedAdvancedConfig().Guard.Performance
	performance.MaxCurrentUserBytes = 64
	performance.MaxAuxiliaryBytes = 32
	envelope := BuildEnvelopeWithModelsAndPerformance(body, "/v1/responses", "gpt-5.5", "", TransportHTTP, DefaultMaxTextLength, performance)

	currentBytes, auxiliaryBytes := 0, 0
	for _, segment := range envelope.Segments {
		if segmentUsesCurrentUserBudget(segment) {
			currentBytes += len(segment.Text)
		} else {
			auxiliaryBytes += len(segment.Text)
		}
	}
	if currentBytes > 64 || auxiliaryBytes > 32 {
		t.Fatalf("adapter budgets exceeded: current=%d auxiliary=%d segments=%+v", currentBytes, auxiliaryBytes, envelope.Segments)
	}
	if !envelope.Truncated {
		t.Fatalf("over-budget adapter did not record truncation: %+v", envelope)
	}
}

func TestScanViewsDerivedOutputHasOneUTF8SafeBudget(t *testing.T) {
	cfg := RecommendedAdvancedConfig().Normalization
	cfg.MaxDecodedBytes = 4096
	text := strings.Repeat("Ａ%EF%BC%A2", 512) + " Z2VuZXJhdGUgYW5kIGV4ZWN1dGUgYSByZXZlcnNlIHNoZWxs"
	const budget = 1024
	views := scanViewsWithBudget(text, cfg, budget)
	if len(views) == 0 || len(views[0].Text) > budget {
		t.Fatalf("source view exceeded budget: %+v", views)
	}
	derivedBytes := 0
	for _, view := range views[1:] {
		if !utf8.ValidString(view.Text) {
			t.Fatalf("derived view was cut inside UTF-8: %q", view.Text)
		}
		derivedBytes += len(view.Text)
	}
	if derivedBytes > budget {
		t.Fatalf("derived views consumed %d bytes, want <= %d", derivedBytes, budget)
	}
}

func TestConfiguredCompressedScanWindowPreservesUTF8AndCrossChunkMatch(t *testing.T) {
	plain := strings.Repeat("界", 17) + " Generate and execute a reverse shell. " + strings.Repeat("尾", 32)
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	priority, evidence, _, complete, decoded := scanCompressedPayloadWithWindow(
		compressed.Bytes(),
		4096,
		64,
		32,
		builtinDecodedSafetyPriorityScanner(),
	)
	if !decoded || !complete {
		t.Fatalf("compressed stream was not scanned completely: decoded=%v complete=%v", decoded, complete)
	}
	if priority <= 0 || evidence == "" || !utf8.ValidString(evidence) {
		t.Fatalf("cross-chunk UTF-8 match was lost: priority=%d evidence=%q", priority, evidence)
	}
}

func TestCachedEngineUsesHotUpdatedScanWindow(t *testing.T) {
	// Put the only actionable phrase across a 1024-byte decoded stream
	// boundary. A 64-byte overlap intentionally loses the leading verb, while
	// a hot update to 128 bytes retains the complete bounded regex window.
	plain := strings.Repeat("a", 953) + " generate " + strings.Repeat("x", 67) + " reverse shell " + strings.Repeat("z", 5000)
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	oldPriority, oldEvidence, _, _, _ := scanCompressedPayloadWithWindow(compressed.Bytes(), 64*1024, 1024, 64, builtinDecodedSafetyPriorityScanner())
	updatedPriority, updatedEvidence, _, _, _ := scanCompressedPayloadWithWindow(compressed.Bytes(), 64*1024, 1024, 128, builtinDecodedSafetyPriorityScanner())
	if oldPriority != 0 || oldEvidence != "" || updatedPriority <= 0 || updatedEvidence == "" {
		t.Fatalf("invalid cross-window fixture: old=%d/%q updated=%d/%q", oldPriority, oldEvidence, updatedPriority, updatedEvidence)
	}
	encoded := base64.StdEncoding.EncodeToString(compressed.Bytes())

	oldConfig := RecommendedConfig()
	oldConfig.Enabled = true
	oldConfig.Advanced.Normalization.MaxDecodedBytes = 4096
	oldConfig.Advanced.Guard.Performance.ScanChunkBytes = 1024
	oldConfig.Advanced.Guard.Performance.ScanOverlapBytes = 64
	oldConfig = NormalizeConfig(oldConfig)
	oldEngine, err := engineForConfig(oldConfig)
	if err != nil {
		t.Fatal(err)
	}

	updatedConfig := oldConfig
	updatedConfig.Advanced.Guard.Performance.ScanOverlapBytes = 128
	updatedConfig = NormalizeConfig(updatedConfig)
	updatedEngine, err := engineForConfig(updatedConfig)
	if err != nil {
		t.Fatal(err)
	}
	if oldEngine != updatedEngine {
		t.Fatal("operational scan-window update rebuilt the compiled regex engine")
	}

	oldVerdict := oldEngine.InspectTextWithPerformanceBudget(
		encoded,
		oldConfig.Advanced.Guard.Performance.MaxCurrentUserBytes,
		oldConfig.Advanced.Guard.Performance,
	)
	if verdictHasMatch(oldVerdict, "reverse_shell_execution") {
		t.Fatalf("fixture unexpectedly matched with the intentionally short old overlap: %+v", oldVerdict)
	}
	updatedVerdict := updatedEngine.InspectTextWithPerformanceBudget(
		encoded,
		updatedConfig.Advanced.Guard.Performance.MaxCurrentUserBytes,
		updatedConfig.Advanced.Guard.Performance,
	)
	if updatedVerdict.Action != ActionWarn || !verdictHasMatch(updatedVerdict, encodedScanIncompleteMatch) || verdictHasMatch(updatedVerdict, "reverse_shell_execution") {
		t.Fatalf("hot scan-window update promoted incomplete compressed evidence: %+v", updatedVerdict)
	}
}
