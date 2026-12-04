package promptfilter

import "strings"

// GuardOriginSet is a fixed-size set of segment origins. Decision uses it to
// record, without allocating, which source layers were synchronously inspected.
type GuardOriginSet uint16

func guardOriginSetBit(origin SegmentOrigin) GuardOriginSet {
	switch origin {
	case OriginCurrentUser:
		return 1 << 0
	case OriginHistory:
		return 1 << 1
	case OriginSystem:
		return 1 << 2
	case OriginDeveloper:
		return 1 << 3
	case OriginInstructions:
		return 1 << 4
	case OriginToolOutput:
		return 1 << 5
	case OriginToolArguments:
		return 1 << 6
	case OriginAttachmentRefs:
		return 1 << 7
	case OriginSessionContext:
		return 1 << 8
	case OriginApplicationCandidate:
		return 1 << 9
	case OriginAttachmentContent:
		return 1 << 10
	default:
		return 0
	}
}

// With returns the set with origin added. Unknown origins are ignored.
func (s GuardOriginSet) With(origin SegmentOrigin) GuardOriginSet {
	return s | guardOriginSetBit(origin)
}

// Has reports whether origin is in the set.
func (s GuardOriginSet) Has(origin SegmentOrigin) bool {
	bit := guardOriginSetBit(origin)
	return bit != 0 && s&bit != 0
}

// synchronouslyInspectedOrigins lists the origins of the non-empty segments
// that the synchronous detectors scan: the envelope is the synchronous one
// (after the performance budget and the deferred shadow partition) and a layer
// resolved to off is skipped exactly as LegacyRegexDetector.Detect and the
// current-user precheck skip it. Linked history is scanned together with the
// current-user text, so its layer mode is the current user's.
func synchronouslyInspectedOrigins(envelope RequestEnvelope, detectionContext DetectionContext) GuardOriginSet {
	var inspected, resolved, enabled GuardOriginSet
	layerEnabled := func(origin SegmentOrigin) bool {
		if !resolved.Has(origin) {
			resolved = resolved.With(origin)
			if detectionContext.LayerMode(origin) != GuardModeOff {
				enabled = enabled.With(origin)
			}
		}
		return enabled.Has(origin)
	}
	for _, segment := range envelope.Segments {
		if inspected.Has(segment.Origin) || strings.TrimSpace(segment.Text) == "" {
			continue
		}
		scanOrigin := segment.Origin
		if segment.Origin == OriginHistory && segment.Linked {
			scanOrigin = OriginCurrentUser
		}
		if layerEnabled(scanOrigin) {
			inspected = inspected.With(segment.Origin)
		}
	}
	return inspected
}
