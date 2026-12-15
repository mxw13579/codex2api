package promptfilter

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
