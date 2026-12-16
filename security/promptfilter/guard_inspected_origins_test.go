package promptfilter

import (
	"testing"
)

func TestGuardOriginSetIgnoresUnknownOrigins(t *testing.T) {
	set := GuardOriginSet(0).With(OriginToolOutput).With(SegmentOrigin("synthetic_unknown"))
	if !set.Has(OriginToolOutput) || set.Has(OriginToolArguments) || set.Has(SegmentOrigin("synthetic_unknown")) {
		t.Fatalf("set = %b", set)
	}
	for _, origin := range []SegmentOrigin{
		OriginCurrentUser, OriginHistory, OriginSystem, OriginDeveloper, OriginInstructions, OriginToolOutput,
		OriginToolArguments, OriginAttachmentRefs, OriginSessionContext, OriginApplicationCandidate, OriginAttachmentContent,
	} {
		if !GuardOriginSet(0).With(origin).Has(origin) {
			t.Fatalf("origin %q has no set bit", origin)
		}
	}
}
