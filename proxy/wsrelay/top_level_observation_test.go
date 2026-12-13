package wsrelay

import (
	"fmt"
	"io"
	"testing"

	"github.com/codex2api/auth"
	"github.com/tidwall/gjson"
)

func TestWSObservationTopLevelErrorCode(t *testing.T) {
	for _, tc := range []struct {
		code       string
		overloaded bool
	}{
		{"server_is_overloaded", true},
		{"server_error", false},
	} {
		t.Run(tc.code, func(t *testing.T) {
			lease := &auth.MultiProxyLease{}
			response := &WsResponse{observation: lease}
			payload := fmt.Sprintf(`{"type":"error","status":503,"code":%q,"message":"synthetic server_is_overloaded"}`, tc.code)
			var frames int
			err := response.handleMessage([]byte(payload), func(data []byte) bool {
				frames++
				event := gjson.ParseBytes(data)
				if event.Get("type").String() != "response.failed" || event.Get("response.error.code").Int() != 503 {
					t.Error("expected an adapted response.failed with HTTP code 503")
				}
				if got := lease.UpstreamOverloaded(); got != tc.overloaded {
					t.Errorf("lease overload at delivery = %t, want %t", got, tc.overloaded)
				}
				return true
			})
			if err != io.EOF || frames != 1 {
				t.Fatalf("expected one terminal error frame and EOF, got %d frames, err=%v", frames, err)
			}
		})
	}
}
