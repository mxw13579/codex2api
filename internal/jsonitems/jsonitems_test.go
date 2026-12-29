package jsonitems

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

var bodies = []string{
	`[]`, ` [ ] `, `[{}]`, `[{"type":"message"},{"type":"reasoning"}]`, "[ {\"a\":1} ,\n[1,2] , \"s\" ]",
	`["esc\"aped","\u4e2d","tail\\"]`, `[1,2,3]`, `[1,"a",{}]`, `[null,true]`, `[{"a":"]}"},"x"]`,
	`[{"a":1}{"b":2}]`, `[{"a":1},,{"b":2}]`, `[,{"a":1}]`, `[{"a":1},]`, `[{"a":1}`, `[{"a":1]`, `["open`, `[{"a":"open}]`,
	`[{"a":1}] trailing`, `[{"a":1}x{"b":2}]`, `["a":"b"]`, `{"a":[1]}`, `"s"`, `7`, `null`, ``, `[`, `[}`, `[{"a":1}}]`, `[[}]`,
	`["a\\\"",{}]`, `[{"k":"\\"},{"k":"\\\""}]`,
}

func check(t *testing.T, r gjson.Result) {
	t.Helper()
	want, got := r.Array(), Of(r)
	if len(want) == 0 && len(got) == 0 {
		return
	}
	// Compared as text: a NaN number does not equal itself.
	if fmt.Sprintf("%#v", want) != fmt.Sprintf("%#v", got) {
		t.Fatalf("Of(%q)\n got %#v\nwant %#v", r.Raw, got, want)
	}
}

func TestOfMatchesArray(t *testing.T) {
	for _, body := range bodies {
		check(t, gjson.Parse(body))
		check(t, gjson.Get(`{"pad":"x","input":`+body+`,"z":1}`, "input"))
	}
	check(t, gjson.Result{})
	check(t, gjson.Get(`{"input":[{"a":1},{"a":2}]}`, "input.#.a"))
}

func TestOfMatchesArrayOnRandomInput(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	alphabet := `{}[]",: a1\-.tn`
	for i := 0; i < 200000; i++ {
		var b strings.Builder
		b.WriteByte('[')
		if i%2 == 0 {
			base := []byte(bodies[rng.Intn(len(bodies))])
			if len(base) > 0 {
				base[rng.Intn(len(base))] = alphabet[rng.Intn(len(alphabet))]
			}
			b.Write(base)
		} else {
			for n := rng.Intn(14); n > 0; n-- {
				b.WriteByte(alphabet[rng.Intn(len(alphabet))])
			}
		}
		b.WriteByte(']')
		check(t, gjson.Parse(b.String()))
	}
}

func FuzzOfMatchesArray(f *testing.F) {
	for _, body := range bodies {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) { check(t, gjson.Parse(body)) })
}

func BenchmarkOf(b *testing.B) {
	body := gjson.Parse("[" + strings.TrimSuffix(strings.Repeat(`{"type":"message","content":[{"type":"output_text","text":"`+strings.Repeat("some words ", 60)+`"}]},`, 500), ",") + "]")
	b.Run("Array", func(b *testing.B) {
		b.SetBytes(int64(len(body.Raw)))
		for i := 0; i < b.N; i++ {
			body.Array()
		}
	})
	b.Run("Of", func(b *testing.B) {
		b.SetBytes(int64(len(body.Raw)))
		for i := 0; i < b.N; i++ {
			Of(body)
		}
	})
}
