package jsonbody

import (
	"fmt"
	"strings"
	"testing"

	"github.com/codex2api/internal/jsondepth"
	"github.com/tidwall/sjson"
)

// fieldsChainBody builds a Codex-like request: small leading members, a large
// input history, a tools array and trailing members.
func fieldsChainBody(size int) []byte {
	var sb strings.Builder
	sb.WriteString(`{"model":"gpt-5.5","instructions":"You are Codex.","prompt_cache_retention":"24h","safety_identifier":"sid","input":[`)
	for i := 0; sb.Len() < size; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"type":"message","role":"user","content":[{"type":"input_text","text":"turn %d %s"}]}`, i, strings.Repeat("hello world ", 30))
	}
	sb.WriteString(`],"tools":[`)
	for i := 0; i < 20; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"type":"function","name":"tool_%d","description":"does thing %d","parameters":{"type":"object","properties":{"a":{"type":"string"}}}}`, i, i)
	}
	sb.WriteString(`],"tool_choice":"auto","parallel_tool_calls":true,"reasoning":{"effort":"high"},"store":false,"stream":true,"include":["reasoning.encrypted_content"],"prompt_cache_key":"pck-1","client_metadata":{"x-codex-turn-metadata":"{}"}}`)
	return []byte(sb.String())
}

var fieldsChainTools = []byte(`[{"type":"function","name":"shell","parameters":{"type":"object"}},{"type":"web_search"}]`)

var fieldsChainItem = []byte(`{"type":"message","role":"user","content":[{"type":"input_text","text":"next"}]}`)

var fieldsChainLookups = [][]string{
	{"model", "stream", "service_tier"},
	{"prompt_cache_key", "previous_response_id", "model", "tools"},
	{"service_tier", "serviceTier", "store", "instructions", "reasoning"},
}

// runFieldsRewriteChain mirrors the request path: about ten body versions from
// top-level set/delete, a tools rewrite and an appended input item, with a few
// top-level lookups on every version through fields (nil: no lookups).
func runFieldsRewriteChain(fields *Fields, body []byte) []byte {
	versions := 0
	lookup := func() {
		versions++
		if fields == nil {
			return
		}
		for _, path := range fieldsChainLookups[versions%len(fieldsChainLookups)] {
			fields.Get(body, path)
		}
	}
	lookup()
	body = SetStringWith(fields, body, "service_tier", "priority")
	lookup()
	body = DeletePathWith(fields, body, "prompt_cache_retention")
	lookup()
	body = DeletePathWith(fields, body, "safety_identifier")
	lookup()
	body = SetStringWith(fields, body, "model", "gpt-5.5-codex")
	lookup()
	body, _ = sjson.SetRawBytes(body, "tools", fieldsChainTools)
	lookup()
	body, _ = sjson.SetRawBytes(body, "input.-1", fieldsChainItem)
	lookup()
	body = SetStringWith(fields, body, "prompt_cache_key", "pck-2")
	lookup()
	body = SetStringWith(fields, body, "type", "response.create")
	lookup()
	body = SetBoolWith(fields, body, "store", true)
	lookup()
	return body
}

// BenchmarkFieldsRewriteChain is the baseline for incremental validation: the
// with-fields cost minus the sjson-only cost is what the snapshots spend on
// rescanning every rewritten version.
func BenchmarkFieldsRewriteChain(b *testing.B) {
	for _, size := range []struct {
		name  string
		bytes int
	}{{"1MB", 1 << 20}, {"8MB", 8 << 20}} {
		body := fieldsChainBody(size.bytes)
		if !jsondepth.ValidBytes(body) || !jsondepth.ValidBytes(runFieldsRewriteChain(nil, body)) {
			b.Fatal("chain body must stay valid JSON")
		}
		b.Run(size.name+"/sjson-only", func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				runFieldsRewriteChain(nil, body)
			}
		})
		b.Run(size.name+"/with-fields", func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				var fields Fields
				runFieldsRewriteChain(&fields, body)
			}
		})
	}
}
