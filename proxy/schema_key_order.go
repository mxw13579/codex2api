package proxy

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"

	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/tidwall/gjson"
)

// 请求体经 map[string]any 解析再序列化时，对象键会变成字母序。模型按 schema 里
// properties 的顺序生成字段，客户端写的「先 reasoning 再 answer」因此会变成先答案后
// 推理。schemaKeyOrder 在解析后立即记下 properties 的原始键序，序列化前再还原。
//
// 记录的是持有 properties 的父对象（map 是引用），中途的清洗、搬移、截断和重排都不影响
// 对应关系；原本就是字母序的 properties 不记录，输出字节与直接序列化完全相同。
type schemaKeyOrder struct {
	entries []schemaKeyOrderEntry
}

// schemaKeyOrderMaxDepth 限制记录深度（对象和数组各算一层）。逐层扫描原文的开销是
// 深度乘以大小，恶意的超深嵌套不能放大它；上游允许的 schema 远没有这么深。
const schemaKeyOrderMaxDepth = 64

type schemaKeyOrderEntry struct {
	parent map[string]any
	keys   []string
}

// recordSchemaKeyOrder 记录请求体里全部工具声明和结构化输出 schema 的键序。
// body 必须是刚从 rawBody 解析出来、尚未改动的结果。
func recordSchemaKeyOrder(rawBody []byte, body map[string]any) *schemaKeyOrder {
	order := &schemaKeyOrder{}
	names := make([]string, 0, 4)
	for _, name := range []string{"tools", "text", "response_format"} {
		switch body[name].(type) {
		case map[string]any, []any:
			names = append(names, name)
		}
	}
	input, _ := body["input"].([]any)
	lastCarrier := lastInputToolCarrier(input)
	if lastCarrier >= 0 {
		names = append(names, "input")
	}
	if len(names) == 0 {
		return order
	}
	values, ok := jsonbody.TopLevel(rawBody, names...)
	if !ok {
		return order
	}
	for i, name := range names {
		if name == "input" {
			order.recordInput(values[i], input, lastCarrier)
		} else {
			order.record(values[i], body[name])
		}
	}
	return order
}

// lastInputToolCarrier 返回最后一个携带工具声明的 input 项（additional_tools、
// tool_search_output）的下标，没有则为 -1。普通长历史因此不必再扫一遍原文。
func lastInputToolCarrier(input []any) int {
	for i := len(input) - 1; i >= 0; i-- {
		if item, ok := input[i].(map[string]any); ok {
			if _, ok := item["tools"].([]any); ok {
				return i
			}
		}
	}
	return -1
}

func (o *schemaKeyOrder) recordInput(raw gjson.Result, input []any, last int) {
	if last < 0 || !raw.IsArray() {
		return
	}
	index := 0
	raw.ForEach(func(_, rawItem gjson.Result) bool {
		if item, ok := input[index].(map[string]any); ok {
			if tools, ok := item["tools"].([]any); ok {
				o.record(rawItem.Get("tools"), tools)
			}
		}
		index++
		return index <= last
	})
}

// record 并行遍历原文与解析结果，记下每个 properties 对象的键序。
func (o *schemaKeyOrder) record(raw gjson.Result, value any) {
	o.recordAt(raw, value, 0)
}

func (o *schemaKeyOrder) recordAt(raw gjson.Result, value any, depth int) {
	if depth >= schemaKeyOrderMaxDepth {
		return
	}
	switch typed := value.(type) {
	case map[string]any:
		if !raw.IsObject() {
			return
		}
		raw.ForEach(func(key, child gjson.Result) bool {
			name := key.String()
			switch nested := typed[name].(type) {
			case map[string]any:
				if name == "properties" {
					o.recordProperties(typed, child)
				}
				o.recordAt(child, nested, depth+1)
			case []any:
				o.recordAt(child, nested, depth+1)
			}
			return true
		})
	case []any:
		if !raw.IsArray() {
			return
		}
		index := 0
		raw.ForEach(func(_, child gjson.Result) bool {
			if index >= len(typed) {
				return false
			}
			o.recordAt(child, typed[index], depth+1)
			index++
			return true
		})
	}
}

func (o *schemaKeyOrder) recordProperties(parent map[string]any, raw gjson.Result) {
	sorted, previous := true, ""
	raw.ForEach(func(key, _ gjson.Result) bool {
		name := key.String()
		sorted = previous <= name
		previous = name
		return sorted
	})
	if sorted {
		return
	}
	var keys []string
	raw.ForEach(func(key, _ gjson.Result) bool {
		// raw 可能借用请求体内存，留存的键必须复制。
		keys = append(keys, strings.Clone(key.String()))
		return true
	})
	o.entries = append(o.entries, schemaKeyOrderEntry{parent: parent, keys: keys})
}

// restore 把记录过的 properties 换成按原始键序输出的形式。只能在序列化前最后调用：
// 之后 properties 不再是 map[string]any，清洗逻辑认不出来。
func (o *schemaKeyOrder) restore() {
	for _, entry := range o.entries {
		if properties, ok := entry.parent["properties"].(map[string]any); ok {
			entry.parent["properties"] = orderedSchemaProperties{keys: entry.keys, values: properties}
		}
	}
}

// restoreSchemaKeyOrder 供单个 schema 或工具使用：value 由 raw 解析而来，清洗已经完成，
// 且清洗没有增删或调换数组元素。
func restoreSchemaKeyOrder(raw []byte, value any) {
	var order schemaKeyOrder
	order.record(jsonbody.View(raw), value)
	order.restore()
}

type orderedSchemaProperties struct {
	keys   []string
	values map[string]any
}

func (p orderedSchemaProperties) MarshalJSON() ([]byte, error) {
	var out bytes.Buffer
	out.WriteByte('{')
	written := make(map[string]struct{}, len(p.values))
	write := func(key string) error {
		value, exists := p.values[key]
		if _, done := written[key]; done || !exists {
			return nil
		}
		written[key] = struct{}{}
		encodedKey, err := json.Marshal(key)
		if err != nil {
			return err
		}
		encodedValue, err := json.Marshal(value)
		if err != nil {
			return err
		}
		if len(written) > 1 {
			out.WriteByte(',')
		}
		out.Write(encodedKey)
		out.WriteByte(':')
		out.Write(encodedValue)
		return nil
	}
	for _, key := range p.keys {
		if err := write(key); err != nil {
			return nil, err
		}
	}
	// 清洗过程新增的键排在最后，按字母序保证输出稳定。
	if len(written) < len(p.values) {
		rest := make([]string, 0, len(p.values)-len(written))
		for key := range p.values {
			if _, done := written[key]; !done {
				rest = append(rest, key)
			}
		}
		sort.Strings(rest)
		for _, key := range rest {
			if err := write(key); err != nil {
				return nil, err
			}
		}
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}
