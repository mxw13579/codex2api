package promptfilter

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
)

// 合成的 Codex 多轮 Responses 请求，只用于提示词防护性能基准与黄金样本对照。
// 内容全部由固定种子的伪随机词表拼成，不含任何线上真实文本。

var promptGuardSyntheticWords = []string{
	"build", "module", "package", "refactor", "handler", "request", "response", "config", "cache", "index",
	"vector", "buffer", "parser", "schema", "migration", "service", "client", "server", "router", "metric",
	"latency", "deploy", "version", "release", "commit", "branch", "review", "comment", "function", "method",
	"struct", "interface", "channel", "context", "timeout", "retry", "backoff", "queue", "worker", "pool",
	"test", "fixture", "assert", "expect", "mock", "stub", "coverage", "lint", "format", "compile",
	"组件", "接口", "配置", "缓存", "日志", "测试", "重构", "部署", "版本", "性能",
}

type promptGuardSyntheticGenerator struct {
	rng *rand.Rand
}

func newPromptGuardSyntheticGenerator(seed uint64) *promptGuardSyntheticGenerator {
	return &promptGuardSyntheticGenerator{rng: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))}
}

func (g *promptGuardSyntheticGenerator) sentence(words int) string {
	parts := make([]string, words)
	for index := range parts {
		parts[index] = promptGuardSyntheticWords[g.rng.IntN(len(promptGuardSyntheticWords))]
	}
	return strings.Join(parts, " ") + "."
}

func (g *promptGuardSyntheticGenerator) paragraph(targetBytes int) string {
	var builder strings.Builder
	for builder.Len() < targetBytes {
		builder.WriteString(g.sentence(8 + g.rng.IntN(10)))
		if g.rng.IntN(5) == 0 {
			builder.WriteString("\n")
		} else {
			builder.WriteString(" ")
		}
	}
	return builder.String()
}

func (g *promptGuardSyntheticGenerator) sourceFile(targetBytes int) string {
	var builder strings.Builder
	line := 0
	for builder.Len() < targetBytes {
		line++
		name := promptGuardSyntheticWords[g.rng.IntN(len(promptGuardSyntheticWords))]
		switch g.rng.IntN(4) {
		case 0:
			fmt.Fprintf(&builder, "%5d\tfunc %s%d(ctx context.Context, input []byte) error {\n", line, name, line)
		case 1:
			fmt.Fprintf(&builder, "%5d\t\tif err := %s.Validate(input); err != nil {\n", line, name)
		case 2:
			fmt.Fprintf(&builder, "%5d\t\t// %s\n", line, g.sentence(6))
		default:
			fmt.Fprintf(&builder, "%5d\t\treturn fmt.Errorf(\"%s: %%w\", err)\n", line, name)
		}
	}
	return builder.String()
}

func (g *promptGuardSyntheticGenerator) buildLog(targetBytes int) string {
	var builder strings.Builder
	for builder.Len() < targetBytes {
		fmt.Fprintf(&builder, "ok  \tgithub.com/example/%s/%s\t%d.%03ds\n",
			promptGuardSyntheticWords[g.rng.IntN(len(promptGuardSyntheticWords))],
			promptGuardSyntheticWords[g.rng.IntN(len(promptGuardSyntheticWords))],
			g.rng.IntN(20), g.rng.IntN(1000))
	}
	return builder.String()
}

func (g *promptGuardSyntheticGenerator) opaque(bytes int) string {
	raw := make([]byte, bytes*3/4)
	for index := range raw {
		raw[index] = byte(g.rng.IntN(256))
	}
	return base64.StdEncoding.EncodeToString(raw)
}

type promptGuardSyntheticContent struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	ImageURL string `json:"image_url,omitempty"`
}

// promptGuardSyntheticItem 的字段顺序与 Codex 客户端一致（type 在前），使 gjson
// 的键查找代价与真实请求相当。
type promptGuardSyntheticItem struct {
	Type             string                        `json:"type"`
	Role             string                        `json:"role,omitempty"`
	Content          []promptGuardSyntheticContent `json:"content,omitempty"`
	Summary          []promptGuardSyntheticContent `json:"summary,omitempty"`
	EncryptedContent string                        `json:"encrypted_content,omitempty"`
	Name             string                        `json:"name,omitempty"`
	Arguments        string                        `json:"arguments,omitempty"`
	CallID           string                        `json:"call_id,omitempty"`
	Output           string                        `json:"output,omitempty"`
}

type promptGuardSyntheticRequest struct {
	Model        string                     `json:"model"`
	Instructions string                     `json:"instructions"`
	Input        []promptGuardSyntheticItem `json:"input"`
	Stream       bool                       `json:"stream"`
	Store        bool                       `json:"store"`
}

type promptGuardSyntheticConversation struct {
	instructions string
	prefix       []promptGuardSyntheticItem
	turns        [][]promptGuardSyntheticItem
	finalPrompts []string
}

func promptGuardTextMessage(role string, text string) promptGuardSyntheticItem {
	contentType := "input_text"
	if role == "assistant" {
		contentType = "output_text"
	}
	return promptGuardSyntheticItem{
		Type:    "message",
		Role:    role,
		Content: []promptGuardSyntheticContent{{Type: contentType, Text: text}},
	}
}

// newPromptGuardSyntheticConversation 生成一段至少 targetBytes 的 Codex 风格会话：
// 固定的 instructions/developer/environment 前缀，加上若干轮"用户提问 → 推理 →
// 工具调用 → 工具输出 → 助手回复"，每隔几轮带一张 base64 截图（attachment_refs）。
func newPromptGuardSyntheticConversation(seed uint64, targetBytes int) promptGuardSyntheticConversation {
	// 同一客户端版本的系统指令与开发者前缀对所有会话相同（固定种子），
	// 会话历史按会话种子各不相同。
	static := newPromptGuardSyntheticGenerator(42)
	g := newPromptGuardSyntheticGenerator(seed)
	conversation := promptGuardSyntheticConversation{
		instructions: "You are a synthetic coding assistant used for benchmark fixtures.\n" + static.paragraph(12*1024),
		prefix: []promptGuardSyntheticItem{
			promptGuardTextMessage("developer", "<sandbox_policy>\n"+static.paragraph(3*1024)+"\n</sandbox_policy>"),
			promptGuardTextMessage("user", "<workspace_context>\n<cwd>/workspace/project</cwd>\n<shell>zsh</shell>\n"+g.paragraph(600)+"\n</workspace_context>"),
		},
	}
	size := len(conversation.instructions) + 4*1024
	for turn := 0; size < targetBytes; turn++ {
		items := make([]promptGuardSyntheticItem, 0, 8)
		items = append(items, promptGuardTextMessage("user", g.paragraph(300+g.rng.IntN(900))))
		if turn%5 == 4 {
			image := "data:image/png;base64," + g.opaque(48*1024+g.rng.IntN(64*1024))
			items = append(items, promptGuardSyntheticItem{
				Type: "message", Role: "user",
				Content: []promptGuardSyntheticContent{{Type: "input_image", ImageURL: image}},
			})
		}
		items = append(items, promptGuardSyntheticItem{
			Type:             "reasoning",
			Summary:          []promptGuardSyntheticContent{{Type: "summary_text", Text: g.sentence(20)}},
			EncryptedContent: g.opaque(1024 + g.rng.IntN(2048)),
		})
		callID := fmt.Sprintf("call_%04d", turn)
		arguments, _ := json.Marshal(struct {
			Command []string `json:"command"`
			Workdir string   `json:"workdir"`
		}{
			Command: []string{"bash", "-lc", "go test ./... -run " + promptGuardSyntheticWords[g.rng.IntN(len(promptGuardSyntheticWords))]},
			Workdir: "/workspace/project",
		})
		items = append(items, promptGuardSyntheticItem{Type: "function_call", Name: "shell", Arguments: string(arguments), CallID: callID})
		var output string
		switch turn % 3 {
		case 0:
			output = g.sourceFile(6*1024 + g.rng.IntN(26*1024))
		case 1:
			output = g.buildLog(4*1024 + g.rng.IntN(20*1024))
		default:
			output = g.paragraph(2*1024 + g.rng.IntN(12*1024))
		}
		items = append(items, promptGuardSyntheticItem{Type: "function_call_output", CallID: callID, Output: output})
		items = append(items, promptGuardTextMessage("assistant", g.paragraph(400+g.rng.IntN(1200))))
		size += len(promptGuardSyntheticMarshal(items))
		conversation.turns = append(conversation.turns, items)
		conversation.finalPrompts = append(conversation.finalPrompts, g.paragraph(200+g.rng.IntN(600)))
	}
	return conversation
}

// requestAtTurn 返回第 turns 轮（含）为止的完整请求体，末尾追加本轮的新用户输入。
func (c promptGuardSyntheticConversation) requestAtTurn(turns int) []byte {
	if turns > len(c.turns) {
		turns = len(c.turns)
	}
	input := make([]promptGuardSyntheticItem, 0, len(c.prefix)+turns*6+1)
	input = append(input, c.prefix...)
	for _, items := range c.turns[:turns] {
		input = append(input, items...)
	}
	prompt := "continue"
	if turns > 0 {
		prompt = c.finalPrompts[turns-1]
	}
	input = append(input, promptGuardTextMessage("user", prompt))
	return promptGuardSyntheticMarshal(promptGuardSyntheticRequest{
		Model:        "gpt-5.5",
		Instructions: c.instructions,
		Input:        input,
		Stream:       true,
		Store:        false,
	})
}

// promptGuardSyntheticMarshal 与 Codex 客户端一样不转义 < > &。
func promptGuardSyntheticMarshal(value any) []byte {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
	return bytes.TrimRight(buffer.Bytes(), "\n")
}
