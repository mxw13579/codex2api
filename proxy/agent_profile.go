package proxy

import (
	"context"
	"net/http"

	"github.com/codex2api/proxy/internal/jsonbody"
	"github.com/gin-gonic/gin"
)

// AgentKind identifies the application, independently of the wire protocol.
type AgentKind string

const (
	AgentUnknown    AgentKind = "unknown"
	AgentPi         AgentKind = "pi"
	AgentOpenCode   AgentKind = "opencode"
	AgentClaudeCode AgentKind = "claude_code"
	AgentOMP        AgentKind = "omp"
	AgentDSH        AgentKind = "dsh"
	AgentCodex      AgentKind = "codex"
	AgentSDK        AgentKind = "sdk"
)

type AgentStatus string

const (
	AgentUnidentified AgentStatus = "unknown"
	AgentUncertain    AgentStatus = "uncertain"
	AgentConsistent   AgentStatus = "consistent"
	AgentConflicting  AgentStatus = "conflicting"
)

type AgentProtocol string

const (
	AgentResponses AgentProtocol = "responses"
	AgentChat      AgentProtocol = "chat_completions"
	AgentMessages  AgentProtocol = "messages"
)

// AgentProfile is a request-local observation, never proof of identity or authorization.
// Kind is the structural candidate. Version belongs to the declaration, including
// when the two disagree. No raw headers, prompts, or tool arguments are retained.
type AgentProfile struct {
	Kind            AgentKind     `json:"kind"`
	Declared        AgentKind     `json:"declared"`
	DeclaredVersion string        `json:"declared_version,omitempty"`
	Protocol        AgentProtocol `json:"protocol"`
	Status          AgentStatus   `json:"status"`
	MatchedTools    int           `json:"matched_tools"`
	CodexStructure  bool          `json:"codex_structure"`

	// Freeze compatibility decisions at ingress, before translation adds
	// gateway instructions and before attempts can observe a settings reload.
	smart              bool
	clientInstructions clientInstructionSource
}

// RecognizeAgent evaluates a single inbound request before protocol translation.
func RecognizeAgent(protocol AgentProtocol, headers http.Header, body []byte) AgentProfile {
	return recognizeAgentWith(new(jsonbody.Fields), protocol, headers, body)
}

func recognizeAgentWith(fields *jsonbody.Fields, protocol AgentProtocol, headers http.Header, body []byte) AgentProfile {
	declared, version, conflict := parseAgentDeclaration(headers.Get("User-Agent"), headers.Get("Originator"))
	profile := AgentProfile{
		Kind: AgentUnknown, Declared: declared, DeclaredVersion: version,
		Protocol: protocol, Status: AgentUnidentified,
	}
	if fields.ValidObject(body) {
		var mixed bool
		profile.Kind, profile.MatchedTools, mixed = recognizeAgentTools(protocol, fields.Get(body, "tools"))
		conflict = conflict || mixed
		if protocol == AgentResponses && hasCodexAgentStructure(fields, body) {
			profile.CodexStructure = true
			if mixed || profile.Kind != AgentUnknown {
				conflict = true
				profile.Kind = AgentUnknown
			} else {
				profile.Kind = AgentCodex
			}
		}
	}
	switch {
	case conflict:
		profile.Status = AgentConflicting
	case profile.Kind == AgentUnknown && declared == AgentUnknown && profile.MatchedTools == 0:
		profile.Status = AgentUnidentified
	case profile.Kind == AgentUnknown || declared == AgentUnknown || declared == AgentSDK:
		profile.Status = AgentUncertain
	case profile.Kind != declared:
		profile.Status = AgentConflicting
	default:
		profile.Status = AgentConsistent
	}
	return profile
}

// SmartAgentPassthrough controls client compatibility only, never authorization.
func SmartAgentPassthrough(ctx context.Context) bool {
	if ctx == nil || payloadDeveloperPromptSkipped(ctx) {
		return false
	}
	p, ok := RequestAgentProfile(ctx)
	return ok && p.smart && p.Status == AgentConsistent
}

type agentProfileKey struct{}

// RequestAgentProfile returns the original observation across rewrites and retries.
func RequestAgentProfile(ctx context.Context) (AgentProfile, bool) {
	profile, ok := ctx.Value(agentProfileKey{}).(AgentProfile)
	return profile, ok
}

func attachAgentProfile(c *gin.Context, protocol AgentProtocol, body []byte) {
	ctx := c.Request.Context()
	// Responses can forward internally to Compact. WS restores the parent
	// request after each turn, so a new frame gets a new observation.
	if _, ok := RequestAgentProfile(ctx); ok {
		return
	}
	// All model entry points install a shared snapshot before recognition.
	fields := RequestBodyFields(ctx)
	profile := recognizeAgentWith(fields, protocol, c.Request.Header, body)
	profile.smart = safePreflightRuntimeSettings().ClientCompatMode == ClientCompatModeSmart
	if profile.smart && profile.Status != AgentConsistent && fields.ValidObject(body) {
		profile.clientInstructions = inboundAgentInstructions(fields, protocol, body)
	}
	c.Request = c.Request.WithContext(context.WithValue(ctx, agentProfileKey{}, profile))
}
