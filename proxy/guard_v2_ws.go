package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"

	"github.com/google/uuid"
	"github.com/tidwall/sjson"
)

func guardV2WSInput(frame []byte, endpoint string) (guardV2Input, bool) {
	in, scope := guardV2WSProject(frame, endpoint)
	if scope != guardV2ReviewScope {
		return guardV2Input{}, false
	}
	return in, true
}

// Validate the full envelope (including duplicate keys) before stripping type.
// Project only the client frame, never the relay's expanded conversation.
func guardV2WSProject(frame []byte, endpoint string) (guardV2Input, guardV2Scope) {
	var empty guardV2Input
	if endpoint != "/v1/responses" || len(frame) > 8<<20 {
		return empty, guardV2IncompleteScope
	}
	dec := json.NewDecoder(bytes.NewReader(frame))
	dec.UseNumber()
	budget := 32768
	value, ok := guardV2ReadValue(dec, 0, &budget)
	root, object := value.(map[string]any)
	if !ok || !object {
		return empty, guardV2IncompleteScope
	}
	if _, err := dec.Token(); err != io.EOF {
		return empty, guardV2IncompleteScope
	}
	model, _ := root["model"].(string)
	if strings.TrimSpace(model) == "" {
		return empty, guardV2IncompleteScope
	}
	// The Responses socket treats an omitted type as response.create.
	if event, present := root["type"]; present {
		if event != "response.create" {
			return empty, guardV2IncompleteScope
		}
		var err error
		frame, err = sjson.DeleteBytes(frame, "type")
		if err != nil {
			return empty, guardV2IncompleteScope
		}
	}
	in, scope := guardV2Project(uuid.NewString(), frame, endpoint)
	if len(in.Images) != 0 {
		return empty, guardV2IncompleteScope
	}
	return in, scope
}
