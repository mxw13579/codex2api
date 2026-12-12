package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/codex2api/security/promptfilter"
)

// CheckPromptTemplates sends only digests to the template endpoint. The model
// circuit breaker and semantic verdict cache have independent lifetimes.
func CheckPromptTemplates(ctx context.Context, sc promptfilter.SidecarConfig, digests []string) (bool, error) {
	if len(digests) == 0 {
		return false, nil
	}
	body, err := json.Marshal(struct {
		Digests []string `json:"digests"`
	}{digests})
	if err != nil {
		return false, err
	}
	// An exact lookup should never wait for a model-sized timeout.
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	endpoint := strings.TrimRight(strings.TrimSpace(sc.BaseURL), "/") + "/v1/guard/templates/check"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	if key := strings.TrimSpace(os.Getenv("PROMPT_FILTER_SIDECAR_API_KEY")); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := promptSidecarHTTPClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, errors.New("template check unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil {
		return false, err
	}
	var result sidecarResponse
	if len(data) > 4096 || json.Unmarshal(data, &result) != nil || result.Tier != "TEMPLATE" || (result.Action != "allow" && result.Action != "block") {
		return false, errors.New("invalid template check response")
	}
	return result.Action == "block", nil
}
