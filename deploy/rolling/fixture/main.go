// Synthetic HTTP/SSE/WebSocket backend for the opt-in Docker release test.
// It has no database, production credentials or upstream calls.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

func main() {
	nameBytes, err := os.ReadFile("/fixture-name")
	if err != nil {
		log.Fatal(err)
	}
	name := strings.TrimSpace(string(nameBytes))
	var unhealthy atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if unhealthy.Load() {
			w.WriteHeader(503)
			return
		}
		fmt.Fprint(w, "OK")
	})
	mux.HandleFunc("/unhealthy", func(w http.ResponseWriter, r *http.Request) {
		unhealthy.Store(true)
		fmt.Fprint(w, "OK")
	})
	mux.HandleFunc("/api/admin/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("X-Admin-Key") != "synthetic-rollout" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/admin/settings":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"prompt_filter_enabled":         true,
				"prompt_filter_advanced_config": `{"template_block_enabled":true,"keyword_preblock":{"mode":"block","phrases":["fixture"],"groups":[]}}`,
			})
		case "/api/admin/prompt-filter/sidecar/status":
			fmt.Fprint(w, `{"source":"local","enabled":true,"healthy":true,"sidecar":{"template_groups":38,"template_fingerprints":55}}`)
		case "/api/admin/prompt-filter/guard-v2/execution":
			fmt.Fprint(w, `{"enabled":false,"active":false,"rules":"off","l1a":false,"l1b":"third_party","revision":0,"degraded":0}`)
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, name)
	})
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		f := w.(http.Flusher)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for n := 0; ; n++ {
			if _, err := fmt.Fprintf(w, "data: %s-%d\n\n", name, n); err != nil {
				return
			}
			f.Flush()
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
			}
		}
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			kind, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(kind, append([]byte(name+":"), data...)); err != nil {
				return
			}
		}
	})
	log.Fatal(http.ListenAndServe(":8080", mux))
}
