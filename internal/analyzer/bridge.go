// Package analyzer is the Go bridge to the Rust response analyzer.
// It communicates over JSON stdin/stdout with the compiled binary and falls
// back to the native Go implementation when the binary is unavailable, so
// the application remains fully functional either way.
package analyzer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"sync"
)

// Request is the JSON contract with the Rust analyzer.
type Request struct {
	AnalyzeHeaders    bool            `json:"analyze_headers,omitempty"`
	AnalyzeSchema     bool            `json:"analyze_schema,omitempty"`
	AnalyzeDisclosure bool            `json:"analyze_disclosure,omitempty"`
	Response          *Response       `json:"response,omitempty"`
	Schema            json.RawMessage `json:"schema,omitempty"`
}

// Response mirrors the Rust side's HttpResponse.
type Response struct {
	StatusCode int               `json:"status_code"`
	Status     string            `json:"status"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
	URL        string            `json:"url"`
	ElapsedMs  float64           `json:"elapsed_ms"`
}

// AnalyzeResponse mirrors the Rust side's AnalyzeResponse.
type AnalyzeResponse struct {
	HeaderNotes    []HeaderNote    `json:"header_notes"`
	SchemaDiffs    []SchemaDiff    `json:"schema_diffs"`
	DisclosureHits []DisclosureHit `json:"disclosure_hits"`
	BodyStats      *BodyStats      `json:"body_stats"`
	Error          *string         `json:"error"`
}

// HeaderNote is one header observation.
type HeaderNote struct {
	Header      string `json:"header"`
	Observation string `json:"observation"`
	Detail      string `json:"detail"`
}

// SchemaDiff is one schema difference.
type SchemaDiff struct {
	Kind       string `json:"kind"`
	Path       string `json:"path"`
	Documented string `json:"documented"`
	Observed   string `json:"observed"`
}

// DisclosureHit is one disclosure marker hit.
type DisclosureHit struct {
	Marker  string `json:"marker"`
	Label   string `json:"label"`
	Excerpt string `json:"excerpt"`
}

// BodyStats summarizes the body.
type BodyStats struct {
	Bytes       int     `json:"bytes"`
	JSONValid   bool    `json:"json_valid"`
	JSONType    *string `json:"json_type"`
	FieldCount  int     `json:"field_count"`
	ArrayLength *int    `json:"array_length"`
}

// Bridge spawns the Rust binary per call (simple, stateless, no daemon).
type Bridge struct {
	BinPath string

	mu       sync.Mutex
	fallback bool // true when the binary failed and we use Go fallback
}

// New creates a bridge for the analyzer binary at path.
func New(binPath string) *Bridge { return &Bridge{BinPath: binPath} }

// Analyze runs one analysis round-trip. When the Rust binary is missing or
// fails, Analyze returns (nil, err) and callers should use the Go fallback.
func (b *Bridge) Analyze(req *Request) (*AnalyzeResponse, error) {
	if b.BinPath == "" {
		return nil, fmt.Errorf("analyzer binary not configured")
	}
	b.mu.Lock()
	fallback := b.fallback
	b.mu.Unlock()
	if fallback {
		return nil, fmt.Errorf("analyzer disabled after earlier failure")
	}
	in, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(b.BinPath)
	cmd.Stdin = bytes.NewReader(in)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		// Do not crash the app: mark fallback and continue with Go checks.
		b.mu.Lock()
		b.fallback = true
		b.mu.Unlock()
		return nil, fmt.Errorf("rust analyzer failed (%v): %s", err, errBuf.String())
	}
	var resp AnalyzeResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("rust analyzer output: %w", err)
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("rust analyzer error: %s", *resp.Error)
	}
	return &resp, nil
}

// Available reports whether the analyzer is usable.
func (b *Bridge) Available() bool {
	if b == nil || b.BinPath == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.fallback
}
