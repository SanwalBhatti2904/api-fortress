package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/SanwalBhatti2904/api-fortress/internal/analyzer"
	"github.com/SanwalBhatti2904/api-fortress/internal/storage"
	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

func TestMergeAnalyzerResponsePure(t *testing.T) {
	ep := types.Endpoint{ID: 7, ProjectID: 1, Method: "GET", Path: "/x", Host: "h"}
	out := []types.Finding{
		{CheckID: "HDR-001", EndpointID: 7, Evidence: "missing: CSP"},
		{CheckID: "DISC-001", EndpointID: 7, Evidence: "Server: nginx/1.24.0"},
	}
	resp := &analyzer.AnalyzeResponse{
		HeaderNotes: []analyzer.HeaderNote{
			{Header: "content-security-policy", Observation: "missing", Detail: "no CSP"},
			{Header: "server", Observation: "version-disclosure", Detail: "nginx/1.24.0"},
			{Header: "access-control-allow-origin", Observation: "unsafe-cors", Detail: "* with credentials"},
			{Header: "whatever", Observation: "unknown-kind"},
		},
		DisclosureHits: []analyzer.DisclosureHit{{Marker: "Traceback", Label: "stack trace", Excerpt: "Traceback (most recent call last) token=abc123SECRET"}},
		SchemaDiffs:    []analyzer.SchemaDiff{{Kind: "type-mismatch", Path: "$.total", Documented: "integer", Observed: "string"}},
	}
	st := mergeAnalyzerResponse(resp, &out, ep, 99)

	if st.Corroborated != 2 {
		t.Errorf("corroborated = %d, want 2 (HDR-001, DISC-001)", st.Corroborated)
	}
	if st.Added != 3 {
		t.Errorf("added = %d, want 3 (CORS-001, DISC-002, SCHEMA-001)", st.Added)
	}
	if !strings.Contains(out[0].Evidence, "[Rust analyzer]") || !strings.Contains(out[1].Evidence, "nginx/1.24.0") {
		t.Errorf("existing findings were not enriched: %q / %q", out[0].Evidence, out[1].Evidence)
	}
	ids := map[string]types.Finding{}
	for _, f := range out {
		ids[f.CheckID] = f
	}
	for _, id := range []string{"ANL-CORS-001", "ANL-DISC-002", "ANL-SCHEMA-001"} {
		f, ok := ids[id]
		if !ok {
			t.Fatalf("missing added finding %s (have %v)", id, keys(ids))
		}
		if f.AssessmentID != 99 || f.EndpointID != 7 || f.Confidence != types.ConfidencePotential {
			t.Errorf("%s has wrong metadata: %+v", id, f)
		}
	}
	if ids["ANL-SCHEMA-001"].Severity != types.SeverityMedium {
		t.Errorf("type-mismatch schema diff should be medium")
	}
	if strings.Contains(ids["ANL-DISC-002"].Evidence, "abc123SECRET") {
		t.Errorf("secret leaked into analyzer evidence: %s", ids["ANL-DISC-002"].Evidence)
	}
	// idempotent: merging the same response again must not duplicate evidence
	before := out[0].Evidence
	mergeAnalyzerResponse(resp, &out, ep, 99)
	if out[0].Evidence != before {
		t.Errorf("evidence duplicated on second merge")
	}
}

func keys(m map[string]types.Finding) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}

func TestMergeNilAndEmptyResponses(t *testing.T) {
	var out []types.Finding
	if st := mergeAnalyzerResponse(nil, &out, types.Endpoint{}, 1); st != (MergeStats{}) || len(out) != 0 {
		t.Fatal("nil response must be a no-op")
	}
	if st := mergeAnalyzerResponse(&analyzer.AnalyzeResponse{}, &out, types.Endpoint{}, 1); st != (MergeStats{}) || len(out) != 0 {
		t.Fatal("empty response must be a no-op")
	}
}

func analyzerStats(t *testing.T, a *types.Assessment) map[string]any {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal([]byte(a.ConfigJSON), &cfg); err != nil {
		t.Fatalf("config json: %v (%q)", err, a.ConfigJSON)
	}
	m, _ := cfg["analyzer"].(map[string]any)
	if m == nil {
		t.Fatalf("assessment config has no analyzer section: %s", a.ConfigJSON)
	}
	return m
}

// A fake analyzer binary proves the Go<->analyzer path end to end on any
// POSIX system: its canned answer must show up in stored findings.
func TestFakeAnalyzerBinaryInfluencesAssessment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX shell script as the fake analyzer")
	}
	script := filepath.Join(t.TempDir(), "fake-analyzer.sh")
	canned := `{"header_notes":[{"header":"server","observation":"version-disclosure","detail":"FAKE-ANALYZER-MARKER nginx/1.24.0"}],"schema_diffs":[],"disclosure_hits":[{"marker":"Traceback","label":"stack trace","excerpt":"FAKE-DISCLOSURE-HIT"}],"body_stats":null,"error":null}`
	os.WriteFile(script, []byte("#!/bin/sh\ncat >/dev/null\nprintf '%s' '"+canned+"'\n"), 0o755)

	store, eng, p, srv := setupEngine(t)
	eng.bridge = analyzer.New(script)
	a := runAssessment(t, store, eng, p, srv.URL, activeCfg(p))
	if a.Status != "completed" {
		t.Fatalf("status %s (%s)", a.Status, a.Error)
	}
	findings, _ := store.ListFindings(storage.FindingFilter{AssessmentID: a.ID, Limit: 500})
	corroborated, added := 0, 0
	for _, f := range findings {
		if strings.Contains(f.Evidence, "FAKE-ANALYZER-MARKER") && f.CheckID == "DISC-001" {
			corroborated++
		}
		if f.CheckID == "ANL-DISC-002" && strings.Contains(f.Evidence, "FAKE-DISCLOSURE-HIT") {
			added++
		}
	}
	if corroborated == 0 || added == 0 {
		t.Fatalf("analyzer output not merged into findings (corroborated=%d added=%d of %d findings)", corroborated, added, len(findings))
	}
	st := analyzerStats(t, a)
	if st["active"] != true || st["calls"].(float64) < 1 || st["added"].(float64) < 1 {
		t.Errorf("analyzer stats wrong: %v", st)
	}
}

// Without an analyzer the very same assessment carries no analyzer evidence.
func TestNoAnalyzerMeansNoAnalyzerEvidence(t *testing.T) {
	store, eng, p, srv := setupEngine(t)
	a := runAssessment(t, store, eng, p, srv.URL, activeCfg(p))
	findings, _ := store.ListFindings(storage.FindingFilter{AssessmentID: a.ID, Limit: 500})
	for _, f := range findings {
		if strings.Contains(f.Evidence, "[Rust analyzer]") || strings.HasPrefix(f.CheckID, "ANL-") {
			t.Fatalf("unexpected analyzer-derived finding without analyzer: %s", f.CheckID)
		}
	}
	if st := analyzerStats(t, a); st["active"] != false {
		t.Errorf("analyzer must be reported inactive: %v", st)
	}
}

// Runs against the real compiled Rust binary when it has been built
// (cargo build --release in rust-analyzer/); skipped otherwise.
func TestRealRustAnalyzerInfluencesAssessment(t *testing.T) {
	bin := os.Getenv("APIFORTRESS_ANALYZER_BIN")
	if bin == "" {
		bin = filepath.Join("..", "..", "rust-analyzer", "target", "release", "apifortress-analyzer")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("Rust analyzer binary not built (%s): run `cargo build --release` in rust-analyzer/", bin)
	}
	store, eng, p, srv := setupEngine(t)
	eng.bridge = analyzer.New(bin)
	a := runAssessment(t, store, eng, p, srv.URL, activeCfg(p))
	if a.Status != "completed" {
		t.Fatalf("status %s (%s)", a.Status, a.Error)
	}
	findings, _ := store.ListFindings(storage.FindingFilter{AssessmentID: a.ID, Limit: 500})
	tagged := 0
	for _, f := range findings {
		if strings.Contains(f.Evidence, "[Rust analyzer]") {
			tagged++
		}
	}
	if tagged == 0 {
		t.Fatal("real Rust analyzer ran but nothing was merged into findings")
	}
	st := analyzerStats(t, a)
	if st["calls"].(float64) < 1 || st["corroborated"].(float64)+st["added"].(float64) < 1 {
		t.Errorf("analyzer stats: %v", st)
	}
	t.Logf("real Rust analyzer: %d findings carry analyzer evidence; stats=%v", tagged, st)
}
