package reports

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

func sampleData() *Data {
	now := time.Now().UTC()
	fin := now
	return Build(
		types.Project{ID: 1, Name: "Report Test", Environment: types.EnvStaging},
		types.Assessment{ID: 7, ProjectID: 1, Mode: "active", Status: "completed", Targets: 3, Requests: 12, StartedAt: now, FinishedAt: &fin},
		[]types.Finding{
			{ID: 1, CheckID: "HTTPS-001", Title: "Endpoint is served over plain HTTP", Severity: types.SeverityHigh, Confidence: types.ConfidenceConfirmed,
				Category: "transport", EndpointID: 1, EndpointLabel: "GET /a on h.test", ProjectID: 1, AssessmentID: 7,
				Evidence: "Request URL http://h.test/a uses an insecure scheme.", Explanation: "exp", Reproduction: "repro", Remediation: "fix", Observations: "confirmed", CreatedAt: now},
			{ID: 2, CheckID: "DISC-002", Title: "Verbose error response leaks implementation details", Severity: types.SeverityMedium, Confidence: types.ConfidenceConfirmed,
				Category: "disclosure", EndpointID: 2, EndpointLabel: "GET /b on h.test", ProjectID: 1, AssessmentID: 7,
				Evidence: "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.defghi1234567890", Explanation: "exp", Reproduction: "repro", Remediation: "fix", Observations: "confirmed", CreatedAt: now},
		},
		[]types.Endpoint{
			{ID: 1, Method: "GET", Path: "/a", Host: "h.test", AuthType: types.AuthNone, Status: "tested", RiskScore: 20},
			{ID: 2, Method: "GET", Path: "/b", Host: "h.test", AuthType: types.AuthBearer, Status: "tested", RiskScore: 8},
		},
		[]string{"h.test"},
	)
}

func TestJSONReport(t *testing.T) {
	b, err := sampleData().JSON()
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v["generator"] == nil || v["target_scope"] == nil || v["methodology"] == nil || v["limitations"] == nil {
		t.Error("required report sections missing")
	}
	findings := v["findings"].([]any)
	if len(findings) != 2 {
		t.Errorf("findings = %d", len(findings))
	}
	f0 := findings[0].(map[string]any)
	for _, key := range []string{"evidence", "explanation", "reproduction", "remediation", "severity", "endpoint", "created_at"} {
		if _, ok := f0[key]; !ok {
			t.Errorf("finding missing %q", key)
		}
	}
	if strings.Contains(string(b), "eyJhbGciOiJIUzI1NiJ9.abc.defghi") {
		t.Error("JSON report leaked a secret that must be redacted")
	}
}

func TestHTMLReport(t *testing.T) {
	html := sampleData().HTML()
	for _, want := range []string{
		"API Fortress — Security Assessment Report",
		"Target Scope",
		"Methodology",
		"Findings (2)",
		"Tested Endpoints",
		"Limitations",
		"Endpoint is served over plain HTTP",
		"h.test",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML report missing %q", want)
		}
	}
	if strings.Contains(html, "eyJhbGciOiJIUzI1NiJ9.abc.defghi") {
		t.Error("HTML report leaked a secret")
	}
	// disclaimers must be present
	if !strings.Contains(html, "not an OWASP certification") {
		t.Error("disclaimer missing")
	}
}

func TestPDFReport(t *testing.T) {
	pdf := sampleData().PDF()
	if len(pdf) < 1000 {
		t.Fatalf("PDF too small: %d bytes", len(pdf))
	}
	if !strings.HasPrefix(string(pdf[:8]), "%PDF-1.4") {
		t.Error("PDF header missing")
	}
	if !strings.Contains(string(pdf), "%%EOF") {
		t.Error("PDF EOF marker missing")
	}
	// multiple findings -> likely multi-page; at least one xref exists
	if !strings.Contains(string(pdf), "xref") {
		t.Error("xref table missing")
	}
}

func TestMethodologyAndLimitations(t *testing.T) {
	d := sampleData()
	if len(d.Methodology) < 4 {
		t.Error("methodology too thin")
	}
	if len(d.Limitations) < 4 {
		t.Error("limitations too thin")
	}
	joined := strings.Join(d.Limitations, " ")
	if !strings.Contains(joined, "not an OWASP certification") {
		t.Error("limitations must disclaim certification")
	}
}

func TestSeverityBreakdown(t *testing.T) {
	d := sampleData()
	if d.SeverityCount["high"] != 1 || d.SeverityCount["medium"] != 1 {
		t.Errorf("severity count = %v", d.SeverityCount)
	}
}

func TestEmptyFindingsReport(t *testing.T) {
	d := Build(types.Project{ID: 1, Name: "Empty", Environment: types.EnvDevelopment},
		types.Assessment{ID: 1, Mode: "passive", Status: "completed"},
		nil, nil, nil)
	if html := d.HTML(); !strings.Contains(html, "No findings were recorded") {
		t.Error("empty state missing in HTML")
	}
	pdf := d.PDF()
	if len(pdf) < 500 {
		t.Errorf("empty PDF suspiciously small: %d", len(pdf))
	}
}

func TestPDFEscapeEncodesWinAnsiSingleBytes(t *testing.T) {
	cases := map[string]string{
		"plain":         "plain",
		"a (b) \\ c":    "a \\(b\\) \\\\ c",
		"x \u00b7 y":    "x \xb7 y", // middle dot: ONE byte, not UTF-8 C2 B7
		"caf\u00e9":     "caf\xe9",
		"em\u2014dash":  "em\x97dash",
		"\u2022 bullet": "\x95 bullet",
		"\u201cq\u201d": "\x93q\x94",
		"wait\u2026":    "wait\x85",
		"cjk \u4e2d":    "cjk ?", // not representable -> '?'
		"tab\there\nnl": "tab here nl",
	}
	for in, want := range cases {
		if got := pdfEscape(in); got != want {
			t.Errorf("pdfEscape(%q) = %q, want %q", in, got, want)
		}
	}
}
