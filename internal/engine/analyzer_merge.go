package engine

import (
	"fmt"
	"sort"
	"strings"

	"github.com/SanwalBhatti2904/api-fortress/internal/analyzer"
	"github.com/SanwalBhatti2904/api-fortress/internal/checks"
	"github.com/SanwalBhatti2904/api-fortress/internal/redact"
	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

// MergeStats counts how the Rust analyzer influenced an assessment.
type MergeStats struct {
	Corroborated int `json:"corroborated"` // Go findings that gained analyzer evidence
	Added        int `json:"added"`        // new ANL-* findings the Go checks did not produce
	Calls        int `json:"calls"`        // successful analyzer round-trips
}

func (m *MergeStats) add(o MergeStats) {
	m.Corroborated += o.Corroborated
	m.Added += o.Added
	m.Calls += o.Calls
}

// headerNoteCheck maps a Rust header observation to the Go check that covers
// the same ground. Unknown observations are ignored.
func headerNoteCheck(observation string) string {
	switch observation {
	case "missing":
		return "HDR-001"
	case "weak-attributes":
		return "COOKIE-001"
	case "unsafe-cors":
		return "CORS-001"
	case "version-disclosure":
		return "DISC-001"
	case "no-rate-limit-headers":
		return "RATE-001"
	}
	return ""
}

// analyzerSeverity is the severity used when the analyzer reports something
// the Go checks did not (always "potential": it needs manual review).
func analyzerSeverity(checkID string, schemaSevere bool) types.Severity {
	switch checkID {
	case "CORS-001", "DISC-002":
		return types.SeverityMedium
	case "SCHEMA-001":
		if schemaSevere {
			return types.SeverityMedium
		}
		return types.SeverityLow
	case "RATE-001":
		return types.SeverityInfo
	}
	return types.SeverityLow
}

func trunc(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// collectAnalyzerObservations groups the analyzer response by the Go check ID
// it relates to. Lines are redacted and bounded; order is deterministic.
func collectAnalyzerObservations(r *analyzer.AnalyzeResponse) (map[string][]string, bool) {
	g := map[string][]string{}
	for _, n := range r.HeaderNotes {
		id := headerNoteCheck(n.Observation)
		if id == "" {
			continue
		}
		line := n.Header + " (" + n.Observation + ")"
		if n.Detail != "" {
			line = n.Header + ": " + trunc(redact.String(n.Detail), 160)
		}
		g[id] = append(g[id], line)
	}
	for _, h := range r.DisclosureHits {
		g["DISC-002"] = append(g["DISC-002"], h.Label+": "+trunc(redact.String(h.Excerpt), 120))
	}
	severe := false
	for _, d := range r.SchemaDiffs {
		if d.Kind == "type-mismatch" || d.Kind == "missing-field" {
			severe = true
		}
		g["SCHEMA-001"] = append(g["SCHEMA-001"], fmt.Sprintf("%s at %s (documented %s, observed %s)", d.Kind, d.Path, d.Documented, d.Observed))
	}
	return g, severe
}

// mergeAnalyzerResponse folds an analyzer response into the findings of one
// endpoint: matching Go findings gain "[Rust analyzer]" evidence, observations
// the Go checks missed become additional ANL-* findings. Pure function (no I/O)
// so it can be tested without the Rust binary.
func mergeAnalyzerResponse(r *analyzer.AnalyzeResponse, out *[]types.Finding, ep types.Endpoint, assessmentID int64) MergeStats {
	var st MergeStats
	if r == nil {
		return st
	}
	groups, severe := collectAnalyzerObservations(r)
	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		lines := groups[id]
		note := "[Rust analyzer] independently observed: " + strings.Join(lines, "; ")
		merged := false
		for i := range *out {
			if (*out)[i].CheckID == id {
				if !strings.Contains((*out)[i].Evidence, "[Rust analyzer]") {
					(*out)[i].Evidence += "\n" + note
					st.Corroborated++
				}
				merged = true
				break
			}
		}
		if merged {
			continue
		}
		title, category := id, "analysis"
		for _, c := range checks.Registry {
			if c.ID() == id {
				title, category = c.Title(), c.Category()
			}
		}
		*out = append(*out, types.Finding{
			CheckID:       "ANL-" + id,
			Title:         "Analyzer observation: " + title,
			Severity:      analyzerSeverity(id, severe),
			Confidence:    types.ConfidencePotential,
			Category:      category,
			EndpointID:    ep.ID,
			EndpointLabel: fmt.Sprintf("%s %s on %s", ep.Method, ep.Path, ep.Host),
			ProjectID:     ep.ProjectID,
			AssessmentID:  assessmentID,
			Evidence:      note,
			Explanation:   "The Rust response analyzer flagged this while the built-in Go checks for the same area (" + id + ") reported nothing on this endpoint. Treat it as a lead that needs manual review.",
			Reproduction:  "Re-issue the same request against the authorized target and inspect the response headers/body for the items listed in the evidence.",
			Remediation:   "Review the listed items and apply the remediation guidance of check " + id + " where they are confirmed.",
			Observations:  "potential",
		})
		st.Added++
	}
	return st
}
