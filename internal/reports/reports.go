// Package reports generates HTML, JSON and PDF assessment reports locally.
// The PDF generator is dependency-free: it writes PDF syntax directly,
// embeds a Type1 base font subset and handles text wrapping itself.
package reports

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/SanwalBhatti2904/api-fortress/internal/redact"
	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

// Data is everything a report needs.
type Data struct {
	GeneratedAt   time.Time
	Project       types.Project
	Assessment    types.Assessment
	Findings      []types.Finding
	Endpoints     []types.Endpoint
	Targets       []string
	Methodology   []string
	Limitations   []string
	SeverityCount map[string]int
}

// Build assembles report data with methodology and limitations text.
func Build(project types.Project, assessment types.Assessment, findings []types.Finding, endpoints []types.Endpoint, targets []string) *Data {
	d := &Data{
		GeneratedAt:   time.Now().UTC(),
		Project:       project,
		Assessment:    assessment,
		Findings:      findings,
		Endpoints:     endpoints,
		Targets:       targets,
		SeverityCount: map[string]int{},
	}
	for _, f := range findings {
		d.SeverityCount[string(f.Severity)]++
	}
	mode := assessment.Mode
	d.Methodology = []string{
		fmt.Sprintf("Assessment mode: %s. %s", mode, modeDescription(mode)),
		"Scope: only hosts explicitly authorized in the project target list were contacted; all other destinations are blocked before any network request is issued.",
		"Transport: requests were sent with a bounded HTTP client (timeouts, per-host pacing, total request budget, capped concurrency).",
		"Checks: TLS/HTTPS configuration, security headers, content handling, cookies, CORS, authentication enforcement and configuration, JWT claim inspection (local decode only, no signature forgery), conservative rate-limit verification, HTTP method exposure, server/error information disclosure and documented-schema comparison.",
		"Analysis: responses were analyzed locally by the embedded Rust analyzer and Go check engine; no data left the machine running API Fortress.",
	}
	d.Limitations = []string{
		"This is a point-in-time assessment of externally observable configuration; it cannot prove the absence of vulnerabilities.",
		"Checks marked 'potential' require manual confirmation; absence of headers does not prove absence of a control (e.g. an invisible rate limiter).",
		"Schema comparison only covers success responses with a documented OpenAPI schema.",
		"Rate-limit verification is deliberately conservative and stops at the first protective response; it does not attempt to exhaust any quota.",
		"This report is not an OWASP certification, audit or guarantee of security.",
	}
	return d
}

func modeDescription(mode string) string {
	if mode == "active" {
		return "Authorized requests were sent to the in-scope endpoints to verify observable behavior."
	}
	return "No requests were sent; findings are derived from imported specifications and stored configuration only."
}

// ---------- JSON report ----------

// JSON renders the report as indented JSON.
func (d *Data) JSON() ([]byte, error) {
	type jFinding struct {
		ID           int64     `json:"id"`
		CheckID      string    `json:"check_id"`
		Title        string    `json:"title"`
		Severity     string    `json:"severity"`
		Confidence   string    `json:"confidence"`
		Observation  string    `json:"observation"`
		Category     string    `json:"category"`
		Endpoint     string    `json:"endpoint"`
		Evidence     string    `json:"evidence"`
		Explanation  string    `json:"explanation"`
		Reproduction string    `json:"reproduction"`
		Remediation  string    `json:"remediation"`
		CreatedAt    time.Time `json:"created_at"`
	}
	type jEndpoint struct {
		ID        int64  `json:"id"`
		Method    string `json:"method"`
		Path      string `json:"path"`
		Host      string `json:"host"`
		AuthType  string `json:"auth_type"`
		Status    string `json:"status"`
		RiskScore int    `json:"risk_score"`
	}
	type report struct {
		Generator         string           `json:"generator"`
		GeneratedAt       time.Time        `json:"generated_at"`
		Project           types.Project    `json:"project"`
		Assessment        types.Assessment `json:"assessment"`
		TargetScope       []string         `json:"target_scope"`
		Methodology       []string         `json:"methodology"`
		Findings          []jFinding       `json:"findings"`
		Endpoints         []jEndpoint      `json:"endpoints"`
		SeverityBreakdown map[string]int   `json:"severity_breakdown"`
		Limitations       []string         `json:"limitations"`
		Disclaimer        string           `json:"disclaimer"`
	}
	r := report{
		Generator:         "API Fortress 1.0 (local report generator)",
		GeneratedAt:       d.GeneratedAt,
		Project:           d.Project,
		Assessment:        d.Assessment,
		TargetScope:       d.Targets,
		Methodology:       d.Methodology,
		SeverityBreakdown: d.SeverityCount,
		Limitations:       d.Limitations,
		Disclaimer:        "This report is provided for defensive security purposes. It is not an OWASP certification and not a guarantee of security.",
	}
	for _, f := range d.Findings {
		r.Findings = append(r.Findings, jFinding{
			ID: f.ID, CheckID: f.CheckID, Title: f.Title, Severity: string(f.Severity),
			Confidence: string(f.Confidence), Observation: f.Observations, Category: f.Category,
			Endpoint: f.EndpointLabel, Evidence: redact.String(f.Evidence), Explanation: f.Explanation,
			Reproduction: f.Reproduction, Remediation: f.Remediation, CreatedAt: f.CreatedAt,
		})
	}
	for _, e := range d.Endpoints {
		r.Endpoints = append(r.Endpoints, jEndpoint{
			ID: e.ID, Method: e.Method, Path: e.Path, Host: e.Host,
			AuthType: string(e.AuthType), Status: e.Status, RiskScore: e.RiskScore,
		})
	}
	return json.MarshalIndent(r, "", "  ")
}

// ---------- HTML report ----------

// HTML renders a self-contained dark-themed HTML report.
func (d *Data) HTML() string {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>API Fortress Report — `)
	b.WriteString(esc(d.Project.Name))
	b.WriteString(`</title>
<style>
:root{--bg:#0b1020;--panel:#121a33;--panel2:#0e1526;--line:#26324f;--text:#dbe4ff;--muted:#8fa0c9;--accent:#4cc9f0;--crit:#ff5470;--high:#ff9f43;--med:#fdd835;--low:#7bd88f;--info:#8fa0c9}
*{box-sizing:border-box}
body{margin:0;font:15px/1.6 "Segoe UI",system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text)}
.wrap{max-width:960px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 12px;color:var(--accent)}
.meta{color:var(--muted);font-size:13px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:12px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.kpi{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:14px;text-align:center}
.kpi .n{font-size:26px;font-weight:700}.kpi .l{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}
table{width:100%;border-collapse:collapse;font-size:13px}
th{color:var(--muted);text-align:left;font-weight:600;padding:8px 10px;border-bottom:1px solid var(--line)}
td{padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
.sev{display:inline-block;padding:2px 10px;border-radius:20px;font-size:11px;font-weight:700;text-transform:uppercase}
.sev.critical{background:rgba(255,84,112,.15);color:var(--crit)}.sev.high{background:rgba(255,159,67,.15);color:var(--high)}
.sev.medium{background:rgba(253,216,53,.15);color:var(--med)}.sev.low{background:rgba(123,216,143,.15);color:var(--low)}
.sev.info{background:rgba(143,160,201,.15);color:var(--info)}
ul{margin:6px 0;padding-left:20px}
.f{border-left:3px solid var(--line)}
.f.critical{border-left-color:var(--crit)}.f.high{border-left-color:var(--high)}.f.medium{border-left-color:var(--med)}.f.low{border-left-color:var(--low)}
.f h3{margin:0 0 2px;font-size:15px}
.f .meta{margin-bottom:8px}
footer{margin-top:40px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:16px}
@media print{body{background:#fff;color:#111}.card{border-color:#ccc}}
</style>
</head>
<body><div class="wrap">
<h1>API Fortress — Security Assessment Report</h1>
<div class="meta">Project `)
	b.WriteString(esc(d.Project.Name))
	b.WriteString(" · Environment ")
	b.WriteString(esc(string(d.Project.Environment)))
	b.WriteString(" · Generated ")
	b.WriteString(d.GeneratedAt.Format("2006-01-02 15:04 UTC"))
	b.WriteString(`</div>`)

	// KPIs
	total := len(d.Findings)
	b.WriteString(`<div class="grid" style="margin-top:20px">`)
	b.WriteString(kpi(fmt.Sprint(d.Assessment.Targets), "Endpoints assessed"))
	b.WriteString(kpi(fmt.Sprint(d.Assessment.Requests), "Requests sent"))
	b.WriteString(kpi(fmt.Sprint(total), "Findings"))
	b.WriteString(kpi(fmt.Sprint(d.SeverityCount["critical"]), "Critical"))
	b.WriteString(kpi(fmt.Sprint(d.SeverityCount["high"]), "High"))
	b.WriteString(`</div>`)

	// Scope
	b.WriteString(`<h2>Target Scope</h2><div class="card"><ul>`)
	for _, t := range d.Targets {
		b.WriteString("<li>" + esc(t) + "</li>")
	}
	if len(d.Targets) == 0 {
		b.WriteString("<li>No authorized targets configured</li>")
	}
	b.WriteString(`</ul><div class="meta">Requests to hosts outside this list are blocked by the authorization boundary before leaving the machine.</div></div>`)

	// Methodology
	b.WriteString(`<h2>Methodology</h2><div class="card"><ul>`)
	for _, m := range d.Methodology {
		b.WriteString("<li>" + esc(m) + "</li>")
	}
	b.WriteString(`</ul></div>`)

	// Findings
	b.WriteString(`<h2>Findings (`)
	b.WriteString(fmt.Sprint(total))
	b.WriteString(`)</h2>`)
	if total == 0 {
		b.WriteString(`<div class="card">No findings were recorded in this assessment. This does not guarantee the absence of vulnerabilities.</div>`)
	}
	for _, f := range d.Findings {
		b.WriteString(`<div class="card f `)
		b.WriteString(string(f.Severity))
		b.WriteString(`"><h3>#`)
		b.WriteString(fmt.Sprint(f.ID))
		b.WriteString(" · ")
		b.WriteString(esc(f.Title))
		b.WriteString(`</h3><div class="meta">`)
		b.WriteString(`<span class="sev ` + string(f.Severity) + `">` + string(f.Severity) + `</span> · `)
		b.WriteString(esc(f.CheckID) + " · " + esc(f.Category) + " · " + esc(f.EndpointLabel) + " · " + f.CreatedAt.Format("2006-01-02 15:04 UTC") + `</div>`)
		b.WriteString(`<p><b>Evidence.</b> ` + esc(redact.String(f.Evidence)) + `</p>`)
		b.WriteString(`<p><b>Explanation.</b> ` + esc(f.Explanation) + `</p>`)
		b.WriteString(`<p><b>Reproduction.</b> ` + esc(f.Reproduction) + `</p>`)
		b.WriteString(`<p><b>Remediation.</b> ` + esc(f.Remediation) + `</p></div>`)
	}

	// Endpoints
	b.WriteString(`<h2>Tested Endpoints</h2><div class="card" style="overflow-x:auto"><table><tr><th>Method</th><th>Path</th><th>Host</th><th>Auth</th><th>Status</th><th>Risk</th></tr>`)
	for _, e := range d.Endpoints {
		b.WriteString("<tr><td>" + esc(e.Method) + "</td><td>" + esc(e.Path) + "</td><td>" + esc(e.Host) + "</td><td>" + esc(string(e.AuthType)) + "</td><td>" + esc(e.Status) + "</td><td>" + fmt.Sprint(e.RiskScore) + "</td></tr>")
	}
	b.WriteString(`</table></div>`)

	// Limitations
	b.WriteString(`<h2>Limitations</h2><div class="card"><ul>`)
	for _, l := range d.Limitations {
		b.WriteString("<li>" + esc(l) + "</li>")
	}
	b.WriteString(`</ul></div>`)

	b.WriteString(`<footer>Generated locally by API Fortress. All analysis was performed on this machine; no data was uploaded. This report is not an OWASP certification and not a guarantee of security.</footer>
</div></body></html>`)
	return b.String()
}

func kpi(n, l string) string {
	return `<div class="kpi"><div class="n">` + esc(n) + `</div><div class="l">` + esc(l) + `</div></div>`
}

func esc(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;")
	return r.Replace(s)
}
