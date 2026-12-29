// Package types defines the shared domain model for API Fortress.
package types

import "time"

// Severity classifies the impact of a security finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// OrderedSeverities lists severities from most to least severe.
var OrderedSeverities = []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}

// Confidence distinguishes confirmed observations from potential risks.
type Confidence string

const (
	ConfidenceConfirmed Confidence = "confirmed" // directly observed in a response
	ConfidencePotential Confidence = "potential" // likely risk, needs manual review
	ConfidenceInfo      Confidence = "info"      // informational note
)

// Environment labels for API projects.
type Environment string

const (
	EnvDevelopment Environment = "development"
	EnvStaging     Environment = "staging"
	EnvProduction  Environment = "production"
)

// Environments is the fixed list of environment labels.
var Environments = []Environment{EnvDevelopment, EnvStaging, EnvProduction}

// Project is a user-created group of authorized API targets and assessments.
type Project struct {
	ID          int64       `json:"id"`
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Environment Environment `json:"environment"`
	CreatedAt   time.Time   `json:"created_at"`
	UpdatedAt   time.Time   `json:"updated_at"`
}

// AuthType describes how an endpoint authenticates requests.
type AuthType string

const (
	AuthNone    AuthType = "none"
	AuthBearer  AuthType = "bearer"
	AuthAPIKey  AuthType = "api_key"
	AuthBasic   AuthType = "basic"
	AuthUnknown AuthType = "unknown"
)

// Endpoint is a single inventoried API operation.
type Endpoint struct {
	ID             int64      `json:"id"`
	ProjectID      int64      `json:"project_id"`
	Host           string     `json:"host"`
	Scheme         string     `json:"scheme"` // https (default) | http
	Method         string     `json:"method"`
	Path           string     `json:"path"`
	Group          string     `json:"group,omitempty"`
	AuthType       AuthType   `json:"auth_type"`
	Status         string     `json:"status"` // pending | tested | error
	LastTested     *time.Time `json:"last_tested,omitempty"`
	RiskScore      int        `json:"risk_score"`       // 0..100
	LastStatusCode int        `json:"last_status_code"` // HTTP status of the last active probe; 0 = never observed
	SchemaJSON     string     `json:"schema,omitempty"`
	Source         string     `json:"source"` // manual | openapi | swagger | discovery
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// Finding is a single security observation produced by a check.
type Finding struct {
	ID            int64      `json:"id"`
	CheckID       string     `json:"check_id"`
	Title         string     `json:"title"`
	Severity      Severity   `json:"severity"`
	Confidence    Confidence `json:"confidence"`
	Category      string     `json:"category"`
	EndpointID    int64      `json:"endpoint_id"`
	EndpointLabel string     `json:"endpoint_label"` // "GET /path on host"
	ProjectID     int64      `json:"project_id"`
	AssessmentID  int64      `json:"assessment_id"`
	Evidence      string     `json:"evidence"`
	Explanation   string     `json:"explanation"`
	Reproduction  string     `json:"reproduction"`
	Remediation   string     `json:"remediation"`
	Observations  string     `json:"observations"` // confirmed | potential | informational
	CreatedAt     time.Time  `json:"created_at"`
}

// Assessment is one audit run against a set of endpoints.
type Assessment struct {
	ID         int64      `json:"id"`
	ProjectID  int64      `json:"project_id"`
	Mode       string     `json:"mode"`     // passive | active
	Status     string     `json:"status"`   // running | completed | cancelled | failed
	Progress   float64    `json:"progress"` // 0..100
	Targets    int        `json:"targets"`
	Requests   int        `json:"requests"`
	Findings   int        `json:"findings"`
	StartedBy  string     `json:"started_by"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	ConfigJSON string     `json:"config,omitempty"`
	Error      string     `json:"error,omitempty"`
}

// SecretRef references a stored (encrypted) credential by name only.
type SecretRef struct {
	ID        int64     `json:"id"`
	ProjectID int64     `json:"project_id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"` // bearer | api_key_header | api_key_query | basic_user
	Ref       string    `json:"ref"`  // display reference like "bearer:project-1:name" (never the value)
	Hint      string    `json:"hint"` // masked hint e.g. "eyJh****"
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AppSettings are user-configurable application options.
type AppSettings struct {
	Theme                string `json:"theme"` // dark | light | system
	DefaultMode          string `json:"default_mode"`
	MaxConcurrency       int    `json:"max_concurrency"`
	RequestTimeoutSec    int    `json:"request_timeout_sec"`
	MaxRequestsPerRun    int    `json:"max_requests_per_run"`
	ReqDelayMs           int    `json:"request_delay_ms"`
	RateProbeCount       int    `json:"rate_probe_count"`
	AllowPrivateNetworks bool   `json:"allow_private_networks"`
	VerifyTLS            bool   `json:"verify_tls"`
	DataRetentionDays    int    `json:"data_retention_days"`
	RedactSeverities     string `json:"redact_severities"` // "all"
}

// DefaultSettings returns safe defaults.
func DefaultSettings() AppSettings {
	return AppSettings{
		Theme:                "dark",
		DefaultMode:          "passive",
		MaxConcurrency:       4,
		RequestTimeoutSec:    15,
		MaxRequestsPerRun:    400,
		ReqDelayMs:           150,
		RateProbeCount:       8,
		AllowPrivateNetworks: false,
		VerifyTLS:            true,
		DataRetentionDays:    90,
		RedactSeverities:     "all",
	}
}

// Stats bundles dashboard aggregates.
type DashboardStats struct {
	Projects           int            `json:"projects"`
	Endpoints          int            `json:"endpoints"`
	Assessments        int            `json:"assessments"`
	Findings           int            `json:"findings"`
	FindingsBySeverity map[string]int `json:"findings_by_severity"`
	AuthTypes          map[string]int `json:"auth_types"`
	StatusDist         map[string]int `json:"status_dist"`
	HTTPStatusDist     map[string]int `json:"http_status_dist"` // 2xx/3xx/4xx/5xx of the last probe per endpoint; "none" = never probed
	RecentRuns         []Assessment   `json:"recent_runs"`
	TopRiskHosts       []HostRisk     `json:"top_risk_hosts"`
	Trend              []TrendPoint   `json:"trend"` // assessments + findings per day
	RequestsTotal      int            `json:"requests_total"`
	LastAssessmentAt   *time.Time     `json:"last_assessment_at,omitempty"`
}

// HostRisk ranks hosts by their finding profile.
type HostRisk struct {
	Host         string     `json:"host"`
	Endpoints    int        `json:"endpoints"`
	Findings     int        `json:"findings"`
	Critical     int        `json:"critical"`
	High         int        `json:"high"`
	Medium       int        `json:"medium"`
	Low          int        `json:"low"`
	Info         int        `json:"info"`
	RiskScore    int        `json:"risk_score"`
	RiskClass    string     `json:"risk_class"` // critical | high | medium | low | minimal
	LastAssessed *time.Time `json:"last_assessed,omitempty"`
	AuthTypes    []string   `json:"auth_types"`
}

// TrendPoint is a single day in the activity trend.
type TrendPoint struct {
	Day         string `json:"day"`
	Assessments int    `json:"assessments"`
	Findings    int    `json:"findings"`
}

// RiskClassFromSeverity computes a host risk class label.
func RiskClass(score int) string {
	switch {
	case score >= 75:
		return "critical"
	case score >= 50:
		return "high"
	case score >= 25:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "minimal"
	}
}
