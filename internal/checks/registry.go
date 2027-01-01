// Package checks implements the defensive security checks of API Fortress.
// Every check produces evidence-backed findings and maps to an OWASP API
// Security Top 10 category where applicable.
package checks

import (
	"fmt"

	"github.com/SanwalBhatti2904/api-fortress/internal/httpclient"
	"github.com/SanwalBhatti2904/api-fortress/internal/types"
)

// Input bundles everything a check may need.
type Input struct {
	Endpoint types.Endpoint
	URL      string
	// Resp is the primary response (request WITH credentials when configured).
	Resp *httpclient.Response
	// NoAuthResp is the same request WITHOUT credentials (active mode only).
	NoAuthResp *httpclient.Response
	// OptionsResp is the response to an OPTIONS probe (active mode only).
	OptionsResp *httpclient.Response
	// RateProbe holds the conservative rate-limit verification result (active mode only).
	RateProbe *RateProbeResult
	// Schema holds the documented response schema (from OpenAPI), if any.
	Schema map[string]any
	// Settings snapshot.
	Settings types.AppSettings
	// JWTHeader/JWTPayload are decoded from a user-supplied bearer token, if any.
	JWTHeader  map[string]any
	JWTPayload map[string]any
}

// RateProbeResult summarizes the conservative rate-limit verification.
type RateProbeResult struct {
	RequestsSent     int
	Limited          bool // a 429/503 was observed
	StatusBarred     int
	RetryAfterSec    int
	RateLimitHeaders map[string]string
}

// Check is a single defensive check.
type Check interface {
	ID() string
	Title() string
	Category() string
	OWASP() string // OWASP API Security Top 10 (2023) category id, "" when N/A
	// Run inspects the input and appends findings. It must never issue
	// requests itself; extra requests are orchestrated by the engine and
	// delivered through Input.
	Run(in Input, out *[]types.Finding)
}

// Registry of all checks.
var Registry []Check

func register(c Check) { Registry = append(Registry, c) }

// finding is a helper constructor that fills required fields.
func finding(c Check, in Input, sev types.Severity, conf types.Confidence, title, evidence, explanation, reproduction, remediation string) types.Finding {
	obs := "informational"
	switch conf {
	case types.ConfidenceConfirmed:
		obs = "confirmed"
	case types.ConfidencePotential:
		obs = "potential"
	}
	return types.Finding{
		CheckID:       c.ID(),
		Title:         title,
		Severity:      sev,
		Confidence:    conf,
		Category:      c.Category(),
		EndpointID:    in.Endpoint.ID,
		EndpointLabel: fmt.Sprintf("%s %s on %s", in.Endpoint.Method, in.Endpoint.Path, in.Endpoint.Host),
		ProjectID:     in.Endpoint.ProjectID,
		Evidence:      evidence,
		Explanation:   explanation,
		Reproduction:  reproduction,
		Remediation:   remediation,
		Observations:  obs,
	}
}

func init() {
	register(httpsCheck{})
	register(certCheck{})
	register(redirectCheck{})
	register(securityHeadersCheck{})
	register(contentTypeCheck{})
	register(cookieCheck{})
	register(serverInfoCheck{})
	register(corsCheck{})
	register(errorExposureCheck{})
	register(unexpectedContentCheck{})
	register(authMissingCheck{})
	register(authConfigCheck{})
	register(jwtCheck{})
	register(methodConfigCheck{})
	register(rateLimitCheck{})
	register(schemaCheck{})
}
