// Package redact implements defense-in-depth secret redaction used across
// logs, findings, evidence, reports and the UI.
package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	// bearer tokens, JWTs and similar long opaque tokens
	jwtRe = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b`)
	// Authorization header values
	authHeaderRe = regexp.MustCompile(`(?i)(authorization\s*:\s*)(\S+(?:\s+\S+)?)(\r?\n|$)`)
	// Generic "Bearer/Basic/token ..." assignments
	bearerAssignRe = regexp.MustCompile(`(?i)\b(bearer|basic)\s+([A-Za-z0-9_\-.+/=]{6,})`)
	// api key style assignments: apikey=..., api_key: ..., "X-API-Key": "value"
	apiKeyAssignRe = regexp.MustCompile(`(?i)"?((?:x-)?api[_-]?key|apikey|access[_-]?token|secret|password|passwd|pwd|token)"?\s*[:=]\s*"?([^\s",;\\}{]{4,})"?`)
	// Set-Cookie values (mask cookie payload)
	cookieRe = regexp.MustCompile(`(?i)(set-cookie\s*:\s*)([^;\r\n]+)`)
	// long hex strings (32+) - could be secrets/hashes of secrets
	longHexRe = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
	// long base64ish blobs
	longB64Re = regexp.MustCompile(`\b[A-Za-z0-9+/]{40,}={0,2}\b`)
)

// mask keeps the first 4 characters and a short tail, masking the middle.
func mask(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 6 {
		return strings.Repeat("*", len(s))
	}
	tail := ""
	if len(s) > 12 {
		tail = s[len(s)-2:]
	}
	return s[:4] + "****" + tail
}

// String redacts common secret formats from arbitrary text.
func String(s string) string {
	s = jwtRe.ReplaceAllString(s, "eyJ****")
	s = authHeaderRe.ReplaceAllString(s, "${1}[REDACTED]")
	// assignment-style secrets: api_key=..., "X-API-Key": "...", password: ...
	s = apiKeyAssignRe.ReplaceAllStringFunc(s, func(m string) string {
		// find the separator (first ':' or '=' outside quotes)
		sepIdx := -1
		for i := 0; i < len(m); i++ {
			if m[i] == ':' || m[i] == '=' {
				sepIdx = i
				break
			}
		}
		if sepIdx < 0 {
			return m
		}
		key := m[:sepIdx]
		sep := string(m[sepIdx])
		val := strings.Trim(m[sepIdx+1:], `"`)
		return key + sep + " " + mask(strings.TrimSpace(val))
	})
	s = cookieRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = longHexRe.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) >= 32 {
			return mask(m)
		}
		return m
	})
	s = longB64Re.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) >= 40 {
			return mask(m)
		}
		return m
	})
	return s
}

// HeaderValue redacts a potentially sensitive header value for display.
func HeaderValue(name, value string) string {
	switch strings.ToLower(name) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie":
		return "[REDACTED]"
	case "x-api-key", "x-auth-token", "x-access-token", "x-session-token", "x-csrf-token":
		return "[REDACTED]"
	default:
		return String(value)
	}
}

// SetCookie masks cookie payloads while keeping attributes.
func SetCookie(raw string) string {
	parts := strings.SplitN(raw, ";", 2)
	if len(parts) == 0 {
		return "[REDACTED]"
	}
	name := parts[0]
	if idx := strings.Index(name, "="); idx >= 0 {
		return name[:idx+1] + "[REDACTED]" + rest(parts)
	}
	return "[REDACTED]" + rest(parts)
}

func rest(parts []string) string {
	if len(parts) > 1 {
		return ";" + parts[1]
	}
	return ""
}

// Fingerprint returns a short non-reversible identifier for a secret.
// It lets the UI show "same token as last time" without storing the token.
func Fingerprint(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])[:12]
}

// Hint produces a masked display hint (first chars only).
func Hint(secret string) string { return mask(secret) }
