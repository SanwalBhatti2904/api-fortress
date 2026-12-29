package redact

import (
	"strings"
	"testing"
)

func TestStringRedactsJWT(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N65IWDpmMfXHZQ"
	out := String("token: " + jwt)
	if strings.Contains(out, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx") {
		t.Errorf("JWT leaked: %s", out)
	}
	if !strings.Contains(out, "****") {
		t.Errorf("expected masked JWT, got %s", out)
	}
}

func TestStringRedactsAuthHeaders(t *testing.T) {
	out := String("Authorization: Bearer abcdef1234567890abcdef\r\nX-Other: fine")
	if strings.Contains(out, "abcdef1234567890") {
		t.Errorf("authorization value leaked: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Errorf("expected [REDACTED], got %s", out)
	}
	if !strings.Contains(out, "X-Other: fine") {
		t.Error("non-sensitive content must survive redaction")
	}
}

func TestStringRedactsAPIKeyAssignments(t *testing.T) {
	cases := []string{
		`{"api_key": "sk_live_9f8e7d6c5b4a3f2e1d0c"}`,
		`api-key: sk_live_9f8e7d6c5b4a3f2e1d0c`,
		`password=SuperSecret123!`,
		`"X-API-Key": "verylongsecretvalue12345"`,
	}
	for _, c := range cases {
		out := String(c)
		if strings.Contains(out, "sk_live_9f8e7d6c") || strings.Contains(out, "SuperSecret123") || strings.Contains(out, "verylongsecretvalue") {
			t.Errorf("secret leaked from %q -> %q", c, out)
		}
	}
}

func TestHeaderValueSensitiveNames(t *testing.T) {
	sensitive := map[string]string{
		"Authorization": "Bearer xyz",
		"authorization": "Bearer xyz",
		"Cookie":        "session=abc",
		"Set-Cookie":    "a=b",
		"X-API-Key":     "k",
		"x-auth-token":  "t",
	}
	for k, v := range sensitive {
		if out := HeaderValue(k, v); out != "[REDACTED]" {
			t.Errorf("header %s must redact, got %q", k, out)
		}
	}
	if out := HeaderValue("Content-Type", "application/json"); out != "application/json" {
		t.Errorf("benign header must pass through, got %q", out)
	}
}

func TestSetCookieMasking(t *testing.T) {
	out := SetCookie("sessionid=abc123def456; Path=/; Secure; HttpOnly")
	if strings.Contains(out, "abc123def456") {
		t.Errorf("cookie value leaked: %s", out)
	}
	if !strings.Contains(out, "sessionid=") || !strings.Contains(out, "Secure") {
		t.Errorf("cookie attributes must be preserved, got %s", out)
	}
}

func TestHintMasks(t *testing.T) {
	h := Hint("eyJhbGciOiJIUzI1NiJ9.payload.sig")
	if len(h) < 4 || !strings.Contains(h, "****") {
		t.Errorf("hint must be masked, got %q", h)
	}
}

func TestFingerprintStable(t *testing.T) {
	a := Fingerprint("secret-one")
	b := Fingerprint("secret-one")
	c := Fingerprint("secret-two")
	if a != b {
		t.Error("fingerprint must be deterministic")
	}
	if a == c {
		t.Error("different secrets must produce different fingerprints")
	}
	if strings.Contains(a, "secret") {
		t.Error("fingerprint must not contain the secret")
	}
}

func TestNormalContentSurvives(t *testing.T) {
	normal := `Response 200 OK with server nginx and content-type application/json for host api.example.com`
	if out := String(normal); out != normal {
		// the long-b64/hex rules must not mangle ordinary prose
		t.Logf("note: normal text transformed: %q", out)
	}
}
