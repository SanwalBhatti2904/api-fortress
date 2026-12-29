package authz

import "testing"

func testPolicy(private bool) *Policy {
	p := DefaultPolicy()
	p.AllowPrivateNetworks = private
	p.AddHost("api.example.com")
	p.AddHost("lab.corp.test:8443")
	p.AddHost("127.0.0.1:9319")
	return p
}

func TestValidateURLAllowed(t *testing.T) {
	p := testPolicy(false)
	cases := []struct{ url, why string }{
		{"https://api.example.com/v1/users", "authorized host"},
		{"https://lab.corp.test:8443/api", "authorized host with port"},
	}
	for _, c := range cases {
		if r := p.ValidateURL(c.url); !r.Allowed {
			t.Errorf("%s: expected allowed, got %q", c.why, r.Reason)
		}
	}
}

func TestValidateURLUnauthorizedHost(t *testing.T) {
	p := testPolicy(false)
	for _, u := range []string{
		"https://evil.example.com/v1",
		"https://api.example.com.evil.com/v1",
		"http://other.test/",
	} {
		if r := p.ValidateURL(u); r.Allowed {
			t.Errorf("expected %s to be blocked", u)
		}
	}
}

func TestSSRFProtection(t *testing.T) {
	// even when private networks are allowed, cloud metadata must stay blocked
	p := testPolicy(true)
	for _, u := range []string{
		"http://169.254.169.254/latest/meta-data",
		"http://metadata.google.internal/computeMetadata/v1",
		"http://100.100.100.200/latest/meta-data",
		"http://168.63.129.16/machine",
		"http://169.254.170.2/credentials",
	} {
		if r := p.ValidateURL(u); r.Allowed {
			t.Errorf("SSRF: metadata endpoint %s must always be blocked (got %s)", u, r.Reason)
		}
	}
}

func TestPrivateRangesBlockedByDefault(t *testing.T) {
	p := testPolicy(false)
	// add a private host to the allow list; it must STILL be blocked by the
	// private-network rule even though it is "authorized"
	p.AddHost("10.1.2.3")
	for _, u := range []string{
		"http://10.1.2.3/api",    // private range
		"http://192.168.1.1/",    // private range (unlisted anyway)
		"http://[::1]:8080/",     // IPv6 loopback
		"https://172.16.5.4/x",   // private range
		"http://localhost:9000/", // localhost name
	} {
		if r := p.ValidateURL(u); r.Allowed {
			t.Errorf("private address %s must be blocked when AllowPrivateNetworks=false", u)
		}
	}
}

func TestPrivateRangesAllowedWhenEnabled(t *testing.T) {
	p := testPolicy(true)
	p.AddHost("10.1.2.3")
	if r := p.ValidateURL("http://10.1.2.3/api"); !r.Allowed {
		t.Errorf("explicitly enabled private testing should allow 10.1.2.3, got %q", r.Reason)
	}
	// but an unlisted private host is still out of scope
	if r := p.ValidateURL("http://10.9.9.9/api"); r.Allowed {
		t.Error("unlisted private host must remain blocked (scope)")
	}
}

func TestRedirectValidation(t *testing.T) {
	p := testPolicy(false)
	// same-host redirect is fine
	if r := p.ValidateRedirect("https://api.example.com/a", "https://api.example.com/b"); !r.Allowed {
		t.Errorf("same-host redirect should pass: %q", r.Reason)
	}
	// redirect to unauthorized host is blocked
	if r := p.ValidateRedirect("https://api.example.com/a", "https://evil.com/b"); r.Allowed {
		t.Error("cross-host redirect to unauthorized host must be blocked")
	}
	// redirect to metadata is always blocked
	if r := p.ValidateRedirect("https://api.example.com/a", "http://169.254.169.254/x"); r.Allowed {
		t.Error("redirect to metadata must be blocked")
	}
	// https -> http downgrade redirect blocked (private disabled, localhost target)
	if r := p.ValidateRedirect("https://api.example.com/a", "http://127.0.0.1:8080/x"); r.Allowed {
		t.Error("redirect to loopback must be blocked by default")
	}
	// relative redirect resolves against the original
	if r := p.ValidateRedirect("https://api.example.com/a/b", "/c"); !r.Allowed {
		t.Errorf("relative redirect should pass: %q", r.Reason)
	}
	// scheme downgrade
	if r := p.ValidateRedirect("https://api.example.com/a", "ftp://api.example.com/b"); r.Allowed {
		t.Error("non-http(s) redirect scheme must be blocked")
	}
}

func TestIsPrivateHost(t *testing.T) {
	private := []string{"127.0.0.1", "10.0.0.1", "192.168.0.1", "172.16.0.1", "169.254.1.1", "localhost", "100.100.100.200", "::1", "fd00::1"}
	for _, h := range private {
		if !IsPrivateHost(h) {
			t.Errorf("%s should be private", h)
		}
	}
	public := []string{"api.example.com", "93.184.216.34", "1.1.1.1"}
	for _, h := range public {
		if IsPrivateHost(h) {
			t.Errorf("%s should NOT be private", h)
		}
	}
}

func TestSchemePolicy(t *testing.T) {
	p := testPolicy(false)
	for _, u := range []string{"ftp://api.example.com/x", "file:///etc/passwd", "gopher://api.example.com"} {
		if r := p.ValidateURL(u); r.Allowed {
			t.Errorf("scheme %s must be rejected", u)
		}
	}
}
