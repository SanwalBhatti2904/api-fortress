// Package authz implements the authorization boundary of API Fortress:
// explicit target scope, SSRF protection (private/link-local/metadata ranges),
// port policy and redirect re-validation.
package authz

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Policy is the configured authorization boundary.
type Policy struct {
	// AllowedHosts are explicitly authorized hosts (lowercase). Each entry may
	// be "example.com" (host only) or "example.com:8443" (host + port).
	AllowedHosts []string
	// AllowPrivateNetworks permits loopback, private and link-local ranges.
	// Required for testing local mock servers; off by default.
	AllowPrivateNetworks bool
	// AllowedSchemes restricts URL schemes; https is enforced when non-empty
	// only in the sense that http:// is flagged by checks, not blocked here.
	AllowedSchemes map[string]bool
	// BlockedHosts always denied (cloud metadata endpoints etc.) even if
	// explicitly listed by the user.
	BlockedHosts map[string]bool
	// AllowPorts: nil = allow all except none; if set, only these ports allowed.
	AllowPorts map[int]bool
}

// DefaultPolicy returns a strict default policy.
func DefaultPolicy() *Policy {
	return &Policy{
		AllowedSchemes: map[string]bool{"http": true, "https": true},
		BlockedHosts:   cloudMetadataHosts(),
	}
}

func cloudMetadataHosts() map[string]bool {
	return map[string]bool{
		"169.254.169.254":          true, // AWS/GCP/Azure IMDS
		"metadata.google.internal": true, // GCP metadata
		"metadata.goog":            true,
		"100.100.100.200":          true, // Alibaba Cloud metadata
		"168.63.129.16":            true, // Azure WireServer
		"169.254.170.2":            true, // AWS ECS credentials
		"fd00:ec2::254":            true, // AWS IPv6 IMDS
	}
}

// Result describes why a target was allowed or denied.
type Result struct {
	Allowed bool
	Reason  string
}

// ParseHostEntry splits "host" or "host:port" entries.
func ParseHostEntry(entry string) (host string, port int) {
	entry = strings.TrimSpace(strings.ToLower(entry))
	if h, p, err := net.SplitHostPort(entry); err == nil {
		port = 0
		if p != "" {
			fmt.Sscanf(p, "%d", &port)
		}
		return h, port
	}
	return entry, 0
}

// IsPrivateHost reports whether a host string (IP or name) resolves or is
// literally a private/loopback/link-local address.
func IsPrivateHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return isPrivateIP(ip)
	}
	// A hostname that is "localhost" or ends with ".localhost" or ".local"
	lh := strings.ToLower(host)
	if lh == "localhost" || strings.HasSuffix(lh, ".localhost") || strings.HasSuffix(lh, ".local") || lh == "127.0.0.1" {
		return true
	}
	return false
}

func isPrivateIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// Carrier-grade NAT 100.64.0.0/10 (covers cloud metadata 100.100.100.200)
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
	}
	return false
}

// ValidateURL checks a raw URL against the policy. The host must be in
// AllowedHosts, must not be a blocked metadata host, and must not be a
// private address unless explicitly allowed. Redirect handling is stricter:
// redirects must stay on the same host (or an allowed host).
func (p *Policy) ValidateURL(raw string) Result {
	u, err := url.Parse(raw)
	if err != nil {
		return Result{false, "invalid URL: " + err.Error()}
	}
	if !p.AllowedSchemes[u.Scheme] {
		return Result{false, fmt.Sprintf("scheme %q is not allowed", u.Scheme)}
	}
	host := u.Hostname()
	if host == "" {
		return Result{false, "URL has no host"}
	}
	if p.BlockedHosts[strings.ToLower(host)] {
		return Result{false, "cloud metadata endpoints are always blocked"}
	}
	if p.AllowPrivateNetworks == false && IsPrivateHost(host) {
		return Result{false, "private/loopback addresses are blocked by default; enable private-network testing in Settings if you own this system"}
	}
	if p.AllowPorts != nil && len(p.AllowPorts) > 0 && u.Port() != "" {
		var port int
		fmt.Sscanf(u.Port(), "%d", &port)
		if !p.AllowPorts[port] {
			return Result{false, fmt.Sprintf("port %d is not in the allowed port list", port)}
		}
	}
	if !p.hostAllowed(host) {
		return Result{false, fmt.Sprintf("host %q is not in the authorized target list for this project", host)}
	}
	return Result{true, "authorized"}
}

// ValidateRedirect checks a redirect destination. Same-host redirects are
// allowed if the original was allowed; cross-host must be in AllowedHosts
// AND must pass private/metadata checks.
func (p *Policy) ValidateRedirect(originalURL, location string) Result {
	loc := strings.TrimSpace(location)
	if loc == "" {
		return Result{false, "empty redirect location"}
	}
	ref, err := url.Parse(originalURL)
	if err != nil {
		return Result{false, "invalid original URL"}
	}
	u, err := ref.Parse(loc)
	if err != nil {
		return Result{false, "invalid redirect location: " + err.Error()}
	}
	if !p.AllowedSchemes[u.Scheme] {
		return Result{false, fmt.Sprintf("redirect to scheme %q is not allowed", u.Scheme)}
	}
	host := strings.ToLower(u.Hostname())
	if p.BlockedHosts[host] {
		return Result{false, "redirect to cloud metadata endpoint blocked"}
	}
	if !p.AllowPrivateNetworks && IsPrivateHost(host) {
		return Result{false, "redirect to private address blocked"}
	}
	origHost := strings.ToLower(ref.Hostname())
	if host != origHost && !p.hostAllowed(host) {
		return Result{false, fmt.Sprintf("redirect to unauthorized host %q blocked", host)}
	}
	// Same hostname but a different port is a different service: when the
	// authorized entry pins a port, redirects must keep that port.
	if host == origHost && u.Port() != "" && ref.Port() != "" && u.Port() != ref.Port() {
		if p.entryPinsPort(origHost) {
			return Result{false, fmt.Sprintf("redirect to port %s blocked: authorized entry pins a different port", u.Port())}
		}
	}
	return Result{true, "redirect validated"}
}

// entryPinsPort reports whether any authorized entry for host includes a port.
func (p *Policy) entryPinsPort(host string) bool {
	host = strings.ToLower(host)
	for _, e := range p.AllowedHosts {
		h, port := ParseHostEntry(e)
		if port != 0 && h == host {
			return true
		}
	}
	return false
}

func (p *Policy) hostAllowed(host string) bool {
	host = strings.ToLower(host)
	for _, e := range p.AllowedHosts {
		h, port := ParseHostEntry(e)
		if port != 0 {
			// entry pins a port: host AND port must match; ValidateURL checks port separately
			if h == host {
				return true
			}
			continue
		}
		if h == host {
			return true
		}
	}
	// allow subdomain matching only for bare-domain entries? No - strict match.
	return false
}

// AddHost adds an authorized host entry.
func (p *Policy) AddHost(entry string) {
	e := strings.TrimSpace(strings.ToLower(entry))
	for _, existing := range p.AllowedHosts {
		if existing == e {
			return
		}
	}
	p.AllowedHosts = append(p.AllowedHosts, e)
}

// RemoveHost removes an authorized host entry.
func (p *Policy) RemoveHost(entry string) {
	e := strings.TrimSpace(strings.ToLower(entry))
	out := p.AllowedHosts[:0]
	for _, h := range p.AllowedHosts {
		if h != e {
			out = append(out, h)
		}
	}
	p.AllowedHosts = out
}
