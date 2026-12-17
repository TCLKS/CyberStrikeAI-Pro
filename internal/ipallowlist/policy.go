// Package ipallowlist enforces the same access policy on all administrative HTTP listeners.
package ipallowlist

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
)

var (
	ErrInvalid = errors.New("invalid IP allowlist")
	ErrLockout = errors.New("current client would be denied")
	ErrStale   = errors.New("allowlist has changed")
)

type Policy struct {
	Enabled  bool     `json:"enabled"`
	Entries  []string `json:"entries"`
	Revision int64    `json:"revision"`
}

type compiled struct {
	Policy
	networks []netip.Prefix
}

func address(s string) netip.Addr {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" || ip.Unmap().IsUnspecified() || ip.Unmap().IsMulticast() {
		return netip.Addr{}
	}
	return ip.Unmap()
}

func compile(p Policy) (compiled, error) {
	if len(p.Entries) > 256 || (p.Enabled && len(p.Entries) == 0) {
		return compiled{}, ErrInvalid
	}
	entries := p.Entries
	p.Entries = make([]string, 0, len(entries))
	out := compiled{Policy: p}
	seen := make(map[netip.Prefix]bool)
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		var network netip.Prefix
		if ip := address(entry); ip.IsValid() {
			network = netip.PrefixFrom(ip, ip.BitLen())
			entry = ip.String()
		} else {
			prefix, err := netip.ParsePrefix(entry)
			// Do not silently widen a mistyped host/prefix, or allow a catch-all.
			if err != nil || prefix.Bits() == 0 || prefix != prefix.Masked() ||
				prefix.Addr().Is4In6() || prefix.Addr().IsMulticast() ||
				(prefix.IsSingleIP() && prefix.Addr().IsUnspecified()) {
				return compiled{}, ErrInvalid
			}
			network = prefix
			entry = prefix.String()
		}
		if !seen[network] {
			seen[network] = true
			out.networks = append(out.networks, network)
			out.Entries = append(out.Entries, entry)
		}
	}
	return out, nil
}

func (p compiled) allows(ip netip.Addr) bool {
	if !p.Enabled {
		return true
	}
	for _, network := range p.networks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// Proxy trust is set by the server operator, never by an HTTP client or the UI.
// A trusted last hop must overwrite X-Forwarded-For with exactly one IP.
type proxies map[netip.Addr]bool

func parseProxies(raw string) (proxies, error) {
	trusted := proxies{}
	if strings.TrimSpace(raw) == "" {
		return trusted, nil
	}
	for _, s := range strings.Split(raw, ",") {
		ip := address(strings.TrimSpace(s))
		if !ip.IsValid() {
			return nil, errors.New("invalid CYBERSTRIKE_TRUSTED_PROXIES: use comma-separated IP addresses")
		}
		trusted[ip] = true
	}
	return trusted, nil
}

func (trusted proxies) client(r *http.Request) netip.Addr {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || remote.Addr().Zone() != "" {
		return netip.Addr{}
	}
	peer := remote.Addr().Unmap()
	if peer.IsUnspecified() || peer.IsMulticast() {
		return netip.Addr{}
	}
	if trusted[peer] {
		values := r.Header.Values("X-Forwarded-For")
		if len(values) != 1 {
			return netip.Addr{}
		}
		ip := address(strings.TrimSpace(values[0]))
		if trusted[ip] {
			return netip.Addr{}
		}
		return ip
	}
	// Never let the operator accidentally allow a whole unconfigured proxy.
	for _, key := range []string{"Forwarded", "X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP",
		"Via", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port"} {
		if len(r.Header.Values(key)) != 0 {
			return netip.Addr{}
		}
	}
	return peer
}
