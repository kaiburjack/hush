package server

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/logging"
	"github.com/HBTGmbH/hush/internal/proxyprotocol"
)

// ---- client address (client_ip.header, trusted_proxies) ----
//
// The packet source is the client unless it is a trusted proxy; only then
// is the configured header believed. X-Forwarded-For and Forwarded are
// lists that every proxy appends to: they are walked right to left past
// further trusted proxies, and the first untrusted address is the client
// (anything left of it may be client-sent). Every other header is a single
// value that the proxy sets (overwrites); with several values the LAST one
// (the closest proxy's) counts. The result is resolved once per request
// (requestID stores it in reqInfo) and normalised (IPv4-mapped IPv6 ->
// IPv4, no zone), so rate-limit keys and prefix grouping agree.

// Header kinds.
const (
	ipHeaderXFF       = iota // X-Forwarded-For: comma list of addresses
	ipHeaderForwarded        // Forwarded (RFC 7239): for= parameters
	ipHeaderSingle           // anything else: one address
)

// clientIPConfig is the resolved client_ip configuration.
type clientIPConfig struct {
	header string // canonical
	kind   int
	proto  string // canonical; "Forwarded" = its proto= parameter
}

func newClientIPConfig(c config.ClientIP) clientIPConfig {
	h := http.CanonicalHeaderKey(strings.TrimSpace(c.Header))
	if h == "" {
		h = config.DefaultClientIPHeader
	}
	kind := ipHeaderSingle
	switch h {
	case "X-Forwarded-For":
		kind = ipHeaderXFF
	case "Forwarded":
		kind = ipHeaderForwarded
	}
	return clientIPConfig{header: h, kind: kind, proto: config.ClientIP{Header: h, ProtoHeader: c.ProtoHeader}.EffectiveProtoHeader()}
}

// badClientIPLog samples the Debug line for an unusable single-value header.
var badClientIPLog = &logging.Sampler{Interval: time.Minute}

// clientIP returns the client address of r (resolved once per request).
func (s *Server) clientIP(r *http.Request) string {
	if ri := infoOf(r); ri != nil && ri.ip != "" {
		return ri.ip
	}
	return s.resolveClientIP(r)
}

// peerAddr returns the normalised address of the direct peer (RemoteAddr
// as is when it is not an IP, e.g. a unix socket).
func peerAddr(r *http.Request) (string, netip.Addr) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, ok := parseIP(host)
	if !ok {
		return host, netip.Addr{}
	}
	return a.String(), a
}

// parseIP parses an address, normalised: IPv4-mapped IPv6 becomes IPv4
// and any zone is dropped.
func parseIP(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

// normIP renders an address in its normalised form ("" if invalid).
func normIP(s string) string {
	a, ok := parseIP(s)
	if !ok {
		return ""
	}
	return a.String()
}

// resolveClientIP derives the client address from the peer and, for a
// trusted peer, the configured header.
func (s *Server) resolveClientIP(r *http.Request) string {
	host, peer := peerAddr(r)
	if !peer.IsValid() || !s.trustedAddr(peer) {
		return host
	}
	ci := s.clientIPCfg
	if ci.header == "" {
		ci = newClientIPConfig(config.ClientIP{})
	}
	vals := r.Header.Values(ci.header)
	switch ci.kind {
	case ipHeaderXFF:
		var hops []string
		for _, v := range vals {
			hops = append(hops, strings.Split(v, ",")...)
		}
		return s.walkHops(host, hops, hopIP)
	case ipHeaderForwarded:
		return s.walkHops(host, forwardedElems(vals), func(e string) string { return forwardedParam(e, "for") })
	}
	// Single value: the last one (the closest proxy sets it; anything
	// before it may have come from the client).
	if len(vals) == 0 {
		return host
	}
	parts := strings.Split(vals[len(vals)-1], ",")
	if ip := normIP(hopIP(parts[len(parts)-1])); ip != "" {
		return ip
	}
	if ok, n := badClientIPLog.Allow(time.Now()); ok {
		slog.DebugContext(r.Context(), "client_ip.header from a trusted proxy is not an IP address; using the peer address",
			"header", ci.header, "suppressed", n) // never the value: it is client-controlled
	}
	return host
}

// walkHops walks a forwarding list right to left: past trusted proxies,
// stopping at the first untrusted address (the client) or at a malformed
// hop (then the last address a trusted proxy vouched for counts).
func (s *Server) walkHops(host string, hops []string, addr func(string) string) string {
	for i := len(hops) - 1; i >= 0; i-- {
		a, ok := parseIP(addr(hops[i]))
		if !ok {
			break
		}
		host = a.String()
		if !s.trustedAddr(a) {
			break
		}
	}
	return host
}

// forwardedElems splits Forwarded header values into elements (one per
// hop), honouring quoted strings.
func forwardedElems(vals []string) []string {
	var out []string
	for _, v := range vals {
		start, quoted := 0, false
		for i := 0; i < len(v); i++ {
			switch c := v[i]; {
			case c == '"':
				quoted = !quoted
			case c == '\\' && quoted:
				i++
			case c == ',' && !quoted:
				out = append(out, v[start:i])
				start = i + 1
			}
		}
		out = append(out, v[start:])
	}
	return out
}

// forwardedParam returns the (unquoted) value of parameter name in one
// Forwarded element, "" when absent or malformed.
func forwardedParam(elem, name string) string {
	for _, pair := range strings.Split(elem, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), name) {
			continue
		}
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, `"`) {
			u, err := strconv.Unquote(v)
			if err != nil {
				return ""
			}
			v = u
		}
		if name == "for" {
			// "unknown" and obfuscated identifiers ("_hidden") are not
			// addresses: hopIP leaves them as is and parsing fails.
			return hopIP(v)
		}
		return v
	}
	return ""
}

// trustedAddr reports whether a (normalised) address is a trusted proxy.
func (s *Server) trustedAddr(a netip.Addr) bool {
	for _, p := range s.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (s *Server) isTrusted(ip string) bool {
	a, ok := parseIP(ip)
	return ok && s.trustedAddr(a)
}

// peerTrusted reports whether r's direct peer is a trusted proxy.
func (s *Server) peerTrusted(r *http.Request) bool {
	_, a := peerAddr(r)
	return a.IsValid() && s.trustedAddr(a)
}

// secureRequest reports whether the browser reached us over HTTPS: either
// directly, via a trusted PROXY protocol load balancer whose v2 header says
// the client used TLS (PP2_TYPE_SSL), or via a trusted proxy that says so in
// client_ip.proto_header (X-Forwarded-Proto by default; Forwarded's proto=
// for header: Forwarded). Like the address headers, only the rightmost
// value counts (the closest proxy's): a client-sent "https" left of it is
// ignored.
func (s *Server) secureRequest(r *http.Request) bool {
	if r.TLS != nil || proxyprotocol.ClientTLS(r.Context()) {
		return true
	}
	if !s.peerTrusted(r) {
		return false
	}
	proto := s.clientIPCfg.proto
	if proto == "" {
		proto = "X-Forwarded-Proto"
	}
	if proto == "Forwarded" {
		return strings.EqualFold(s.forwardedProto(r), "https")
	}
	return strings.EqualFold(lastValue(r.Header.Values(proto)), "https")
}

// lastValue returns the rightmost comma-separated element of the last
// header line: the value the trusted proxy (the closest one) set or
// appended. Anything left of it may have come from the client, as for the
// address headers.
func lastValue(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	v := vals[len(vals)-1]
	return strings.TrimSpace(v[strings.LastIndexByte(v, ',')+1:])
}

// forwardedProto returns the proto= of the Forwarded element that names
// the client (the same walk as the client address).
func (s *Server) forwardedProto(r *http.Request) string {
	elems := forwardedElems(r.Header.Values("Forwarded"))
	proto := ""
	for i := len(elems) - 1; i >= 0; i-- {
		a, ok := parseIP(forwardedParam(elems[i], "for"))
		if !ok {
			break
		}
		proto = forwardedParam(elems[i], "proto")
		if !s.trustedAddr(a) {
			break
		}
	}
	return proto
}

// parseCIDRs parses trusted_proxies (addresses or prefixes; IPv4-mapped
// IPv6 ones become IPv4, like the addresses they are matched against).
func parseCIDRs(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, c := range list {
		c = strings.TrimSpace(c)
		var p netip.Prefix
		var err error
		if strings.Contains(c, "/") {
			p, err = netip.ParsePrefix(c)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(c); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies: invalid address or CIDR %q", c)
		}
		if a := p.Addr(); a.Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				return nil, fmt.Errorf("trusted_proxies: invalid address or CIDR %q", c)
			}
			p = netip.PrefixFrom(a.Unmap(), bits)
		}
		out = append(out, netip.PrefixFrom(p.Addr().WithZone(""), p.Bits()).Masked())
	}
	return out, nil
}

// hopIP extracts the address from one forwarding hop, which some proxies
// write with a port or IPv6 brackets ("203.0.113.7:51234",
// "[2001:db8::1]", "[2001:db8::1]:443").
func hopIP(h string) string {
	h = strings.TrimSpace(h)
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return h
		}
		if rest := h[end+1:]; rest != "" {
			if _, err := strconv.Atoi(strings.TrimPrefix(rest, ":")); err != nil || !strings.HasPrefix(rest, ":") {
				return h // garbage after the bracket: not an address
			}
		}
		return h[1:end]
	}
	if strings.Count(h, ":") == 1 { // IPv4 with a port
		if host, _, err := net.SplitHostPort(h); err == nil {
			return host
		}
	}
	return h
}
