package api

import (
	"net"
	"net/http"
	"strings"
)

// ClientIP returns the address of the client that sent r.
//
// A forwarding header (header, e.g. X-Forwarded-For) is only believed when
// the direct peer (r.RemoteAddr) is itself a trusted proxy: otherwise any
// client could name an allowed address in the header. When the peer is
// trusted, the header is read from the right, skipping trusted proxies, and
// the first untrusted hop is the client. If every hop is trusted, the
// leftmost one is used. trusted entries may be IPs or CIDR ranges.
func ClientIP(r *http.Request, header string, trusted []string) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	if header == "" || !IPInList(peer, trusted) {
		return peer
	}
	value := r.Header.Get(header)
	if value == "" {
		return peer
	}
	hops := strings.Split(value, ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if hop == "" {
			continue
		}
		if !IPInList(hop, trusted) {
			return hop
		}
	}
	if first := strings.TrimSpace(hops[0]); first != "" {
		return first
	}
	return peer
}

// IPInList reports whether ip equals one of the entries in list or falls in
// one of its CIDR ranges. Unparseable entries only match by exact string.
func IPInList(ip string, list []string) bool {
	parsed := net.ParseIP(ip)
	for _, entry := range list {
		if entry == ip {
			return true
		}
		if parsed == nil {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, ipnet, err := net.ParseCIDR(entry); err == nil && ipnet.Contains(parsed) {
				return true
			}
			continue
		}
		if e := net.ParseIP(entry); e != nil && e.Equal(parsed) {
			return true
		}
	}
	return false
}
