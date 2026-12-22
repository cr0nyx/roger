package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

const maxHTTPResponseSize = 4 * 1024 * 1024

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response body exceeds limit: %d bytes", limit)
	}
	return data, nil
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func randMark() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)[:16]
}

func cloneHeader(h http.Header) http.Header {
	out := make(http.Header)
	for k, vs := range h {
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	return out
}

func firstBytes(b []byte, n int) []byte {
	if len(b) <= n {
		return b
	}
	return b[:n]
}

func containsMode(modes []string, want string) bool {
	for _, m := range modes {
		if strings.TrimSpace(m) == want {
			return true
		}
	}
	return false
}

func parseIP(host string, fallback net.IP) net.IP {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip
	}
	return fallback
}

func (c *client) resolveTargetHost(host string) (string, error) {
	if c == nil || c.cfg == nil || !c.cfg.localDNS {
		return host, nil
	}
	if net.ParseIP(host) != nil {
		return host, nil
	}
	if zone := strings.LastIndexByte(host, '%'); zone > 0 && net.ParseIP(host[:zone]) != nil {
		return host, nil
	}
	lookup := net.LookupIP
	if c.lookupIP != nil {
		lookup = c.lookupIP
	}
	ips, err := lookup(host)
	if err != nil {
		return "", fmt.Errorf("local DNS lookup for %q failed: %w", host, err)
	}
	for _, ip := range ips {
		if ip != nil {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("local DNS lookup for %q returned no addresses", host)
}

func isBlacklisted(host string, rules []string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, rule := range rules {
		rule = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rule), "."))
		if ok, _ := pathMatch(rule, host); ok {
			return true
		}
	}
	return false
}

func pathMatch(pattern, name string) (bool, error) {
	// Minimal shell-style wildcard matching for hostnames.
	if pattern == "" {
		return false, nil
	}
	if pattern == "*" {
		return true, nil
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name, nil
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false, nil
	}
	pos := len(parts[0])
	for _, p := range parts[1 : len(parts)-1] {
		idx := strings.Index(name[pos:], p)
		if idx < 0 {
			return false, nil
		}
		pos += idx + len(p)
	}
	return strings.HasSuffix(name, parts[len(parts)-1]), nil
}
