// Package target ports Phase-0 parse_target / is_ip_literal / is_pingable_gw.
package target

import (
	"regexp"
	"strconv"
	"strings"
)

type Target struct {
	Raw    string
	Host   string
	Port   int
	Scheme string // "https" | "http" | "tcp"
	Path   string
	IsURL  bool
}

var (
	reIPv4     = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`)
	reURL      = regexp.MustCompile(`(?i)^https?://`)
	reHostPort = regexp.MustCompile(`^[^:/\s]+:[0-9]+$`)
	reBareHost = regexp.MustCompile(`^[^:/\s]+$`)
)

// IsIPLiteral matches Phase-0: dotted-quad v4, or a colon-y v6-ish string
// that is not a URL.
func IsIPLiteral(s string) bool {
	if reIPv4.MatchString(s) {
		return true
	}
	if strings.Count(s, ":") >= 2 && !strings.Contains(s, "://") {
		return true
	}
	return false
}

// IsPingableGw rejects empty, 0.0.0.0, ::, and link#N gateways.
func IsPingableGw(gw string) bool {
	return gw != "" && gw != "0.0.0.0" && gw != "::" && !strings.HasPrefix(gw, "link")
}

// Parse mirrors Phase-0 parse_target. Returns nil if the input is unusable.
func Parse(raw string) *Target {
	raw = strings.TrimSpace(raw)
	switch {
	case reURL.MatchString(raw):
		scheme := strings.ToLower(raw[:strings.Index(raw, "://")])
		rest := raw[strings.Index(raw, "://")+3:]
		hostport := rest
		upath := "/"
		if i := strings.Index(rest, "/"); i >= 0 {
			hostport = rest[:i]
			upath = rest[i:]
		}
		host, port := hostport, 443
		if scheme == "http" {
			port = 80
		}
		if i := strings.LastIndex(hostport, ":"); i >= 0 {
			host = hostport[:i]
			if p, err := strconv.Atoi(hostport[i+1:]); err == nil {
				port = p
			}
		}
		return &Target{Raw: raw, Host: host, Port: port, Scheme: scheme, Path: upath, IsURL: true}
	case reHostPort.MatchString(raw):
		i := strings.LastIndex(raw, ":")
		port, _ := strconv.Atoi(raw[i+1:])
		scheme := "https"
		if port != 443 {
			scheme = "tcp"
		}
		return &Target{Raw: raw, Host: raw[:i], Port: port, Scheme: scheme, Path: "/"}
	case reBareHost.MatchString(raw):
		return &Target{Raw: raw, Host: raw, Port: 443, Scheme: "https", Path: "/"}
	}
	return nil
}
