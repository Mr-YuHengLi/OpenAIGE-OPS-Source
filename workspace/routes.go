// Package workspace exposes only the explicitly mounted administration view.
// It does not own DNS, certificates, listener ports, websites, legacy RPCs, or
// the original login. A false Intercept result means "use the existing router".
package workspace

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const Prefix = "/workspace/"
const MountedCookie = "__Secure-openaige-workspace"
const PanelCookie = "__Host-openaige-owner"

var dns = regexp.MustCompile("^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
var site = regexp.MustCompile("^[a-z][a-z0-9-]{0,31}$")
var ref = regexp.MustCompile("^[a-f0-9]{64}$")
var asset = regexp.MustCompile("^/(?:app[.]js|api[.]js|kit[.]js|resource-feed[.]js|assets/(?:dragon-ops[.]png|fit[.]js|terminal[.](?:css|js))|styles/(?:base|work|overview|terminal)[.]css|pages/(?:agents|audit|backups|database|files|firewall|overview|routes|schedule|sites|ssl|terminal)[.]js)$")
var digits = regexp.MustCompile("^[0-9]{1,18}$")

func ValidHost(host string) bool { return len(host) <= 253 && dns.MatchString(host) }
func exactKeys(q url.Values, keys ...string) bool {
	if len(q) != len(keys) {
		return false
	}
	for _, key := range keys {
		if len(q[key]) != 1 {
			return false
		}
	}
	return true
}

// A new RPC or JS module is unavailable on the public mount until reviewed.
// Use this policy at both ends of the private transport.
func Permitted(method, path, query string, ws bool) bool {
	if len(path) > 196 || len(query) > 1800 || method != "POST" && method != "GET" {
		return false
	}
	if ws {
		return path == "/terminal" && method == "GET" && query == ""
	}
	if method == "GET" && query == "" && (path == "/" || asset.MatchString(path)) {
		return true
	}
	if !strings.HasPrefix(path, "/api/") {
		return false
	}
	args := strings.Split(strings.TrimPrefix(path, "/api/"), "/")
	q, err := url.ParseQuery(query)
	if err != nil || query != "" && len(q) == 0 {
		return false
	}
	if len(args) == 1 {
		switch args[0] {
		case "login", "end":
			return method == "POST" && query == ""
		case "session", "audit":
			return method == "GET" && query == ""
		case "clients", "sites", "firewall", "ssl", "terminal":
			return query == ""
		case "resources":
			return method == "GET" && (query == "" || exactKeys(q, "since") && digits.MatchString(q.Get("since")))
		}
	}
	if len(args) < 2 || !site.MatchString(args[1]) {
		return false
	}
	if len(args) == 3 {
		return method == "GET" && args[0] == "backups" && query == "" && ref.MatchString(args[2])
	}
	if len(args) != 2 {
		return false
	}
	switch args[0] {
	case "history":
		return method == "GET" && query == ""
	case "file":
		return method == "GET" && exactKeys(q, "path") && q.Get("path") != ""
	case "routes", "schedule", "backups":
		return query == ""
	case "database":
		return query == "" || method == "GET" && exactKeys(q, "table", "offset") && digits.MatchString(q.Get("offset"))
	}
	return false
}

func IsWebSocket(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") && len(r.Header.Values("Upgrade")) == 1
}

func Direction(r *http.Request, host string) bool {
	if r.Host != host || r.URL.IsAbs() || r.URL.Host != "" || r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.Opaque != "" {
		return false
	}
	origin := r.Header.Values("Origin")
	if len(origin) > 1 || len(origin) > 0 && origin[0] != "https://"+host {
		return false
	}
	if (r.Method == "POST" || IsWebSocket(r)) && len(origin) != 1 {
		return false
	}
	if len(r.Header.Values("Upgrade")) != 0 && !IsWebSocket(r) {
		return false
	}
	if f := r.Header.Get("Sec-Fetch-Site"); f != "" && f != "same-origin" && !(f == "none" && r.Method == "GET" && !IsWebSocket(r)) {
		return false
	}
	return true
}
