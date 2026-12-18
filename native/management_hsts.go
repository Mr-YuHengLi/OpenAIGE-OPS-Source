package main

import (
	"crypto/tls"
	"net/http"
)

func managementHSTS(next http.Handler, host string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if direct(r) && r.TLS != nil && r.TLS.Version >= tls.VersionTLS12 &&
			r.TLS.ServerName == host && r.Host == host {
			// Host only; browsers remember HSTS for every port of this host.
			w.Header().Set("Strict-Transport-Security", "max-age=300")
		}
		next.ServeHTTP(w, r)
	})
}
