//go:build !linux

package main

import "net/http"

const runtimeInstallStatusPath = "/api/runtimeinstall-status"
const runtimeInstallActionPath = "/api/runtimeinstall"

func (a *console) serveRuntimeInstall(w http.ResponseWriter, r *http.Request) {
	http.NotFound(w, r)
}
