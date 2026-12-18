//go:build !linux

package main

import "os"

func openUpstream(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	return os.Open(path)
}

func sameUpstreamChangeTime(a, b os.FileInfo) bool { return true }
