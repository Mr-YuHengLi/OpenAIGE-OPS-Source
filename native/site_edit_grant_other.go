//go:build !linux

package main

// Production file-write transactions are Linux only.
func fileWriteGrantLock(path string) (func(), error) { return func() {}, nil }
