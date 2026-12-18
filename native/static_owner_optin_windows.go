//go:build windows

package main

import "os"

func syncStaticOwnerDirectory(string) error   { return nil }
func validStaticOwnerFile(_ os.FileInfo) bool { return true }
