//go:build windows

package config

import "io/fs"

func checkFilePermissions(_ fs.FileInfo) error {
	return nil
}
