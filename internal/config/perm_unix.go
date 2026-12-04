//go:build !windows

package config

import "io/fs"

func checkFilePermissions(info fs.FileInfo) error {
	return ValidateFileMode(info.Mode())
}
