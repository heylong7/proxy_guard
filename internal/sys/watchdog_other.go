//go:build !linux

package sys

// SDNotify is a no-op on non-Linux platforms.
func SDNotify(_ string) error {
	return nil
}
