//go:build linux

package sys

import (
	"net"
	"os"
)

// SDNotify sends a systemd notification payload (e.g. "READY=1", "WATCHDOG=1")
// over NOTIFY_SOCKET. Returns nil when not running under systemd.
func SDNotify(state string) error {
	socketPath := os.Getenv("NOTIFY_SOCKET")
	if socketPath == "" {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socketPath, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	return err
}
