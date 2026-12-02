//go:build linux

package dhcp

import (
	"net"

	"golang.org/x/sys/unix"
)

// EnableBroadcast allows replies to 255.255.255.255:68, which DHCP clients
// require before they own an address.
func EnableBroadcast(pc net.PacketConn) error {
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		return nil
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
	}); err != nil {
		return err
	}
	return serr
}
