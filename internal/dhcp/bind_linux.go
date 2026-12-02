//go:build linux

package dhcp

import (
	"net"

	"golang.org/x/sys/unix"
)

// BindToDevice pins the DHCP socket to one interface. Without it a broadcast
// reply can leave through the default route instead of the LAN port.
func BindToDevice(pc net.PacketConn, iface string) error {
	if iface == "" {
		return nil
	}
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
		serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
	}); err != nil {
		return err
	}
	return serr
}
