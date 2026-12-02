//go:build !linux

package dhcp

import "net"

func EnableBroadcast(net.PacketConn) error { return nil }
