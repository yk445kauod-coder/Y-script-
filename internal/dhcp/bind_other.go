//go:build !linux

package dhcp

import "net"

func BindToDevice(net.PacketConn, string) error { return nil }
