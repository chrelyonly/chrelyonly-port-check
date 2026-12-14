//go:build linux

package main

import (
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestLinuxSocketOwnershipSmoke(t *testing.T) {
	listeners := []net.PacketConn{}
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	for _, network := range []string{"udp4", "udp6"} {
		pc, err := net.ListenPacket(network, "localhost:0")
		if err != nil {
			if network == "udp6" {
				t.Log("IPv6 unavailable; skipping UDP6")
			}
			continue
		}
		listeners = append(listeners, pc)
		port := pc.LocalAddr().(*net.UDPAddr).Port
		r, err := checkLinux(port)
		if err != nil {
			t.Fatal(err)
		}
		if !hasOwnedPID(r.Processes, os.Getpid(), "UDP") {
			t.Errorf("%s port %d not attributed: %+v", network, port, r.Processes)
		}
	}
	for _, network := range []string{"tcp4", "tcp6"} {
		ln, err := net.Listen(network, "localhost:0")
		if err != nil {
			if network == "tcp6" {
				t.Log("IPv6 unavailable; skipping TCP6")
			}
			continue
		}
		port := ln.Addr().(*net.TCPAddr).Port
		r, err := checkLinux(port)
		if err != nil {
			ln.Close()
			t.Fatal(err)
		}
		if !hasOwnedPID(r.Processes, os.Getpid(), "TCP") {
			ln.Close()
			t.Errorf("%s port %d not attributed: %+v", network, port, r.Processes)
		}
		ln.Close()
	}
}
func hasOwnedPID(rows []ProcessDetail, pid int, proto string) bool {
	for _, r := range rows {
		if r.PID == strconv.Itoa(pid) && strings.HasPrefix(r.Protocol, proto) {
			return true
		}
	}
	return false
}
