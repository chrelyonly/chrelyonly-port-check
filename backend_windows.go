//go:build windows

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows"
)

var iphlapi = windows.NewLazySystemDLL("iphlpapi.dll")

func checkPort(port int) (PortResult, error) {
	var rows []ProcessDetail
	for _, family := range []struct {
		af   uintptr
		name string
	}{{windows.AF_INET, "IPv4"}, {windows.AF_INET6, "IPv6"}} {
		for _, proto := range []string{"TCP", "UDP"} {
			r, e := windowsSocketRows(port, family.af, proto)
			if e != nil {
				return PortResult{}, fmt.Errorf("%s %s 查询失败: %w", family.name, proto, e)
			}
			rows = append(rows, r...)
		}
	}
	return PortResult{Processes: rows}, nil
}
func windowsSocketRows(port int, af uintptr, proto string) ([]ProcessDetail, error) {
	name := "GetExtendedTcpTable"
	class := uintptr(5)
	if proto == "UDP" {
		name = "GetExtendedUdpTable"
		class = uintptr(1)
	}
	proc := iphlapi.NewProc(name)
	var size uint32
	ret, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, af, class, 0)
	if ret != 0 && ret != 122 {
		return nil, windows.Errno(ret)
	}
	if size == 0 {
		return nil, nil
	}
	buf := make([]byte, size)
	ret, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, af, class, 0)
	if ret != 0 {
		return nil, windows.Errno(ret)
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	var out []ProcessDetail
	rowSize := uintptr(24)
	if af == windows.AF_INET6 {
		rowSize = uintptr(56)
		if proto == "UDP" {
			rowSize = uintptr(28)
		}
	} else if proto == "UDP" {
		rowSize = uintptr(12)
	}
	for i := uint32(0); i < count; i++ {
		ptr := uintptr(unsafe.Pointer(&buf[0])) + 4 + uintptr(i)*rowSize
		var addr, remote string
		var lp, rp, state, pid uint32
		if af == windows.AF_INET {
			lp = *(*uint32)(unsafe.Pointer(ptr + 8))
			pid = *(*uint32)(unsafe.Pointer(ptr + 20))
			addr = ipv4(*(*uint32)(unsafe.Pointer(ptr + 4)))
			if proto == "TCP" {
				state = *(*uint32)(unsafe.Pointer(ptr))
				remote = ipv4(*(*uint32)(unsafe.Pointer(ptr + 12)))
				rp = *(*uint32)(unsafe.Pointer(ptr + 16))
			}
		} else {
			if proto == "UDP" {
				var a [16]byte
				copy(a[:], unsafe.Slice((*byte)(unsafe.Pointer(ptr)), 16))
				addr = net.IP(a[:]).String()
				lp = *(*uint32)(unsafe.Pointer(ptr + 20))
				pid = *(*uint32)(unsafe.Pointer(ptr + 24))
			} else {
				var a, b [16]byte
				copy(a[:], unsafe.Slice((*byte)(unsafe.Pointer(ptr)), 16))
				copy(b[:], unsafe.Slice((*byte)(unsafe.Pointer(ptr+24)), 16))
				addr = net.IP(a[:]).String()
				lp = *(*uint32)(unsafe.Pointer(ptr + 20))
				remote = net.IP(b[:]).String()
				rp = *(*uint32)(unsafe.Pointer(ptr + 44))
				state = *(*uint32)(unsafe.Pointer(ptr + 48))
				pid = *(*uint32)(unsafe.Pointer(ptr + 52))
			}
		}
		lport := int(ntohs(uint16(lp)))
		if lport != port {
			continue
		}
		local := net.JoinHostPort(addr, strconv.Itoa(lport))
		if remote != "" && rp != 0 {
			remote = net.JoinHostPort(remote, strconv.Itoa(int(ntohs(uint16(rp)))))
		} else {
			remote = ""
		}
		st := "N/A"
		if proto == "TCP" {
			st = tcpState(state)
		}
		p := ProcessDetail{PID: strconv.FormatUint(uint64(pid), 10), Name: "Unknown", Executable: "无法获取", ExecDir: "Unknown", WorkDir: "Unknown", CommandLine: "Unknown", Protocol: proto, LocalAddr: local, RemoteAddr: remote, State: st}
		fillWinProcess(&p, pid)
		out = append(out, p)
	}
	return out, nil
}
func fillWinProcess(p *ProcessDetail, pid uint32) {
	var list []struct {
		CommandLine    *string
		ExecutablePath *string
		Name           *string
	}
	if wmi.Query(fmt.Sprintf("SELECT CommandLine, ExecutablePath, Name FROM Win32_Process WHERE ProcessId = %d", pid), &list) == nil && len(list) > 0 {
		v := list[0]
		if v.ExecutablePath != nil && *v.ExecutablePath != "" {
			p.Executable = *v.ExecutablePath
			p.ExecDir = filepath.Dir(p.Executable)
			p.Name = filepath.Base(p.Executable)
		}
		if v.CommandLine != nil {
			p.CommandLine = *v.CommandLine
		}
		if v.Name != nil && p.Name == "Unknown" {
			p.Name = *v.Name
		}
	}
	p.Modules = nil
}
func ipv4(addr uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(addr), byte(addr>>8), byte(addr>>16), byte(addr>>24))
}
func ntohs(v uint16) uint16 { return v>>8&0xff | v<<8&0xff00 }
func tcpState(state uint32) string {
	names := map[uint32]string{1: "CLOSED", 2: "LISTENING", 3: "SYN-SENT", 4: "SYN-RECEIVED", 5: "ESTABLISHED", 6: "FIN-WAIT-1", 7: "FIN-WAIT-2", 8: "CLOSE-WAIT", 9: "CLOSING", 10: "LAST-ACK", 11: "TIME-WAIT", 12: "DELETE-TCB"}
	if n := names[state]; n != "" {
		return n
	}
	return fmt.Sprintf("UNKNOWN(%d)", state)
}

var _ = os.ErrNotExist
var _ = exec.ErrNotFound
var _ = strings.TrimSpace
