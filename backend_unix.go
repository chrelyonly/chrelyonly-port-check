//go:build linux || darwin

package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func checkPort(port int) (PortResult, error) {
	if runtime.GOOS == "linux" {
		return checkLinux(port)
	}
	return checkDarwin(port)
}

func parseProcNet(reader *os.File, proto string, port int, inodeOwners map[string]int, ipv6 bool) ([]ProcessDetail, error) {
	s := bufio.NewScanner(reader)
	if !s.Scan() {
		if err := s.Err(); err != nil {
			return nil, err
		}
		return nil, errors.New("empty proc net table")
	}
	var results []ProcessDetail
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 10 {
			continue
		}
		addr, lp, err := parseProcAddr(f[1], ipv6)
		if err != nil {
			continue
		}
		if lp != port {
			continue
		}
		inode := f[9]
		pid, ok := inodeOwners[inode]
		if !ok {
			continue
		}
		state := "N/A"
		remote := ""
		if strings.HasPrefix(proto, "TCP") {
			state = tcpProcState(f[3])
			ra, rp, e := parseProcAddr(f[2], ipv6)
			if e == nil && rp > 0 {
				remote = net.JoinHostPort(ra, strconv.Itoa(rp))
			}
		}
		results = append(results, processInfo(pid, proto, net.JoinHostPort(addr, strconv.Itoa(port)), remote, state))
	}
	if err := s.Err(); err != nil {
		return results, err
	}
	return results, nil
}
func parseProcAddr(s string, ipv6 bool) (string, int, error) {
	p := strings.Split(s, ":")
	if len(p) != 2 {
		return "", 0, errors.New("bad socket address")
	}
	n, err := strconv.ParseUint(p[1], 16, 16)
	if err != nil {
		return "", 0, err
	}
	raw, err := hex.DecodeString(p[0])
	if err != nil {
		return "", 0, err
	}
	if ipv6 {
		if len(raw) != 16 {
			return "", 0, errors.New("bad IPv6 address")
		}
		for i, j := 0, len(raw)-4; i < j; i, j = i+4, j-4 {
			raw[i], raw[i+3] = raw[i+3], raw[i]
			raw[i+1], raw[i+2] = raw[i+2], raw[i+1]
		}
	} else {
		if len(raw) != 4 {
			return "", 0, errors.New("bad IPv4 address")
		}
		raw[0], raw[3] = raw[3], raw[0]
		raw[1], raw[2] = raw[2], raw[1]
	}
	return net.IP(raw).String(), int(n), nil
}
func tcpProcState(s string) string {
	switch s {
	case "01":
		return "ESTABLISHED"
	case "02":
		return "SYN-SENT"
	case "03":
		return "SYN-RECEIVED"
	case "04":
		return "FIN-WAIT-1"
	case "05":
		return "FIN-WAIT-2"
	case "06":
		return "TIME-WAIT"
	case "07":
		return "CLOSED"
	case "08":
		return "CLOSE-WAIT"
	case "09":
		return "LAST-ACK"
	case "0A":
		return "LISTENING"
	case "0B":
		return "CLOSING"
	}
	return s
}
func checkLinux(port int) (PortResult, error) {
	owners := map[string]int{}
	warnings := []string{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return PortResult{}, fmt.Errorf("读取 /proc: %w", err)
	}
	for _, e := range entries {
		pid, er := strconv.Atoi(e.Name())
		if er != nil {
			continue
		}
		fds, er := os.ReadDir(filepath.Join("/proc", e.Name(), "fd"))
		if er != nil {
			if os.IsPermission(er) {
				warnings = append(warnings, "部分进程 FD 无权限，进程归属可能不完整")
			}
			continue
		}
		for _, fd := range fds {
			target, er := os.Readlink(filepath.Join("/proc", e.Name(), "fd", fd.Name()))
			if er == nil && strings.HasPrefix(target, "socket:[") {
				owners[strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")] = pid
			}
		}
	}
	var out []ProcessDetail
	scanned := 0
	for _, entry := range []struct {
		name, proto string
		v6          bool
	}{{"tcp", "TCP", false}, {"tcp6", "TCP IPv6", true}, {"udp", "UDP", false}, {"udp6", "UDP IPv6", true}} {
		f, er := os.Open("/proc/net/" + entry.name)
		if er != nil {
			warnings = append(warnings, "无法读取 /proc/net/"+entry.name+": "+er.Error())
			continue
		}
		scanned++
		rows, er := parseProcNet(f, entry.proto, port, owners, entry.v6)
		f.Close()
		if er != nil {
			return PortResult{}, fmt.Errorf("解析 /proc/net/%s: %w", entry.name, er)
		}
		out = append(out, rows...)
	}
	if scanned == 0 {
		return PortResult{}, errors.New("无法读取任何 /proc/net socket 表")
	}
	return PortResult{out, warnings}, nil
}
func checkDarwin(port int) (PortResult, error) {
	path, err := exec.LookPath("lsof")
	if err != nil {
		return PortResult{}, errors.New("macOS 需要安装 lsof 并确保其位于 PATH 中")
	}
	cmd := exec.Command(path, "-nP", "-iTCP:"+strconv.Itoa(port), "-iUDP:"+strconv.Itoa(port), "-FpcfnPT")
	b, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 && len(ee.Stderr) == 0 {
			return PortResult{}, nil
		}
		return PortResult{}, fmt.Errorf("lsof 查询失败: %w", err)
	}
	return parseLsof(string(b), port)
}

func parseLsof(text string, port int) (PortResult, error) {
	var out []ProcessDetail
	var current ProcessDetail
	protocol := "TCP"
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			pid, err := strconv.Atoi(line[1:])
			if err != nil {
				continue
			}
			current = ProcessDetail{PID: strconv.Itoa(pid), Name: "Unknown", Executable: "无法获取", ExecDir: "Unknown", WorkDir: "Unknown", CommandLine: "Unknown"}
			fillProcess(&current, pid)
		case 'c':
			current.Name = line[1:]
		case 'P':
			protocol = strings.ToUpper(line[1:])
		case 'n':
			local := line[1:]
			localOnly := strings.SplitN(local, "->", 2)[0]
			if !strings.HasSuffix(localOnly, ":"+strconv.Itoa(port)) {
				continue
			}
			record := current
			record.Protocol = protocol
			record.LocalAddr = localOnly
			record.State = "N/A"
			if strings.Contains(local, "->") {
				record.RemoteAddr = strings.SplitN(local, "->", 2)[1]
			}
			out = append(out, record)
		}
	}
	return PortResult{Processes: out}, nil
}

func processInfo(pid int, proto, local, remote, state string) ProcessDetail {
	p := ProcessDetail{PID: strconv.Itoa(pid), Name: "Unknown", Executable: "无法获取", ExecDir: "Unknown", WorkDir: "Unknown", CommandLine: "Unknown", Protocol: proto, LocalAddr: local, RemoteAddr: remote, State: state}
	fillProcess(&p, pid)
	return p
}
func fillProcess(p *ProcessDetail, pid int) {
	base := filepath.Join("/proc", strconv.Itoa(pid))
	if exe, e := os.Readlink(filepath.Join(base, "exe")); e == nil {
		p.Executable = exe
		p.Name = filepath.Base(exe)
		p.ExecDir = filepath.Dir(exe)
	}
	if wd, e := os.Readlink(filepath.Join(base, "cwd")); e == nil {
		p.WorkDir = wd
	}
	if cmd, e := os.ReadFile(filepath.Join(base, "cmdline")); e == nil {
		p.CommandLine = strings.ReplaceAll(strings.TrimRight(string(cmd), "\x00"), "\x00", " ")
	}
	if p.Executable == "无法获取" {
		if b, e := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output(); e == nil && strings.TrimSpace(string(b)) != "" {
			p.Name = strings.TrimSpace(string(b))
		}
	}
}
