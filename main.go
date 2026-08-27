package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows"
)

const (
	TH32CS_SNAPMODULE   = 0x00000008
	TH32CS_SNAPMODULE32 = 0x00000010

	PROCESS_QUERY_INFORMATION         = 0x0400
	PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

	TCP_TABLE_OWNER_PID_ALL = 5
	UDP_TABLE_OWNER_PID     = 1

	TCP_ESTABLISHED = 5
	TCP_LISTENING   = 2
)

type ProcessDetail struct {
	PID         string
	Name        string
	Executable  string
	ExecDir     string
	WorkDir     string
	CommandLine string
	Protocol    string
	LocalAddr   string
	RemoteAddr  string
	State       string
	Modules     []string
}

type MIB_TCPROW_OWNER_PID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

type MIB_TCP6ROW_OWNER_PID struct {
	LocalAddr     [16]byte
	LocalScopeId  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeId uint32
	RemotePort    uint32
	State         uint32
	OwningPid     uint32
}

type MIB_UDPROW_OWNER_PID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPid uint32
}

type MIB_UDP6ROW_OWNER_PID struct {
	LocalAddr    [16]byte
	LocalScopeId uint32
	LocalPort    uint32
	OwningPid    uint32
}

type MODULEENTRY32 struct {
	Size         uint32
	ModuleID     uint32
	ProcessID    uint32
	GlblcntUsage uint32
	ProccntUsage uint32
	ModBaseAddr  uintptr
	ModBaseSize  uint32
	HModule      windows.Handle
	SzModule     [256]uint16
	SzExePath    [260]uint16
}

var (
	iphlapi  = windows.NewLazySystemDLL("iphlpapi.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procGetExtendedTcpTable = iphlapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlapi.NewProc("GetExtendedUdpTable")

	procOpenProcess               = kernel32.NewProc("OpenProcess")
	procQueryFullProcessImageName = kernel32.NewProc("QueryFullProcessImageNameW")

	procCreateToolhelp32Snapshot = kernel32.NewProc("CreateToolhelp32Snapshot")
	procModule32First            = kernel32.NewProc("Module32FirstW")
	procModule32Next             = kernel32.NewProc("Module32NextW")
)

func main() {
	if len(os.Args) < 2 {
		fmt.Printf("用法: %s <端口号>\n", filepath.Base(os.Args[0]))
		fmt.Printf("示例: %s 8080\n", filepath.Base(os.Args[0]))
		return
	}

	port, err := strconv.Atoi(os.Args[1])
	if err != nil || port < 1 || port > 65535 {
		fmt.Println("错误：请输入 1-65535 的端口")
		return
	}

	printSystemInfo()

	fmt.Println()
	fmt.Println("===========================================================================")
	fmt.Printf("正在查询端口 [%d] ...\n", port)
	fmt.Println("===========================================================================")
	fmt.Println()

	processes, err := checkPortWindows(port)
	if err != nil {
		fmt.Printf("查询失败: %v\n", err)
		return
	}

	if len(processes) == 0 {
		fmt.Printf("未发现端口 [%d] 被占用。\n", port)
		return
	}

	for i, p := range processes {
		fmt.Printf("[%d] 进程基本信息:\n", i+1)
		fmt.Printf("  - PID:               %s\n", p.PID)
		fmt.Printf("  - 进程名称:          %s\n", p.Name)
		fmt.Printf("  - 网络协议:          %s\n", p.Protocol)
		fmt.Printf("  - 本地地址:          %s\n", p.LocalAddr)

		if p.RemoteAddr != "" {
			fmt.Printf("  - 远程地址:          %s\n", p.RemoteAddr)
		}

		fmt.Printf("  - 状态:              %s\n", p.State)
		fmt.Printf("  - 可执行文件:        %s\n", p.Executable)
		fmt.Printf("  - 执行目录:          %s\n", p.ExecDir)
		fmt.Printf("  - 启动命令行:        %s\n", p.CommandLine)

		fmt.Printf("  - DLL/模块:\n")

		if len(p.Modules) == 0 {
			fmt.Println("      * 无法获取模块")
		} else {
			limit := len(p.Modules)
			if limit > 8 {
				limit = 8
			}

			for j := 0; j < limit; j++ {
				fmt.Printf("      * %s\n", p.Modules[j])
			}

			if len(p.Modules) > limit {
				fmt.Printf("      * ... 还有 %d 个模块\n", len(p.Modules)-limit)
			}
		}

		fmt.Println(strings.Repeat("-", 75))
	}
}

func printSystemInfo() {
	fmt.Println("【当前系统详细信息】")
	fmt.Printf("  - 运行架构:          %s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Printf("  - CPU核心数:         %d\n", runtime.NumCPU())

	var osList []struct {
		Caption                string
		Version                string
		OSArchitecture         string
		BuildNumber            string
		TotalVisibleMemorySize uint64
		FreePhysicalMemory     uint64
	}

	err := wmi.Query(
		"SELECT Caption, Version, OSArchitecture, BuildNumber, TotalVisibleMemorySize, FreePhysicalMemory FROM Win32_OperatingSystem",
		&osList,
	)

	if err == nil && len(osList) > 0 {
		o := osList[0]

		fmt.Printf("  - 操作系统:           %s\n", o.Caption)
		fmt.Printf("  - 系统版本:           %s\n", o.Version)
		fmt.Printf("  - Build:              %s\n", o.BuildNumber)
		fmt.Printf("  - 系统架构:           %s\n", o.OSArchitecture)
		fmt.Printf("  - 内存:               %d MB / %d MB\n",
			o.FreePhysicalMemory/1024,
			o.TotalVisibleMemorySize/1024,
		)
	}
}

// ============================================================
// TCP
// ============================================================

func getTCPTable() ([]MIB_TCPROW_OWNER_PID, error) {
	var size uint32

	ret, _, _ := procGetExtendedTcpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(windows.AF_INET),
		TCP_TABLE_OWNER_PID_ALL,
		0,
	)

	if ret != 0 && ret != 122 {
		return nil, windows.Errno(ret)
	}

	buf := make([]byte, size)

	ret, _, _ = procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(windows.AF_INET),
		TCP_TABLE_OWNER_PID_ALL,
		0,
	)

	if ret != 0 {
		return nil, windows.Errno(ret)
	}

	count := *(*uint32)(unsafe.Pointer(&buf[0]))

	rowSize := uint32(unsafe.Sizeof(MIB_TCPROW_OWNER_PID{}))

	rows := make([]MIB_TCPROW_OWNER_PID, 0, count)

	offset := uintptr(4)

	for i := uint32(0); i < count; i++ {
		row := *(*MIB_TCPROW_OWNER_PID)(
			unsafe.Pointer(uintptr(unsafe.Pointer(&buf[0])) + offset),
		)

		rows = append(rows, row)
		offset += uintptr(rowSize)
	}

	return rows, nil
}

// ============================================================
// UDP
// ============================================================

func getUDPTable() ([]MIB_UDPROW_OWNER_PID, error) {
	var size uint32

	ret, _, _ := procGetExtendedUdpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(windows.AF_INET),
		UDP_TABLE_OWNER_PID,
		0,
	)

	if ret != 0 && ret != 122 {
		return nil, windows.Errno(ret)
	}

	buf := make([]byte, size)

	ret, _, _ = procGetExtendedUdpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(windows.AF_INET),
		UDP_TABLE_OWNER_PID,
		0,
	)

	if ret != 0 {
		return nil, windows.Errno(ret)
	}

	count := *(*uint32)(unsafe.Pointer(&buf[0]))

	rowSize := uint32(unsafe.Sizeof(MIB_UDPROW_OWNER_PID{}))

	rows := make([]MIB_UDPROW_OWNER_PID, 0, count)

	offset := uintptr(4)

	for i := uint32(0); i < count; i++ {
		row := *(*MIB_UDPROW_OWNER_PID)(
			unsafe.Pointer(uintptr(unsafe.Pointer(&buf[0])) + offset),
		)

		rows = append(rows, row)
		offset += uintptr(rowSize)
	}

	return rows, nil
}

// ============================================================
// 查询端口
// ============================================================

func checkPortWindows(port int) ([]ProcessDetail, error) {
	var result []ProcessDetail
	seen := make(map[uint32]bool)

	tcpRows, err := getTCPTable()
	if err != nil {
		return nil, fmt.Errorf("TCP 查询失败: %w", err)
	}

	for _, row := range tcpRows {
		localPort := ntohs(uint16(row.LocalPort))

		if int(localPort) != port {
			continue
		}

		pid := row.OwningPid

		detail := getProcessDetail(pid)

		detail.PID = strconv.FormatUint(uint64(pid), 10)
		detail.Protocol = "TCP"
		detail.LocalAddr = fmt.Sprintf(
			"%s:%d",
			ipv4(row.LocalAddr),
			localPort,
		)
		detail.State = tcpState(row.State)

		if row.RemoteAddr != 0 {
			detail.RemoteAddr = fmt.Sprintf(
				"%s:%d",
				ipv4(row.RemoteAddr),
				ntohs(uint16(row.RemotePort)),
			)
		}

		if !seen[pid] {
			result = append(result, detail)
			seen[pid] = true
		}
	}

	udpRows, err := getUDPTable()
	if err != nil {
		return result, nil
	}

	for _, row := range udpRows {
		localPort := ntohs(uint16(row.LocalPort))

		if int(localPort) != port {
			continue
		}

		pid := row.OwningPid

		detail := getProcessDetail(pid)

		detail.PID = strconv.FormatUint(uint64(pid), 10)
		detail.Protocol = "UDP"
		detail.LocalAddr = fmt.Sprintf(
			"%s:%d",
			ipv4(row.LocalAddr),
			localPort,
		)
		detail.State = "N/A"

		if !seen[pid] {
			result = append(result, detail)
			seen[pid] = true
		}
	}

	return result, nil
}

// ============================================================
// PID → 进程信息
// ============================================================

func getProcessDetail(pid uint32) ProcessDetail {
	detail := ProcessDetail{
		PID:         strconv.FormatUint(uint64(pid), 10),
		Name:        "Unknown",
		Executable:  "无法获取",
		ExecDir:     "Unknown",
		WorkDir:     "Unknown",
		CommandLine: "Unknown",
	}

	path, err := getProcessPath(pid)

	if err == nil && path != "" {
		detail.Executable = path
		detail.Name = filepath.Base(path)
		detail.ExecDir = filepath.Dir(path)
	}

	detail.Modules = getProcessModules(pid)

	// WMI 只作为命令行补充
	cmdline := getCommandLineWMI(pid)

	if cmdline != "" {
		detail.CommandLine = cmdline
	}

	return detail
}

// ============================================================
// PID → EXE 路径
// ============================================================

func getProcessPath(pid uint32) (string, error) {

	handle, _, err := procOpenProcess.Call(
		PROCESS_QUERY_LIMITED_INFORMATION,
		0,
		uintptr(pid),
	)

	if handle == 0 {
		return "", err
	}

	defer windows.CloseHandle(windows.Handle(handle))

	buffer := make([]uint16, 32768)
	size := uint32(len(buffer))

	ret, _, err := procQueryFullProcessImageName.Call(
		handle,
		0,
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&size)),
	)

	if ret == 0 {
		return "", err
	}

	return windows.UTF16ToString(buffer[:size]), nil
}

// ============================================================
// PID → DLL 模块
// ============================================================

func getProcessModules(pid uint32) []string {

	snapshot, _, _ := procCreateToolhelp32Snapshot.Call(
		TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,
		uintptr(pid),
	)

	if snapshot == 0 || snapshot == ^uintptr(0) {
		return nil
	}

	defer windows.CloseHandle(windows.Handle(snapshot))

	var module MODULEENTRY32
	module.Size = uint32(unsafe.Sizeof(module))

	ret, _, _ := procModule32First.Call(
		snapshot,
		uintptr(unsafe.Pointer(&module)),
	)

	if ret == 0 {
		return nil
	}

	var modules []string

	for {
		path := windows.UTF16ToString(module.SzExePath[:])

		if path != "" {
			modules = append(modules, path)
		}

		ret, _, _ = procModule32Next.Call(
			snapshot,
			uintptr(unsafe.Pointer(&module)),
		)

		if ret == 0 {
			break
		}
	}

	return modules
}

// ============================================================
// WMI → CommandLine
// ============================================================

func getCommandLineWMI(pid uint32) string {

	type Win32Process struct {
		CommandLine *string
	}

	query := fmt.Sprintf(
		"SELECT CommandLine FROM Win32_Process WHERE ProcessId = %d",
		pid,
	)

	var processes []Win32Process

	err := wmi.Query(query, &processes)

	if err != nil || len(processes) == 0 {
		return ""
	}

	if processes[0].CommandLine == nil {
		return ""
	}

	return *processes[0].CommandLine
}

// ============================================================
// 工具函数
// ============================================================

func ipv4(addr uint32) string {
	return fmt.Sprintf(
		"%d.%d.%d.%d",
		byte(addr),
		byte(addr>>8),
		byte(addr>>16),
		byte(addr>>24),
	)
}

func ntohs(v uint16) uint16 {
	return (v>>8)&0xff | (v<<8)&0xff00
}

func tcpState(state uint32) string {
	switch state {
	case 1:
		return "CLOSED"
	case 2:
		return "LISTENING"
	case 3:
		return "SYN-SENT"
	case 4:
		return "SYN-RECEIVED"
	case 5:
		return "ESTABLISHED"
	case 6:
		return "FIN-WAIT-1"
	case 7:
		return "FIN-WAIT-2"
	case 8:
		return "CLOSE-WAIT"
	case 9:
		return "CLOSING"
	case 10:
		return "LAST-ACK"
	case 11:
		return "TIME-WAIT"
	case 12:
		return "DELETE-TCB"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", state)
	}
}
