package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

type ProcessDetail struct {
	PID, Name, Executable, ExecDir, WorkDir, CommandLine string
	Protocol, LocalAddr, RemoteAddr, State               string
	Modules                                              []string
}

type PortResult struct {
	Processes []ProcessDetail
	Warnings  []string
}

type PortChecker func(int) (PortResult, error)

func main() {
	code := run(os.Args[1:], os.Stdin, os.Stdout, checkPort)
	os.Exit(code)
}

func run(args []string, in io.Reader, out io.Writer, check PortChecker) int {
	flags := flag.NewFlagSet(filepath.Base(os.Args[0]), flag.ContinueOnError)
	flags.SetOutput(out)
	help := flags.Bool("help", false, "显示帮助")
	flags.BoolVar(help, "h", false, "显示帮助")
	flags.Usage = func() {
		fmt.Fprintf(out, "用法: %s [端口号|--help]\n无参数时进入交互查询；输入 q/quit/exit 退出。\n", filepath.Base(os.Args[0]))
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *help {
		flags.Usage()
		return 0
	}
	if flags.NArg() > 1 {
		flags.Usage()
		return 2
	}
	if flags.NArg() == 1 {
		port, err := parsePort(flags.Arg(0))
		if err != nil {
			fmt.Fprintln(out, "错误：请输入 1-65535 的端口")
			return 2
		}
		return query(port, out, check)
	}

	scanner := bufio.NewScanner(in)
	for {
		fmt.Fprint(out, "请输入要查询的端口 (q/quit/exit 退出): ")
		if !scanner.Scan() {
			if err := scanner.Err(); err != nil {
				fmt.Fprintf(out, "读取输入失败: %v\n", err)
				return 1
			}
			return 0
		}
		input := strings.TrimSpace(scanner.Text())
		if strings.EqualFold(input, "q") || strings.EqualFold(input, "quit") || strings.EqualFold(input, "exit") {
			return 0
		}
		port, err := parsePort(input)
		if err != nil {
			fmt.Fprintln(out, "错误：请输入 1-65535 的端口")
			continue
		}
		if query(port, out, check) != 0 {
			return 1
		}
	}
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, errors.New("invalid port")
	}
	return p, nil
}

func query(port int, out io.Writer, check PortChecker) int {
	fmt.Fprintf(out, "\n[%s/%s] 查询端口 [%d]\n", runtime.GOOS, runtime.GOARCH, port)
	result, err := check(port)
	if err != nil {
		fmt.Fprintf(out, "查询失败: %v\n", err)
		return 1
	}
	for _, warning := range result.Warnings {
		fmt.Fprintf(out, "警告: %s\n", warning)
	}
	if len(result.Processes) == 0 {
		fmt.Fprintf(out, "未发现端口 [%d] 被占用。\n", port)
		return 0
	}
	for i, p := range result.Processes {
		fmt.Fprintf(out, "[%d] 进程基本信息:\n  - PID:               %s\n  - 进程名称:          %s\n  - 网络协议:          %s\n  - 本地地址:          %s\n", i+1, p.PID, p.Name, p.Protocol, p.LocalAddr)
		if p.RemoteAddr != "" {
			fmt.Fprintf(out, "  - 远程地址:          %s\n", p.RemoteAddr)
		}
		fmt.Fprintf(out, "  - 状态:              %s\n  - 可执行文件:        %s\n  - 执行目录:          %s\n  - 工作目录:          %s\n  - 启动命令行:        %s\n  - DLL/模块:\n", p.State, p.Executable, p.ExecDir, p.WorkDir, p.CommandLine)
		if len(p.Modules) == 0 {
			fmt.Fprintln(out, "      * 无法获取模块")
		} else {
			n := len(p.Modules)
			if n > 8 {
				n = 8
			}
			for _, m := range p.Modules[:n] {
				fmt.Fprintf(out, "      * %s\n", m)
			}
			if len(p.Modules) > n {
				fmt.Fprintf(out, "      * ... 还有 %d 个模块\n", len(p.Modules)-n)
			}
		}
		fmt.Fprintln(out, strings.Repeat("-", 75))
	}
	return 0
}
