# port-check

查询本机端口及其关联进程信息，不会关闭进程或修改系统状态。

## 使用

- `port-check 8080`：查询一次后退出，保留原有命令行用法。
- `port-check`：进入交互模式，可重复输入端口；输入 `q`、`quit` 或 `exit` 退出。输入无效端口会重新提示，EOF 会正常退出。
- `port-check --help` / `port-check -h`：显示帮助。

端口范围为 1–65535。查询失败时程序返回非零状态；参数错误也返回非零状态。

## 平台与详情

支持 Windows、Linux、macOS。Windows 通过系统 TCP/UDP owner tables 查询 IPv4/IPv6，保留 WMI 进程详情；Linux 通过 `/proc/net` 和 `/proc/<pid>` 查询；macOS 使用 `lsof` 的机器可读输出，并用 `ps` 补充进程名。平台权限和系统策略可能限制路径、命令行或进程归属信息，结果会尽可能提供可用字段并提示部分限制。Linux 需要可访问 `/proc`；macOS 需要 `lsof` 在 PATH 中（通常系统自带；若缺失可通过 Homebrew：`brew install lsof`）。

Windows/Linux/macOS 上 socket ownership 查询均可能受权限限制；必要时以适当权限运行。无法读取查询表或调用查询工具时会报告错误，而不是错误地声称端口空闲。

## 构建

需要 Go（项目 go.mod 指定 Go 1.26）。在 macOS/Linux 运行 `./build.sh`，Windows 运行 `build.bat`。脚本从 PATH 使用 `go`，以 `CGO_ENABLED=0` 构建 Windows/Linux/macOS 的 amd64 和 arm64 共六个目标，输出到 `dist/`。

交叉编译只验证目标平台编译，不等同于在目标操作系统上验证运行时行为。CI 在三种原生 runner 上运行测试，并对六个目标进行构建。
