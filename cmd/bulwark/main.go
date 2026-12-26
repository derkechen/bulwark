// 磐盾（Bulwark）— Linux 单机高性能自适应 Web 应用防护系统
// 主入口：CLI 命令分发 + daemon 启动
package main

import (
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/derkechen/bulwark/internal/config"
	"github.com/derkechen/bulwark/internal/daemon"
	"github.com/derkechen/bulwark/internal/deploy"
)

// 版本信息（编译时注入）
var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	// 解析命令行参数
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}

	cmd := os.Args[1]

	switch cmd {
	case "daemon":
		// 守护进程模式（systemd / Docker 启动）
		runDaemon()
	case "version", "--version", "-v":
		fmt.Printf("磐盾 (Bulwark) %s\n", version)
		fmt.Printf("  提交: %s\n", commit)
		fmt.Printf("  构建: %s\n", date)
		fmt.Printf("  部署模式: %s\n", deploy.Detect())
	case "install":
		// 一键安装（二进制部署时自动配置 systemd）
		runInstall()
	case "status":
		runStatus()
	case "healthcheck":
		// Docker HEALTHCHECK 专用
		runHealthcheck()
	case "config":
		// 配置子命令：config init [--output 路径]
		runConfigCmd(os.Args[2:])
	case "rules":
		// 规则子命令：rules init [--output 路径]
		runRulesCmd(os.Args[2:])
	case "geo":
		// 归属地子命令：geo <ip>... 查询 / geo refresh 更新数据库
		runGeoCmd(os.Args[2:])
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

// runDaemon 启动主守护进程
func runDaemon() {
	// 加载配置
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 配置加载失败: %v\n", err)
		os.Exit(1)
	}

	// 创建并启动守护进程
	d, err := daemon.New(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 初始化失败: %v\n", err)
		os.Exit(1)
	}

	// 信号处理：优雅关闭
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	go func() {
		for sig := range sigCh {
			switch sig {
			case syscall.SIGHUP:
				// 热加载配置
				d.Reload()
			case syscall.SIGINT, syscall.SIGTERM:
				// 优雅关闭
				d.Shutdown()
				return
			}
		}
	}()

	// 启动（阻塞）
	if err := d.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 启动失败: %v\n", err)
		os.Exit(1)
	}
}

// runConfigCmd 处理 config 子命令组
func runConfigCmd(args []string) {
	if len(args) > 0 && args[0] == "init" {
		if err := configInit(parseOutputFlag(args[1:])); err != nil {
			fmt.Fprintf(os.Stderr, "[错误] 生成配置失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[磐盾] 默认配置已生成")
		return
	}
	fmt.Fprintln(os.Stderr, "用法: bulwark config init [--output 路径]")
	os.Exit(1)
}

// runRulesCmd 处理 rules 子命令组
func runRulesCmd(args []string) {
	if len(args) > 0 && args[0] == "init" {
		if err := rulesInit(parseOutputFlag(args[1:])); err != nil {
			fmt.Fprintf(os.Stderr, "[错误] 生成规则失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[磐盾] 预置规则已生成")
		return
	}
	fmt.Fprintln(os.Stderr, "用法: bulwark rules init [--output 路径]")
	os.Exit(1)
}

// parseOutputFlag 从参数中提取 --output/-o 的值
func parseOutputFlag(args []string) string {
	for i := 0; i < len(args); i++ {
		if (args[i] == "--output" || args[i] == "-o") && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(args[i], "--output=") {
			return strings.TrimPrefix(args[i], "--output=")
		}
	}
	return ""
}

// printUsage 打印使用说明
func printUsage() {
	fmt.Println(`磐盾 (Bulwark) — Linux 单机高性能 Web 应用防护系统

用法:
  bulwark <命令>

命令:
  daemon        启动守护进程（前台运行，systemd/Docker 使用）
  install       一键安装（写入 systemd 服务 + 生成配置/规则 + 启动）
  status        查看运行状态
  healthcheck   健康检查（Docker HEALTHCHECK 用）
  config init   生成默认配置文件（--output 指定路径）
  rules init    生成预置规则文件（--output 指定路径）
  geo <ip>      查询 IP 归属地（离线 xdb）；geo refresh 更新数据库
  version       显示版本信息
  help          显示本帮助`)
}
