// 磐盾（Bulwark）CLI 子命令实现：install / status / healthcheck / config init / rules init
package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/derkechen/bulwark/internal/config"
	"github.com/derkechen/bulwark/internal/deploy"
	"gopkg.in/yaml.v3"
)

// systemdUnit 服务单元模板（%s 为二进制绝对路径）
const systemdUnit = `[Unit]
Description=Bulwark(磐盾) - 高性能单机 Web 应用防护系统
Documentation=https://github.com/derkechen/bulwark
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=%s daemon
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=5s
MemoryMax=128M
CPUQuota=20%%
TasksMax=32
NoNewPrivileges=false
ProtectSystem=strict
ReadWritePaths=/etc/bulwark /var/lib/bulwark /var/log/bulwark
ProtectHome=read-only
PrivateTmp=true
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH

[Install]
WantedBy=multi-user.target
`

// defaultRuleset 预置规则集（YAML），覆盖常见扫描器/敏感路径/404 洪水
const defaultRuleset = `# 磐盾（Bulwark）预置检测规则集
# 修改后保存即热更新，无需重启。字段说明见 docs/configuration.md
version: 1
rules:
  - name: 已知扫描器 UA
    enabled: true
    type: user_agent
    match:
      user_agents:
        - sqlmap
        - nikto
        - nmap
        - masscan
        - zgrab
        -acunetix
        - dirbuster
    threshold: 1
    window: 5m
    action: ban
    ttl: 24h
    severity: 4

  - name: 敏感路径探测
    enabled: true
    type: path
    match:
      paths:
        - /.env
        - /wp-login.php
        - /phpmyadmin
        - /.git/config
        - /adminer.php
        - /shell.php
    threshold: 3
    window: 5m
    action: ban
    ttl: 12h
    severity: 4

  - name: 404 洪水
    enabled: true
    type: status
    match:
      status:
        - 404
    threshold: 100
    window: 2m
    action: throttle
    ttl: 10m
    severity: 2
`

// runInstall 一键安装：写入 systemd 单元 + 生成默认配置 + 启用服务
func runInstall() {
	fmt.Println("[磐盾] 开始安装...")

	if deploy.IsDocker() {
		fmt.Fprintln(os.Stderr, "[错误] 检测到容器环境，无需执行 install（由 entrypoint 自动初始化）")
		os.Exit(1)
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "[错误] install 需要 root 权限（写 systemd 单元与 /etc/bulwark）")
		os.Exit(1)
	}

	binPath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 无法定位当前二进制: %v\n", err)
		os.Exit(1)
	}
	binPath, _ = filepath.EvalSymlinks(binPath)

	// 1. 创建目录
	for _, dir := range []string{deploy.ConfigDir(), deploy.DataDir(), deploy.LogDir(), deploy.GeoDir()} {
		if dir == "" {
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "[错误] 创建目录失败 %s: %v\n", dir, err)
			os.Exit(1)
		}
	}
	fmt.Printf("[磐盾] 目录就绪: %s / %s / %s\n", deploy.ConfigDir(), deploy.DataDir(), deploy.LogDir())

	// 2. 生成默认配置与规则
	cfgPath := filepath.Join(deploy.ConfigDir(), "config.yaml")
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		if err := configInit(cfgPath); err != nil {
			fmt.Fprintf(os.Stderr, "[错误] 生成配置失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[磐盾] 已生成配置: %s\n", cfgPath)
	}
	rulesPath := filepath.Join(deploy.ConfigDir(), "rules.yaml")
	if _, err := os.Stat(rulesPath); os.IsNotExist(err) {
		if err := rulesInit(rulesPath); err != nil {
			fmt.Fprintf(os.Stderr, "[错误] 生成规则失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[磐盾] 已生成规则: %s\n", rulesPath)
	}

	// 3. 写入 systemd 单元
	unitPath := "/etc/systemd/system/bulwark.service"
	if err := os.WriteFile(unitPath, []byte(fmt.Sprintf(systemdUnit, binPath)), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "[错误] 写入 systemd 单元失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[磐盾] 已写入服务单元: %s\n", unitPath)

	// 4. 重载并启用服务
	run("systemctl", "daemon-reload")
	run("systemctl", "enable", "bulwark.service")
	run("systemctl", "start", "bulwark.service")

	fmt.Println("[磐盾] 安装完成 ✅")
	fmt.Println("  查看状态: bulwark status")
	fmt.Printf("  Web 面板: http://%s （首次登录密码见配置 auth_pass）\n", "127.0.0.1:9090")
}

// runStatus 查看运行状态（systemd 或 Docker）
func runStatus() {
	fmt.Printf("磐盾 (Bulwark) %s\n", version)
	fmt.Printf("  部署模式: %s\n", deploy.Detect())
	fmt.Printf("  配置目录: %s\n", deploy.ConfigDir())
	fmt.Printf("  数据目录: %s\n", deploy.DataDir())

	if deploy.IsDocker() {
		// 容器内探测 Web 端口
		if ok := probeWeb(); ok {
			fmt.Println("  运行状态: 正常 (Web 端口可达)")
		} else {
			fmt.Println("  运行状态: 异常 (Web 端口不可达)")
			os.Exit(1)
		}
		return
	}

	// 二进制部署：查询 systemd
	if out, err := exec.Command("systemctl", "is-active", "bulwark.service").Output(); err == nil {
		fmt.Printf("  服务状态: %s\n", strings.TrimSpace(string(out)))
	} else {
		fmt.Println("  服务状态: 未运行 (systemctl is-active 失败)")
		os.Exit(1)
	}
}

// runHealthcheck Docker HEALTHCHECK：探测 Web 端口是否可达
func runHealthcheck() {
	if probeWeb() {
		os.Exit(0)
	}
	os.Exit(1)
}

// probeWeb 拨测配置中的 Web 监听地址
func probeWeb() bool {
	cfg, err := config.Load()
	if err != nil {
		return false
	}
	addr := cfg.Server.Listen
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// configInit 生成默认配置文件；output 为空时使用部署默认路径
func configInit(output string) error {
	if output == "" {
		output = filepath.Join(deploy.ConfigDir(), "config.yaml")
	}
	cfg := config.Default()
	// 将规则文件指向配置目录，安装/容器初始化后自动生效
	cfg.Rules.File = filepath.Join(deploy.ConfigDir(), "rules.yaml")

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	header := "# 磐盾（Bulwark）配置文件\n# 优先级：环境变量(BULWARK_*) > 本文件 > 内置默认值\n"
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	return os.WriteFile(output, append([]byte(header), data...), 0o640)
}

// rulesInit 生成预置规则文件；output 为空时使用部署默认路径
func rulesInit(output string) error {
	if output == "" {
		output = filepath.Join(deploy.ConfigDir(), "rules.yaml")
	}
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		return err
	}
	return os.WriteFile(output, []byte(defaultRuleset), 0o640)
}

// run 执行系统命令（安装流程用），忽略错误但打印告警
func run(name string, args ...string) {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "[警告] %s %s 执行失败: %v\n", name, strings.Join(args, " "), err)
	}
}
