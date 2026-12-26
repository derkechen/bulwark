// 部署模式自动检测
// 根据环境特征判断当前运行在二进制部署还是 Docker 容器内
package deploy

import (
	"os"
	"strings"
)

// Mode 部署模式枚举
type Mode int

const (
	ModeBinary Mode = iota // 二进制直接部署（systemd 管理）
	ModeDocker             // Docker 容器部署
)

// String 返回部署模式的中文描述
func (m Mode) String() string {
	switch m {
	case ModeDocker:
		return "Docker 容器"
	default:
		return "二进制（systemd）"
	}
}

// Detect 自动检测当前部署模式
// 检测优先级：
//  1. 环境变量 BULWARK_DOCKER=1 强制 Docker 模式
//  2. /.dockerenv 文件存在
//  3. /proc/1/cgroup 包含 docker/containerd 关键字
//  4. /run/.containerenv 文件存在（Podman）
func Detect() Mode {
	// 强制指定
	if os.Getenv("BULWARK_DOCKER") == "1" {
		return ModeDocker
	}

	// Docker 标志性文件
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return ModeDocker
	}

	// Podman 标志性文件
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return ModeDocker
	}

	// 检查 cgroup 信息
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		content := string(data)
		if strings.Contains(content, "docker") ||
			strings.Contains(content, "containerd") ||
			strings.Contains(content, "kubepods") {
			return ModeDocker
		}
	}

	return ModeBinary
}

// IsDocker 快捷判断是否为 Docker 环境
func IsDocker() bool {
	return Detect() == ModeDocker
}

// ConfigDir 返回配置文件目录（根据部署模式）
func ConfigDir() string {
	if IsDocker() {
		return "/config"
	}
	return "/etc/bulwark"
}

// DataDir 返回数据目录（根据部署模式）
func DataDir() string {
	if IsDocker() {
		return "/data"
	}
	return "/var/lib/bulwark"
}

// LogDir 返回日志目录（根据部署模式）
func LogDir() string {
	if IsDocker() {
		return "" // Docker 模式输出到 stdout
	}
	return "/var/log/bulwark"
}

// GeoDir 返回 ip2region 数据库目录
func GeoDir() string {
	if IsDocker() {
		return "/data/geo"
	}
	return "/var/lib/bulwark/geo"
}
