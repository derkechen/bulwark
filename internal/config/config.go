// 配置管理：加载、校验、热更新
// 配置优先级：环境变量（BULWARK_*） > 配置文件（config.yaml） > 内置默认值
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/derkechen/bulwark/internal/deploy"
	"gopkg.in/yaml.v3"
)

// Config 全局配置结构体
type Config struct {
	Server      ServerConfig      `yaml:"server"`       // Web 面板服务
	Log         LogConfig         `yaml:"log"`          // 日志监控
	Detection   DetectionConfig   `yaml:"detection"`    // 检测配置
	Ban         BanConfig         `yaml:"ban"`          // 封禁配置
	Whitelist   WhitelistConfig   `yaml:"whitelist"`    // 白名单
	Rules       RulesConfig       `yaml:"rules"`        // 规则配置
	Geo         GeoConfig         `yaml:"geo"`          // IP 归属地
	Performance PerformanceConfig `yaml:"performance"`  // 性能配置
	Storage     StorageConfig     `yaml:"storage"`      // 持久化
	Logging     LoggingConfig     `yaml:"logging"`      // 运行日志
	Resource    ResourceConfig    `yaml:"resource"`     // 资源限制
}

// ServerConfig Web 面板服务配置
type ServerConfig struct {
	Listen   string `yaml:"listen"`    // 监听地址（默认 127.0.0.1:9090）
	AuthUser string `yaml:"auth_user"` // Basic Auth 用户名
	AuthPass string `yaml:"auth_pass"` // Basic Auth 密码（设置后生效；留空首次启动自动生成）
	TLS      bool   `yaml:"tls"`       // 是否启用 HTTPS
}

// LogConfig 日志监控配置
type LogConfig struct {
	Directories    []string `yaml:"directories"`      // 日志目录列表
	Format         string   `yaml:"format"`           // auto / nginx_combined / apache_combined 等
	MaxFileSizeMB  int      `yaml:"max_file_size_mb"` // 单文件最大处理大小
	IncludeRotated bool     `yaml:"include_rotated"`  // 是否包含轮转文件
}

// DetectionConfig 检测配置
type DetectionConfig struct {
	Window            string          `yaml:"window"`             // 检测窗口（如 "2h"）
	AdaptiveThreshold bool            `yaml:"adaptive_threshold"` // 自适应阈值
	Reputation        ReputationCfg   `yaml:"reputation"`         // 信誉评分
	ChainDetection    ChainDetectCfg  `yaml:"chain_detection"`    // 攻击链关联
}

// ReputationCfg 信誉评分配置
type ReputationCfg struct {
	Enabled      bool   `yaml:"enabled"`       // 是否启用
	HalfLife     string `yaml:"half_life"`     // 衰减半衰期
	InitialScore int    `yaml:"initial_score"` // 初始分数
}

// ChainDetectCfg 攻击链关联配置
type ChainDetectCfg struct {
	Enabled bool   `yaml:"enabled"` // 是否启用
	Window  string `yaml:"window"`  // 关联时间窗口
}

// BanConfig 封禁配置
type BanConfig struct {
	DefaultTTL string         `yaml:"default_ttl"` // 默认封禁时长
	MaxTTL     string         `yaml:"max_ttl"`     // 最大封禁时长（0=永久）
	Firewall   FirewallConfig `yaml:"firewall"`    // 防火墙配置
	SegmentBan SegmentBanCfg  `yaml:"segment_ban"` // 段封禁
	RateLimit  RateLimitCfg   `yaml:"rate_limit"`  // 限速响应
}

// RateLimitCfg 限速响应配置（分级响应的最低级：警告→限速）
type RateLimitCfg struct {
	Enabled    bool   `yaml:"enabled"`     // 是否启用限速
	Rate       int    `yaml:"rate"`        // 每秒允许请求数（超出丢弃）
	Burst      int    `yaml:"burst"`       // 突发容量（packets）
	TTL        string `yaml:"ttl"`         // 限速持续时长
	TriggerLvl int    `yaml:"trigger_level"` // 触发限速的封禁级别（1=警告级）
}

// FirewallConfig 防火墙配置
type FirewallConfig struct {
	Backend       string `yaml:"backend"`        // auto / nftables / iptables
	Chain         string `yaml:"chain"`          // 防火墙链
	Table         string `yaml:"table"`          // nftables 表名
	BatchSize     int    `yaml:"batch_size"`     // 批量提交大小
	FlushInterval string `yaml:"flush_interval"` // 最大等待时间
}

// SegmentBanCfg 段封禁配置
type SegmentBanCfg struct {
	Enabled   bool   `yaml:"enabled"`    // 是否启用
	PrefixV4  int    `yaml:"prefix_v4"`  // IPv4 段前缀
	Threshold int    `yaml:"threshold"`  // 触发阈值
	TTL       string `yaml:"ttl"`        // 段封禁时长
}

// WhitelistConfig 白名单配置
type WhitelistConfig struct {
	Builtin []string `yaml:"builtin"` // 内置白名单（不可删除）
	Custom  []string `yaml:"custom"`  // 自定义白名单
	File    string   `yaml:"file"`    // 白名单文件路径
}

// RulesConfig 规则配置
type RulesConfig struct {
	File       string `yaml:"file"`        // 规则文件路径
	AutoReload bool   `yaml:"auto_reload"` // 文件变更自动重载
	Preset     string `yaml:"preset"`      // 预设规则包
}

// GeoConfig IP 归属地配置
type GeoConfig struct {
	Engine     string        `yaml:"engine"`      // 归属地引擎
	DataDir    string        `yaml:"data_dir"`    // xdb 数据目录
	CacheMode  string        `yaml:"cache_mode"`  // file / vindex / memory
	AutoUpdate GeoUpdateCfg  `yaml:"auto_update"` // 自动更新
	Policy     GeoPolicyCfg  `yaml:"policy"`      // 地域策略
}

// GeoUpdateCfg 归属地数据库自动更新配置
type GeoUpdateCfg struct {
	Enabled   bool   `yaml:"enabled"`    // 是否自动更新
	Interval  string `yaml:"interval"`   // 更新间隔
	Source    string `yaml:"source"`     // github / custom
	CustomURL string `yaml:"custom_url"` // 自定义下载地址
}

// GeoPolicyCfg 地域策略配置
type GeoPolicyCfg struct {
	BlockedCountries    []string `yaml:"blocked_countries"`    // 禁止访问的国家
	SuspiciousCountries []string `yaml:"suspicious_countries"` // 高嫌疑国家
}

// PerformanceConfig 性能配置
type PerformanceConfig struct {
	Workers       int `yaml:"workers"`         // 解析 worker 数（0=自动）
	MaxMemoryMB   int `yaml:"max_memory_mb"`   // 内存上限
	MaxIPs        int `yaml:"max_ips"`         // 最大跟踪 IP 数
	GCPercent     int `yaml:"gc_percent"`      // GC 激进程度
}

// StorageConfig 持久化配置
type StorageConfig struct {
	DataDir string      `yaml:"data_dir"` // 数据目录
	Backup  BackupCfg   `yaml:"backup"`   // 备份配置
}

// BackupCfg 备份配置
type BackupCfg struct {
	Enabled  bool   `yaml:"enabled"`  // 是否启用
	Interval string `yaml:"interval"` // 备份间隔
	Keep     int    `yaml:"keep"`     // 保留天数
}

// LoggingConfig 运行日志配置
type LoggingConfig struct {
	Level      string `yaml:"level"`        // debug / info / warn / error
	File       string `yaml:"file"`         // 日志文件路径
	Stdout     bool   `yaml:"stdout"`       // 输出到标准输出
	MaxSizeMB  int    `yaml:"max_size_mb"`  // 单文件最大大小
	MaxAgeDays int    `yaml:"max_age_days"` // 保留天数
	Compress   bool   `yaml:"compress"`     // 是否压缩
}

// ResourceConfig 资源限制配置
type ResourceConfig struct {
	MaxMemoryMB    int `yaml:"max_memory_mb"`     // 内存硬上限
	MaxCPUPercent  int `yaml:"max_cpu_percent"`   // CPU 软上限
	MaxIPsTracked  int `yaml:"max_ips_tracked"`   // 滑动窗口最大 IP 数
	MaxBanEntries  int `yaml:"max_ban_entries"`   // 最大封禁条目
	GCTargetPct    int `yaml:"gc_target_percent"` // Go GC 目标
	WorkerCount    int `yaml:"worker_count"`      // 解析 worker 数（0=自动）
}

// Load 加载配置（自动检测部署模式，应用环境变量覆盖）
func Load() (*Config, error) {
	mode := deploy.Detect()

	// 根据部署模式确定默认路径
	var configPath string
	if envPath := os.Getenv("BULWARK_CONFIG"); envPath != "" {
		configPath = envPath
	} else if mode == deploy.ModeDocker {
		configPath = "/config/config.yaml"
	} else {
		configPath = "/etc/bulwark/config.yaml"
	}

	// 从默认配置开始
	cfg := Default()

	// 加载配置文件（不存在则使用默认值）
	if data, err := os.ReadFile(configPath); err == nil {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("配置文件解析失败 [%s]: %w", configPath, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("配置文件读取失败 [%s]: %w", configPath, err)
	}

	// 环境变量最终覆盖
	applyEnvOverrides(cfg)

	// Docker 模式自动调整
	if mode == deploy.ModeDocker {
		cfg.Logging.Stdout = true
		if cfg.Server.Listen == "127.0.0.1:9090" {
			cfg.Server.Listen = "0.0.0.0:9090"
		}
		if len(cfg.Log.Directories) == 0 {
			cfg.Log.Directories = discoverDockerLogs("/logs")
		}
	}

	return cfg, nil
}

// Path 返回当前部署模式下解析的配置文件路径（与 Load 保持一致）
func Path() string {
	if envPath := os.Getenv("BULWARK_CONFIG"); envPath != "" {
		return envPath
	}
	if deploy.Detect() == deploy.ModeDocker {
		return "/config/config.yaml"
	}
	return "/etc/bulwark/config.yaml"
}

// ReadFile 读取配置文件并叠加到默认配置（不含环境变量/部署调整），用于编辑回写
func ReadFile(path string) (*Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err == nil {
		if uerr := yaml.Unmarshal(data, cfg); uerr != nil {
			return nil, fmt.Errorf("配置文件解析失败 [%s]: %w", path, uerr)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("配置文件读取失败 [%s]: %w", path, err)
	}
	return cfg, nil
}

// WriteAtomic 原子写回配置文件（临时文件 + rename），避免中途损坏
func WriteAtomic(path string, cfg *Config) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("配置序列化失败: %w", err)
	}
	header := "# 磐盾（Bulwark）配置文件\n# 优先级：环境变量(BULWARK_*) > 本文件 > 内置默认值\n"
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("创建配置目录失败: %w", err)
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append([]byte(header), data...), 0o640); err != nil {
		return fmt.Errorf("写入临时配置失败: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("替换配置文件失败: %w", err)
	}
	return nil
}

// Default 返回内置默认配置
func Default() *Config {
	return &Config{
		Server: ServerConfig{
			Listen:   "127.0.0.1:9090",
			AuthUser: "admin",
			AuthPass: "",
			TLS:      false,
		},
		Log: LogConfig{
			Directories:    nil, // 自动发现
			Format:         "auto",
			MaxFileSizeMB:  500,
			IncludeRotated: true,
		},
		Detection: DetectionConfig{
			Window:            "2h",
			AdaptiveThreshold: true,
			Reputation: ReputationCfg{
				Enabled:      true,
				HalfLife:     "24h",
				InitialScore: 100,
			},
			ChainDetection: ChainDetectCfg{
				Enabled: true,
				Window:  "10m",
			},
		},
		Ban: BanConfig{
			DefaultTTL: "72h",
			MaxTTL:     "0",
			Firewall: FirewallConfig{
				Backend:       "auto",
				Chain:         "INPUT",
				Table:         "bulwark",
				BatchSize:     50,
				FlushInterval: "100ms",
			},
			SegmentBan: SegmentBanCfg{
				Enabled:   true,
				PrefixV4:  24,
				Threshold: 3,
				TTL:       "1h",
			},
			RateLimit: RateLimitCfg{
				Enabled:    true,
				Rate:       50,  // 每秒 50 请求
				Burst:      100, // 突发 100 包
				TTL:        "10m",
				TriggerLvl: 1, // 警告级触发限速
			},
		},
		Whitelist: WhitelistConfig{
			Builtin: []string{"127.0.0.1", "::1"},
			Custom:  nil,
			File:    "",
		},
		Rules: RulesConfig{
			File:       "",
			AutoReload: true,
			Preset:     "default",
		},
		Geo: GeoConfig{
			Engine:    "ip2region",
			DataDir:   "",
			CacheMode: "vindex",
			AutoUpdate: GeoUpdateCfg{
				Enabled:  true,
				Interval: "24h",
				Source:   "github",
			},
		},
		Performance: PerformanceConfig{
			Workers:     0, // 自动
			MaxMemoryMB: 80,
			MaxIPs:      50000,
			GCPercent:   50,
		},
		Storage: StorageConfig{
			DataDir: "",
			Backup: BackupCfg{
				Enabled:  true,
				Interval: "24h",
				Keep:     7,
			},
		},
		Logging: LoggingConfig{
			Level:      "info",
			File:       "",
			Stdout:     false,
			MaxSizeMB:  10,
			MaxAgeDays: 7,
			Compress:   true,
		},
		Resource: ResourceConfig{
			MaxMemoryMB:   80,
			MaxCPUPercent: 10,
			MaxIPsTracked: 50000,
			MaxBanEntries: 100000,
			GCTargetPct:   50,
			WorkerCount:   0,
		},
	}
}

// applyEnvOverrides 应用环境变量覆盖（BULWARK_* 前缀）
func applyEnvOverrides(cfg *Config) {
	if v := os.Getenv("BULWARK_DATA"); v != "" {
		cfg.Storage.DataDir = v
	}
	if v := os.Getenv("BULWARK_LOGS"); v != "" {
		cfg.Log.Directories = []string{v}
	}
	if v := os.Getenv("BULWARK_GEO"); v != "" {
		cfg.Geo.DataDir = v
	}
	if v := os.Getenv("BULWARK_WEB_LISTEN"); v != "" {
		cfg.Server.Listen = v
	}
	if v := os.Getenv("BULWARK_WEB_USER"); v != "" {
		cfg.Server.AuthUser = v
	}
	if v := os.Getenv("BULWARK_WEB_PASS"); v != "" {
		cfg.Server.AuthPass = v
	}
	if v := os.Getenv("BULWARK_FIREWALL_CHAIN"); v != "" {
		cfg.Ban.Firewall.Chain = v
	}
	if v := os.Getenv("BULWARK_FIREWALL_BACKEND"); v != "" {
		cfg.Ban.Firewall.Backend = v
	}
	if v := os.Getenv("BULWARK_LOG_LEVEL"); v != "" {
		cfg.Logging.Level = v
	}
}

// discoverDockerLogs 发现 Docker 容器内 /logs 下的子目录
func discoverDockerLogs(base string) []string {
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, base+"/"+e.Name())
		}
	}
	return dirs
}

// ParseDuration 解析时间字符串（如 "72h"、"100ms"、"24h"）
func ParseDuration(s string) (time.Duration, error) {
	if s == "" || s == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		// 尝试纯数字（秒）
		if sec, serr := strconv.Atoi(s); serr == nil {
			return time.Duration(sec) * time.Second, nil
		}
		return 0, fmt.Errorf("无法解析时间: %s", s)
	}
	return d, nil
}
