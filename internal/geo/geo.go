// 地域引擎：封装 xdb 查询 + 每 IP 缓存 + 地域策略评估 + 数据库自动更新
// 设计要点：
//   - 归属地查询每个 IP 只做一次，结果缓存（避免热路径重复查询）
//   - 无 xdb 文件时优雅降级（返回未知，不阻断主流程）
//   - 支持从 GitHub 自动拉取最新 xdb 并热替换查询器
package geo

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// DefaultXdbURL ip2region 官方 IPv4 xdb 数据库下载地址（data/ip2region_v4.xdb；未配置自定义源时使用）
const DefaultXdbURL = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb"

// Policy 地域策略
type Policy struct {
	BlockedCountries    map[string]bool // 禁止访问的国家（直接封禁）
	SuspiciousCountries map[string]bool // 高嫌疑国家（降低阈值/加分）
}

// Action 地域策略动作
type PolicyAction int

const (
	PolicyAllow      PolicyAction = iota // 允许
	PolicySuspicious                     // 高嫌疑（增强监控）
	PolicyBlock                          // 封禁
)

// Engine 地域引擎
type Engine struct {
	searcher  *Searcher              // xdb 查询器（可热替换）
	cache     map[string]*cacheEntry // IP → 归属地缓存
	cacheMu   sync.RWMutex
	maxCache  int // 缓存上限（LRU 淘汰）
	policy    Policy
	logger    *slog.Logger
	xdbPath   string
	updateURL string       // xdb 更新源（手动/自动刷新使用）
	mu        sync.RWMutex // 保护 searcher 热替换
}

// cacheEntry 缓存条目
type cacheEntry struct {
	region   *Region
	lastSeen time.Time
}

// Config 地域引擎配置
type Config struct {
	XdbPath   string // xdb 文件路径
	MaxCache  int    // 缓存上限
	Policy    Policy // 地域策略
	Logger    *slog.Logger
	UpdateURL string // xdb 更新源（空则手动刷新时用官方默认）
}

// NewEngine 创建地域引擎（xdb 不存在时降级为仅缓存空结果）
func NewEngine(cfg Config) (*Engine, error) {
	if cfg.MaxCache <= 0 {
		cfg.MaxCache = 65536
	}
	e := &Engine{
		cache:     make(map[string]*cacheEntry),
		maxCache:  cfg.MaxCache,
		policy:    cfg.Policy,
		logger:    cfg.Logger,
		xdbPath:   cfg.XdbPath,
		updateURL: cfg.UpdateURL,
	}

	// 尝试加载 xdb（不存在则降级）
	if cfg.XdbPath != "" {
		if _, err := os.Stat(cfg.XdbPath); err == nil {
			s, err := NewSearcher(cfg.XdbPath)
			if err != nil {
				e.logger.Warn("xdb 加载失败，地域功能降级", "错误", err)
			} else {
				e.searcher = s
				e.logger.Info("地域查询引擎已加载", "xdb", cfg.XdbPath)
			}
		} else {
			e.logger.Warn("xdb 文件不存在，地域功能降级", "路径", cfg.XdbPath)
		}
	}
	return e, nil
}

// Lookup 查询 IP 归属地（带缓存）
func (e *Engine) Lookup(ip string) *Region {
	// 读缓存
	e.cacheMu.RLock()
	if entry, ok := e.cache[ip]; ok {
		e.cacheMu.RUnlock()
		return entry.region
	}
	e.cacheMu.RUnlock()

	// 缓存未命中，查询 xdb
	var region *Region
	e.mu.RLock()
	if e.searcher != nil {
		r, err := e.searcher.Search(ip)
		if err != nil {
			e.logger.Debug("归属地查询失败", "IP", ip, "错误", err)
			region = &Region{} // 空结果也缓存，避免重复查询
		} else {
			region = r
		}
	} else {
		region = &Region{} // 无查询器，返回空
	}
	e.mu.RUnlock()

	// 写缓存（含 LRU 淘汰）
	e.cacheMu.Lock()
	if len(e.cache) >= e.maxCache {
		e.evictOldest()
	}
	e.cache[ip] = &cacheEntry{region: region, lastSeen: time.Now()}
	e.cacheMu.Unlock()

	return region
}

// evictOldest 淘汰最久未访问的缓存条目（调用方需持有写锁）
func (e *Engine) evictOldest() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, v := range e.cache {
		if first || v.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.lastSeen
			first = false
		}
	}
	if oldestKey != "" {
		delete(e.cache, oldestKey)
	}
}

// EvaluatePolicy 评估 IP 的地域策略动作
func (e *Engine) EvaluatePolicy(ip string) PolicyAction {
	region := e.Lookup(ip)
	if region == nil || region.Country == "" {
		return PolicyAllow // 未知归属地不拦截（避免误伤）
	}

	country := region.Country
	if e.policy.BlockedCountries[country] {
		return PolicyBlock
	}
	if e.policy.SuspiciousCountries[country] {
		return PolicySuspicious
	}
	return PolicyAllow
}

// Country 返回 IP 所属国家（未知返回空串）
func (e *Engine) Country(ip string) string {
	r := e.Lookup(ip)
	if r == nil {
		return ""
	}
	return r.Country
}

// SetPolicy 更新地域策略（热加载时调用）
func (e *Engine) SetPolicy(p Policy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.policy = p
}

// UpdateConfig 自动更新配置
type UpdateConfig struct {
	Enabled  bool
	Interval time.Duration
	URL      string // xdb 下载地址
}

// RunAutoUpdate 启动 xdb 自动更新循环（阻塞，直到 ctx 取消）
func (e *Engine) RunAutoUpdate(ctx context.Context, cfg UpdateConfig) {
	if !cfg.Enabled || cfg.URL == "" || e.xdbPath == "" {
		return
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 24 * time.Hour
	}

	e.logger.Info("xdb 自动更新已启动", "间隔", cfg.Interval, "源", cfg.URL)

	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := e.downloadAndReload(ctx, cfg.URL); err != nil {
				e.logger.Error("xdb 自动更新失败", "错误", err)
			}
		}
	}
}

// Refresh 手动触发 xdb 更新（下载最新并热替换查询器 + 清空缓存）。
// url 为空时依次回退到配置的更新源、官方默认地址。
func (e *Engine) Refresh(ctx context.Context, url string) error {
	if e.xdbPath == "" {
		return fmt.Errorf("未配置 xdb 路径，无法更新")
	}
	target := url
	if target == "" {
		target = e.updateURL
	}
	if target == "" {
		target = DefaultXdbURL
	}
	return e.downloadAndReload(ctx, target)
}

// downloadAndReload 下载最新 xdb 并热替换查询器
func (e *Engine) downloadAndReload(ctx context.Context, url string) error {
	// 纵深防御：仅允许 http/https 方案（URL 来自管理员配置，但避免意外协议）
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return fmt.Errorf("不支持的下载协议（仅允许 http/https）: %s", url)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("创建下载请求失败: %w", err)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("下载 xdb 失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载返回非 200 状态: %s", resp.Status)
	}

	// 下载到临时文件（原子替换，避免损坏正在使用的 xdb）
	tmpPath := e.xdbPath + ".tmp"
	tmp, err := os.Create(tmpPath)
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %w", err)
	}

	written, err := io.Copy(tmp, resp.Body)
	tmp.Close()
	if err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("写入临时文件失败: %w", err)
	}
	if written < int64(headerLen+vectorLen) {
		os.Remove(tmpPath)
		return fmt.Errorf("下载的 xdb 过小(%d 字节)，疑似损坏", written)
	}

	// 校验临时文件可加载
	newSearcher, err := NewSearcher(tmpPath)
	if err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("新 xdb 校验失败: %w", err)
	}

	// 原子替换正式文件
	if err := os.Rename(tmpPath, e.xdbPath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("替换 xdb 文件失败: %w", err)
	}

	// 热替换查询器 + 清空缓存
	e.mu.Lock()
	old := e.searcher
	e.searcher = newSearcher
	e.mu.Unlock()
	if old != nil {
		old.Close()
	}

	e.cacheMu.Lock()
	e.cache = make(map[string]*cacheEntry)
	e.cacheMu.Unlock()

	e.logger.Info("xdb 已更新并热替换", "大小", written)
	return nil
}

// Count 返回缓存的 IP 数量
func (e *Engine) Count() int {
	e.cacheMu.RLock()
	defer e.cacheMu.RUnlock()
	return len(e.cache)
}

// Available 返回地域查询是否可用（xdb 已加载）
func (e *Engine) Available() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.searcher != nil
}

// Close 释放资源
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.searcher != nil {
		return e.searcher.Close()
	}
	return nil
}

// DefaultXdbPath 返回部署模式对应的默认 xdb 路径
func DefaultXdbPath(geoDir string) string {
	return filepath.Join(geoDir, "ip2region.xdb")
}
