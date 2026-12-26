// 决策引擎：基于滑动窗口数据评估 IP 行为，决定是否封禁及封禁级别
// 核心逻辑：阈值判断 + 信誉评分 + 分级响应
package engine

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/derkechen/bulwark/internal/firewall"
	"github.com/derkechen/bulwark/internal/geo"
	"github.com/derkechen/bulwark/internal/reputation"
)

// Decider 决策引擎
type Decider struct {
	window    *Window            // 滑动窗口数据源
	firewall  *firewall.Manager  // 防火墙执行器
	logger    *slog.Logger
	threshold ThresholdConfig    // 阈值配置
	ticker    *time.Ticker       // 评估定时器
	mu        sync.RWMutex

	// Phase 2 智能防护组件（可选注入）
	reputation *reputation.Scorer   // IP 信誉评分引擎
	chain      *ChainDetector       // 攻击链关联检测器
	adaptive   *AdaptiveThreshold   // 自适应阈值

	// Phase 3 地域组件（可选注入）
	geo *geo.Engine // 地域引擎（策略评估）

	// 限速响应配置
	rlEnabled    bool          // 是否启用限速
	rlTriggerLvl int           // 触发限速的封禁级别
	rlTTL        time.Duration // 限速持续时长
}

// ThresholdConfig 检测阈值配置
type ThresholdConfig struct {
	MaxHits       int           // 窗口内最大请求数（超出视为扫描）
	Max4xx        int           // 最大 4xx 数（超出视为探测）
	Max5xx        int           // 最大 5xx 数（超出视为攻击）
	MaxEvilPaths  int           // 最大恶意路径命中数
	MaxLoginHits  int           // 最大登录尝试数（暴力破解）
	ScanInterval  time.Duration // 评估间隔
	DefaultTTL    time.Duration // 默认封禁时长
}

// DefaultThresholds 返回默认阈值
func DefaultThresholds() ThresholdConfig {
	return ThresholdConfig{
		MaxHits:      200,          // 2 小时内 200 次请求
		Max4xx:       50,           // 50 次 4xx
		Max5xx:       30,           // 30 次 5xx
		MaxEvilPaths: 10,           // 10 次恶意路径
		MaxLoginHits: 20,           // 20 次登录尝试
		ScanInterval: time.Second,  // 每秒评估一次
		DefaultTTL:   72 * time.Hour,
	}
}

// BanDecision 封禁决策
type BanDecision struct {
	IP     string
	Reason string
	TTL    time.Duration
	Level  int // 1=警告 2=临时封禁 3=长期封禁 4=永久封禁 5=段封禁
}

// NewDecider 创建决策引擎
func NewDecider(window *Window, fw *firewall.Manager, logger *slog.Logger, threshold ThresholdConfig) *Decider {
	return &Decider{
		window:    window,
		firewall:  fw,
		logger:    logger,
		threshold: threshold,
		ticker:    time.NewTicker(threshold.ScanInterval),
	}
}

// SetReputation 注入 IP 信誉评分引擎（可选）
func (d *Decider) SetReputation(r *reputation.Scorer) {
	d.reputation = r
}

// SetChainDetector 注入攻击链检测器（可选）
func (d *Decider) SetChainDetector(c *ChainDetector) {
	d.chain = c
}

// SetAdaptive 注入自适应阈值管理器（可选）
func (d *Decider) SetAdaptive(a *AdaptiveThreshold) {
	d.adaptive = a
}

// SetRateLimit 配置限速响应（警告级走限速而非封禁）
func (d *Decider) SetRateLimit(enabled bool, triggerLevel int, ttl time.Duration) {
	d.rlEnabled = enabled
	d.rlTriggerLvl = triggerLevel
	d.rlTTL = ttl
}

// SetGeo 注入地域引擎（可选）
func (d *Decider) SetGeo(g *geo.Engine) {
	d.geo = g
}

// effectiveThreshold 返回当前生效阈值（启用自适应时用动态值）
func (d *Decider) effectiveThreshold() ThresholdConfig {
	if d.adaptive != nil {
		return d.adaptive.Current()
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.threshold
}

// Run 启动决策引擎（阻塞，定期评估所有可疑 IP）
func (d *Decider) Run(ctx context.Context, wg *sync.WaitGroup) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer d.ticker.Stop()

		d.logger.Info("决策引擎启动",
			"评估间隔", d.threshold.ScanInterval,
			"请求阈值", d.threshold.MaxHits,
			"恶意路径阈值", d.threshold.MaxEvilPaths,
		)

		for {
			select {
			case <-ctx.Done():
				d.logger.Info("决策引擎关闭")
				return
			case <-d.ticker.C:
				d.evaluate()
			}
		}
	}()
}

// evaluate 执行一轮评估：检查所有可疑 IP
func (d *Decider) evaluate() {
	threshold := d.effectiveThreshold()

	// 获取超过基础阈值的 IP（降低全量扫描开销）
	minThreshold := threshold.MaxHits / 4
	if minThreshold < 10 {
		minThreshold = 10
	}
	suspects := d.window.GetSuspiciousIPs(minThreshold)

	for _, state := range suspects {
		// 地域策略优先：禁止国家直接封禁
		if d.geo != nil {
			if decision := d.judgeGeo(state.IP); decision != nil {
				d.executeBan(decision)
				continue
			}
		}
		decision := d.judge(state, threshold)
		if decision != nil {
			// 信誉升级：若 IP 信誉已处于高危/封禁级，提升封禁级别与时长
			d.applyReputationEscalation(decision)
			d.executeBan(decision)
		}
	}
}

// judgeGeo 地域策略判断：禁止国家直接生成长期封禁决策
func (d *Decider) judgeGeo(ip string) *BanDecision {
	switch d.geo.EvaluatePolicy(ip) {
	case geo.PolicyBlock:
		country := d.geo.Country(ip)
		return &BanDecision{
			IP:     ip,
			Reason: fmt.Sprintf("地域策略: 禁止国家[%s]", country),
			TTL:    30 * 24 * time.Hour, // 地域封禁默认 30 天
			Level:  4,
		}
	case geo.PolicySuspicious:
		// 高嫌疑国家：施加信誉扣分（增强监控，不直接封）
		if d.reputation != nil {
			d.reputation.Penalty(ip, "scan")
		}
	}
	return nil
}

// applyReputationEscalation 根据信誉分升级封禁决策
func (d *Decider) applyReputationEscalation(decision *BanDecision) {
	if d.reputation == nil {
		return
	}
	level := d.reputation.Level(decision.IP)
	switch level {
	case reputation.LevelBlock:
		// 信誉已极低：升级为长期封禁
		if decision.Level < 4 {
			decision.Level = 4
			decision.TTL = 30 * 24 * time.Hour // 30 天
			decision.Reason += "｜信誉极低升级长期封禁"
		}
	case reputation.LevelDangerous:
		// 高危：升级为长期封禁
		if decision.Level < 3 {
			decision.Level = 3
			if decision.TTL < 72*time.Hour {
				decision.TTL = 72 * time.Hour
			}
			decision.Reason += "｜信誉高危升级"
		}
	}
}

// judge 对单个 IP 进行阈值判断，生成封禁决策
func (d *Decider) judge(state *IPState, cfg ThresholdConfig) *BanDecision {
	// 恶意路径命中（最高优先级）
	if state.EvilPaths >= cfg.MaxEvilPaths {
		return &BanDecision{
			IP:     state.IP,
			Reason: reasonEvilPath(state.EvilPaths, cfg.MaxEvilPaths),
			TTL:    cfg.DefaultTTL,
			Level:  3,
		}
	}

	// 登录暴力破解
	if state.LoginHits >= cfg.MaxLoginHits {
		return &BanDecision{
			IP:     state.IP,
			Reason: reasonBruteForce(state.LoginHits, cfg.MaxLoginHits),
			TTL:    cfg.DefaultTTL,
			Level:  3,
		}
	}

	// 高频扫描
	if state.TotalHits >= cfg.MaxHits {
		return &BanDecision{
			IP:     state.IP,
			Reason: reasonScan(state.TotalHits, cfg.MaxHits),
			TTL:    2 * time.Hour, // 首次触发：临时封禁
			Level:  2,
		}
	}

	// 大量 4xx（探测行为）
	if state.Status4xx >= cfg.Max4xx {
		return &BanDecision{
			IP:     state.IP,
			Reason: reason4xx(state.Status4xx, cfg.Max4xx),
			TTL:    time.Hour,
			Level:  2,
		}
	}

	// 大量 5xx（可能导致服务过载）
	if state.Status5xx >= cfg.Max5xx {
		return &BanDecision{
			IP:     state.IP,
			Reason: reason5xx(state.Status5xx, cfg.Max5xx),
			TTL:    30 * time.Minute,
			Level:  1,
		}
	}

	return nil // 未触发任何阈值
}

// executeBan 执行封禁决策
func (d *Decider) executeBan(decision *BanDecision) {
	// 警告级且启用限速：走限速而非封禁（分级响应的最轻级）
	if d.rlEnabled && decision.Level <= d.rlTriggerLvl {
		d.executeThrottle(decision)
		return
	}

	d.logger.Info("触发封禁",
		"IP", decision.IP,
		"级别", decision.Level,
		"原因", decision.Reason,
		"时长", decision.TTL,
	)

	err := d.firewall.Ban(firewall.BanRequest{
		IP:     decision.IP,
		TTL:    decision.TTL,
		Reason: decision.Reason,
	})
	if err != nil {
		d.logger.Error("封禁执行失败", "IP", decision.IP, "错误", err)
		return
	}

	// 封禁成功后施加信誉扣分（降低该 IP 信誉，影响后续升级）
	if d.reputation != nil {
		d.reputation.PenaltyCustom(decision.IP, float64(decision.Level)*10)
	}
}

// executeThrottle 执行限速响应（警告级）
func (d *Decider) executeThrottle(decision *BanDecision) {
	ttl := d.rlTTL
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	d.logger.Info("触发限速",
		"IP", decision.IP,
		"原因", decision.Reason,
		"时长", ttl,
	)
	if err := d.firewall.Throttle(decision.IP, ttl); err != nil {
		d.logger.Error("限速执行失败", "IP", decision.IP, "错误", err)
		return
	}
	// 限速也施加轻微信誉扣分
	if d.reputation != nil {
		d.reputation.Penalty(decision.IP, "scan")
	}
}

// UpdateThresholds 动态更新阈值（配置热加载时调用）
func (d *Decider) UpdateThresholds(cfg ThresholdConfig) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.threshold = cfg
	d.ticker.Reset(cfg.ScanInterval)
	d.logger.Info("决策阈值已更新")
}

// === 封禁原因格式化 ===

func reasonEvilPath(actual, limit int) string {
	return fmt.Sprintf("恶意路径扫描: %d次(阈值%d)", actual, limit)
}

func reasonBruteForce(actual, limit int) string {
	return fmt.Sprintf("登录暴力破解: %d次(阈值%d)", actual, limit)
}

func reasonScan(actual, limit int) string {
	return fmt.Sprintf("高频扫描: %d请求(阈值%d)", actual, limit)
}

func reason4xx(actual, limit int) string {
	return fmt.Sprintf("探测行为: %d次4xx(阈值%d)", actual, limit)
}

func reason5xx(actual, limit int) string {
	return fmt.Sprintf("异常请求: %d次5xx(阈值%d)", actual, limit)
}
