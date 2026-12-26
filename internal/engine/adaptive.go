// 自适应阈值：基于历史流量基线动态调节检测阈值
// 核心思想：
//   - 固定阈值在流量高峰期易误封、在低谷期易漏检
//   - 用指数加权移动平均（EWMA）跟踪正常流量基线
//   - 当实际值偏离基线超过 N 倍标准差时，动态收紧/放宽阈值
package engine

import (
	"log/slog"
	"math"
	"sync"
	"time"
)

// AdaptiveThreshold 自适应阈值管理器
type AdaptiveThreshold struct {
	base     ThresholdConfig // 基准阈值（配置的静态值）
	current  ThresholdConfig // 当前生效阈值（动态调整后）
	enabled  bool
	logger   *slog.Logger
	mu       sync.RWMutex

	// 流量基线统计（EWMA）
	baseline *trafficBaseline

	// 调节参数
	sensitivity float64 // 灵敏度（标准差倍数，默认 3.0）
	minFactor   float64 // 阈值最小缩放因子（默认 0.5，即最松可降到基准的一半）
	maxFactor   float64 // 阈值最大缩放因子（默认 3.0，即最严可升到基准的 3 倍）

	ticker *time.Ticker // 定时重算
}

// trafficBaseline 流量基线（EWMA 跟踪）
type trafficBaseline struct {
	avgReqRate   float64 // 平均请求速率（req/s）
	varReqRate   float64 // 请求速率方差
	avg4xxRate   float64 // 平均 4xx 比率
	var4xxRate   float64 // 4xx 比率方差
	sampleCount  int64   // 采样次数
	lastUpdate   time.Time
}

// ewmaAlpha EWMA 平滑系数（越大越重视新样本）
const ewmaAlpha = 0.1

// NewAdaptiveThreshold 创建自适应阈值管理器
func NewAdaptiveThreshold(base ThresholdConfig, enabled bool, logger *slog.Logger) *AdaptiveThreshold {
	return &AdaptiveThreshold{
		base:        base,
		current:     base, // 初始等于基准
		enabled:     enabled,
		logger:      logger,
		baseline:    &trafficBaseline{},
		sensitivity: 3.0,
		minFactor:   0.5,
		maxFactor:   3.0,
		ticker:      time.NewTicker(time.Minute), // 每分钟重算一次
	}
}

// Observe 观测当前流量样本（由决策引擎定期调用）
// reqRate: 当前请求速率(req/s)，rate4xx: 当前 4xx 比率(0-1)
func (at *AdaptiveThreshold) Observe(reqRate, rate4xx float64) {
	at.mu.Lock()
	defer at.mu.Unlock()

	b := at.baseline
	now := time.Now()

	if b.sampleCount == 0 {
		// 首个样本，直接初始化
		b.avgReqRate = reqRate
		b.avg4xxRate = rate4xx
	} else {
		// EWMA 更新均值
		oldAvgReq := b.avgReqRate
		oldAvg4xx := b.avg4xxRate

		b.avgReqRate = ewmaAlpha*reqRate + (1-ewmaAlpha)*b.avgReqRate
		b.avg4xxRate = ewmaAlpha*rate4xx + (1-ewmaAlpha)*b.avg4xxRate

		// EWMA 更新方差（用与旧均值的偏差平方）
		b.varReqRate = ewmaAlpha*math.Pow(reqRate-oldAvgReq, 2) + (1-ewmaAlpha)*b.varReqRate
		b.var4xxRate = ewmaAlpha*math.Pow(rate4xx-oldAvg4xx, 2) + (1-ewmaAlpha)*b.var4xxRate
	}

	b.sampleCount++
	b.lastUpdate = now
}

// Recalculate 根据基线重算当前生效阈值
func (at *AdaptiveThreshold) Recalculate(currentReqRate, current4xxRate float64) {
	if !at.enabled {
		return
	}

	at.mu.Lock()
	defer at.mu.Unlock()

	b := at.baseline
	// 样本不足时保持基准阈值
	if b.sampleCount < 10 {
		at.current = at.base
		return
	}

	// 计算请求速率的偏离程度（Z-score）
	stdReq := math.Sqrt(b.varReqRate)
	zReq := 0.0
	if stdReq > 0 {
		zReq = (currentReqRate - b.avgReqRate) / stdReq
	}

	// 根据偏离度计算缩放因子：
	//   - 流量高于基线（zReq > 0）→ 放宽阈值（factor 增大），避免高峰期误封
	//   - 流量低于基线（zReq < 0）→ 收紧阈值（factor 减小），低谷期更敏感
	factor := 1.0
	if zReq > at.sensitivity {
		// 显著高于基线：放宽
		factor = at.maxFactor
	} else if zReq > 1.0 {
		// 略高于基线：线性放宽
		factor = 1.0 + (at.maxFactor-1.0)*(zReq-1.0)/(at.sensitivity-1.0)
	} else if zReq < -1.0 {
		// 低于基线：收紧（更敏感）
		factor = at.minFactor
	}

	// 限制缩放因子范围
	if factor < at.minFactor {
		factor = at.minFactor
	}
	if factor > at.maxFactor {
		factor = at.maxFactor
	}

	// 应用缩放因子到各阈值
	at.current = ThresholdConfig{
		MaxHits:      scaleInt(at.base.MaxHits, factor),
		Max4xx:       scaleInt(at.base.Max4xx, factor),
		Max5xx:       scaleInt(at.base.Max5xx, factor),
		MaxEvilPaths: scaleInt(at.base.MaxEvilPaths, factor),
		MaxLoginHits: scaleInt(at.base.MaxLoginHits, factor),
		ScanInterval: at.base.ScanInterval,
		DefaultTTL:   at.base.DefaultTTL,
	}

	at.logger.Debug("自适应阈值重算",
		"请求速率Z分数", round2(zReq),
		"缩放因子", round2(factor),
		"MaxHits", at.current.MaxHits,
	)
}

// Run 启动定时重算循环（阻塞，直到 stop）
func (at *AdaptiveThreshold) Run(stop <-chan struct{}, getRate func() (float64, float64)) {
	for {
		select {
		case <-stop:
			at.ticker.Stop()
			return
		case <-at.ticker.C:
			reqRate, rate4xx := getRate()
			at.Observe(reqRate, rate4xx)
			at.Recalculate(reqRate, rate4xx)
		}
	}
}

// Current 返回当前生效阈值（供决策引擎读取）
func (at *AdaptiveThreshold) Current() ThresholdConfig {
	at.mu.RLock()
	defer at.mu.RUnlock()
	return at.current
}

// Baseline 返回当前流量基线快照（供 Web 面板展示）
func (at *AdaptiveThreshold) Baseline() (avgReqRate, avg4xxRate float64, samples int64) {
	at.mu.RLock()
	defer at.mu.RUnlock()
	return round2(at.baseline.avgReqRate), round4(at.baseline.avg4xxRate), at.baseline.sampleCount
}

// SetSensitivity 设置灵敏度（标准差倍数）
func (at *AdaptiveThreshold) SetSensitivity(s float64) {
	at.mu.Lock()
	defer at.mu.Unlock()
	if s > 0 {
		at.sensitivity = s
	}
}

// scaleInt 按因子缩放整数阈值（至少为 1）
func scaleInt(base int, factor float64) int {
	if base <= 0 {
		return base
	}
	v := int(math.Round(float64(base) * factor))
	if v < 1 {
		v = 1
	}
	return v
}

// round2 保留两位小数
func round2(f float64) float64 {
	return math.Round(f*100) / 100
}

// round4 保留四位小数
func round4(f float64) float64 {
	return math.Round(f*10000) / 10000
}
