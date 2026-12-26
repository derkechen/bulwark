// 攻击链关联检测：分析多步骤攻击行为序列
// 核心思想：单个行为可能不触发阈值，但多个行为按攻击链顺序组合时，
// 说明是有组织的攻击，应升级响应。
//
// 典型攻击链：
//   侦察(recon) → 探测(probe) → 利用(exploit) → 提权/横移
//   扫描(scan) → 暴力破解(brute_force) → 登录成功(login_success)
package engine

import (
	"log/slog"
	"sync"
	"time"
)

// StepType 攻击链步骤类型
type StepType int

const (
	StepRecon       StepType = iota // 侦察（访问敏感路径、目录探测）
	StepProbe                       // 探测（大量 4xx、参数试探）
	StepBruteForce                  // 暴力破解（登录尝试）
	StepExploit                     // 漏洞利用（SQL注入、XSS、路径穿越）
	StepScan                        // 扫描（高频请求）
	StepProtocolViolation           // 协议违规（异常方法、畸形请求）
)

// String 返回步骤类型的中文描述
func (s StepType) String() string {
	switch s {
	case StepRecon:
		return "侦察"
	case StepProbe:
		return "探测"
	case StepBruteForce:
		return "暴力破解"
	case StepExploit:
		return "漏洞利用"
	case StepScan:
		return "扫描"
	case StepProtocolViolation:
		return "协议违规"
	default:
		return "未知"
	}
}

// ChainPattern 攻击链模式定义（有序步骤序列）
type ChainPattern struct {
	Name     string     // 链名称（用于封禁原因）
	Steps    []StepType // 有序步骤（必须按顺序出现）
	Severity int        // 严重度（1-5，越高越危险）
}

// 预定义攻击链模式
var defaultChainPatterns = []ChainPattern{
	{
		Name:     "侦察-利用链",
		Steps:    []StepType{StepRecon, StepExploit},
		Severity: 5,
	},
	{
		Name:     "扫描-暴力破解链",
		Steps:    []StepType{StepScan, StepBruteForce},
		Severity: 4,
	},
	{
		Name:     "探测-侦察-利用链",
		Steps:    []StepType{StepProbe, StepRecon, StepExploit},
		Severity: 5,
	},
	{
		Name:     "侦察-暴力破解链",
		Steps:    []StepType{StepRecon, StepBruteForce},
		Severity: 4,
	},
	{
		Name:     "探测-利用链",
		Steps:    []StepType{StepProbe, StepExploit},
		Severity: 4,
	},
}

// stepEvent 单个步骤事件记录
type stepEvent struct {
	step StepType
	ts   time.Time
}

// ipChainState 单个 IP 的攻击链跟踪状态
type ipChainState struct {
	steps    []stepEvent  // 按时间排序的步骤事件
	matchIdx map[string]int // 每个链模式当前匹配到的步骤索引
	lastSeen time.Time
}

// ChainDetector 攻击链关联检测器
type ChainDetector struct {
	window   time.Duration           // 关联时间窗口（默认 10 分钟）
	patterns []ChainPattern          // 攻击链模式
	states   map[string]*ipChainState // 按 IP 索引的链状态
	mu       sync.RWMutex
	logger   *slog.Logger
	onDetect func(ip string, pattern ChainPattern) // 检测到完整攻击链的回调
}

// ChainResult 攻击链检测结果
type ChainResult struct {
	Detected bool         // 是否检测到完整攻击链
	Pattern  ChainPattern // 匹配的攻击链模式
	IP       string       // 触发 IP
}

// NewChainDetector 创建攻击链检测器
func NewChainDetector(window time.Duration, logger *slog.Logger) *ChainDetector {
	if window <= 0 {
		window = 10 * time.Minute
	}
	return &ChainDetector{
		window:   window,
		patterns: defaultChainPatterns,
		states:   make(map[string]*ipChainState),
		logger:   logger,
	}
}

// SetOnDetect 设置攻击链检测回调（触发升级响应）
func (cd *ChainDetector) SetOnDetect(fn func(ip string, pattern ChainPattern)) {
	cd.onDetect = fn
}

// AddStep 记录一个攻击步骤，返回是否形成完整攻击链
func (cd *ChainDetector) AddStep(ip string, step StepType, ts time.Time) *ChainResult {
	cd.mu.Lock()
	defer cd.mu.Unlock()

	state, exists := cd.states[ip]
	if !exists {
		state = &ipChainState{
			matchIdx: make(map[string]int),
		}
		cd.states[ip] = state
	}

	// 清理窗口外的旧步骤
	cd.trimWindow(state, ts)

	// 追加新步骤
	state.steps = append(state.steps, stepEvent{step: step, ts: ts})
	state.lastSeen = ts

	// 初始化每个模式的匹配索引
	for _, p := range cd.patterns {
		if _, ok := state.matchIdx[p.Name]; !ok {
			state.matchIdx[p.Name] = 0
		}
	}

	// 检查每个攻击链模式是否匹配推进
	for _, pattern := range cd.patterns {
		idx := state.matchIdx[pattern.Name]
		// 当前步骤是否匹配模式的下一个期望步骤
		if idx < len(pattern.Steps) && pattern.Steps[idx] == step {
			state.matchIdx[pattern.Name] = idx + 1

			// 完整匹配攻击链
			if state.matchIdx[pattern.Name] == len(pattern.Steps) {
				// 重置该模式匹配（允许后续重新检测）
				state.matchIdx[pattern.Name] = 0

				cd.logger.Warn("检测到攻击链",
					"IP", ip,
					"攻击链", pattern.Name,
					"严重度", pattern.Severity,
				)

				// 触发回调（升级响应）
				if cd.onDetect != nil {
					cd.onDetect(ip, pattern)
				}

				return &ChainResult{
					Detected: true,
					Pattern:  pattern,
					IP:       ip,
				}
			}
		} else if idx > 0 && pattern.Steps[0] == step {
			// 匹配中断，但当前步骤是模式起点 → 重新开始匹配
			state.matchIdx[pattern.Name] = 1
		}
	}

	return &ChainResult{Detected: false, IP: ip}
}

// trimWindow 清理时间窗口外的旧步骤
func (cd *ChainDetector) trimWindow(state *ipChainState, now time.Time) {
	cutoff := now.Add(-cd.window)
	// 找到窗口内的起始索引
	start := 0
	for i, ev := range state.steps {
		if ev.ts.After(cutoff) {
			start = i
			break
		}
		start = i + 1
	}
	if start > 0 && start < len(state.steps) {
		state.steps = state.steps[start:]
	} else if start >= len(state.steps) {
		state.steps = nil
	}
}

// ClassifyEvent 根据解析事件分类攻击步骤类型（返回步骤 + 是否命中）
// 供决策引擎调用，将原始事件转换为攻击链步骤
func ClassifyEvent(event ParsedEvent) (StepType, bool) {
	path := event.Path

	// 漏洞利用：注入类关键字
	if containsAny(path, []string{"../", "..%2f", "union+select", "union%20select",
		"<script", "javascript:", "/etc/passwd", "base64_decode", "eval("}) {
		return StepExploit, true
	}

	// 侦察：敏感路径探测
	if containsAny(path, []string{"/.env", "/.git/", "/wp-admin", "/phpmyadmin",
		"/vendor/", "/composer.json", "/.svn/", "/setup.cgi", "/shell", "/cmd"}) {
		return StepRecon, true
	}

	// 暴力破解：登录路径 + 失败状态
	if isLoginPath(path) && (event.Status == 401 || event.Status == 403 || event.Status == 429) {
		return StepBruteForce, true
	}

	// 探测：大量 4xx
	if event.Status >= 400 && event.Status < 500 {
		return StepProbe, true
	}

	// 协议违规：异常方法
	if isAbnormalMethod(event.Method) {
		return StepProtocolViolation, true
	}

	return 0, false
}

// isAbnormalMethod 判断是否为异常 HTTP 方法
func isAbnormalMethod(method string) bool {
	normal := map[string]bool{
		"GET": true, "POST": true, "HEAD": true, "PUT": true,
		"DELETE": true, "OPTIONS": true, "PATCH": true,
	}
	return method != "" && !normal[method]
}

// containsAny 检查字符串是否包含任一子串（小写比较）
func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if len(s) >= len(sub) {
			// 简单包含检测（不区分大小写）
			if containsFold(s, sub) {
				return true
			}
		}
	}
	return false
}

// containsFold 不区分大小写的子串包含检测
func containsFold(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	if len(s) < len(sub) {
		return false
	}
	// 逐字符不区分大小写匹配
	for i := 0; i <= len(s)-len(sub); i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			sc := s[i+j]
			tc := sub[j]
			// 转小写比较
			if sc >= 'A' && sc <= 'Z' {
				sc += 32
			}
			if tc >= 'A' && tc <= 'Z' {
				tc += 32
			}
			if sc != tc {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// Cleanup 清理长时间无活动的 IP 链状态（释放内存）
func (cd *ChainDetector) Cleanup(maxAge time.Duration) int {
	cd.mu.Lock()
	defer cd.mu.Unlock()

	now := time.Now()
	removed := 0
	for ip, state := range cd.states {
		if now.Sub(state.lastSeen) > maxAge {
			delete(cd.states, ip)
			removed++
		}
	}
	return removed
}

// Count 返回当前跟踪的 IP 链状态数量
func (cd *ChainDetector) Count() int {
	cd.mu.RLock()
	defer cd.mu.RUnlock()
	return len(cd.states)
}
