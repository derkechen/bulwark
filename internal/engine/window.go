// 内存滑动窗口聚合器：纯内存环形桶结构，O(1) 写入/查询
// 按 IP 索引，统计时间窗口内的请求次数、4xx/5xx 次数、恶意路径命中等
package engine

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Window 滑动窗口聚合器
type Window struct {
	windowSize time.Duration       // 窗口大小（默认 2 小时）
	bucketSize time.Duration       // 单个桶的时间跨度（默认 1 分钟）
	bucketCount int                // 环形桶数量 = windowSize / bucketSize
	mu         sync.RWMutex
	ips        map[string]*IPState // 按 IP 索引的状态
	maxIPs     int                 // 最大跟踪 IP 数（超出淘汰最久未活动）
	logger     *slog.Logger
	stats      WindowStats         // 统计信息
}

// IPState 单个 IP 在窗口内的聚合状态
type IPState struct {
	IP          string
	TotalHits   int       // 总请求数
	Status4xx   int       // 4xx 响应数
	Status5xx   int       // 5xx 响应数
	EvilPaths   int       // 恶意路径命中数
	EvilUA      int       // 可疑 UA 命中数
	LoginHits   int       // 登录路径命中数
	ScanHits    int       // 扫描行为命中数
	FirstSeen   time.Time // 窗口内首次出现
	LastSeen    time.Time // 窗口内最后出现
	Buckets     []bucket  // 环形桶（按时间分片）
	currentIdx  int       // 当前写入桶索引
	lastTick    time.Time // 上次桶轮转时间
}

// bucket 单个时间桶内的计数
type bucket struct {
	hits     int
	status4xx int
	status5xx int
	evil     int
	ts       int64 // 桶对应的时间戳（用于判断是否过期）
}

// WindowStats 窗口统计
type WindowStats struct {
	TrackedIPs  int   // 当前跟踪 IP 数
	TotalEvents int64 // 窗口内总事件数
	Evicted     int64 // 被淘汰的 IP 数
}

// NewWindow 创建滑动窗口聚合器
func NewWindow(windowSize time.Duration, maxIPs int, logger *slog.Logger) *Window {
	bucketSize := time.Minute // 1 分钟一个桶
	bucketCount := int(windowSize / bucketSize)
	if bucketCount < 1 {
		bucketCount = 120 // 默认 120 个桶（2 小时）
	}

	return &Window{
		windowSize:  windowSize,
		bucketSize:  bucketSize,
		bucketCount: bucketCount,
		ips:         make(map[string]*IPState),
		maxIPs:      maxIPs,
		logger:      logger,
	}
}

// AddEvent 将解析后的事件写入窗口（O(1) 操作）
func (w *Window) AddEvent(event ParsedEvent) {
	w.mu.Lock()
	defer w.mu.Unlock()

	now := time.Unix(event.Timestamp, 0)

	// 获取或创建 IP 状态
	state, exists := w.ips[event.IP]
	if !exists {
		// 检查是否超出最大 IP 数，超出则淘汰最久未活动的
		if len(w.ips) >= w.maxIPs {
			w.evictOldest()
		}
		state = &IPState{
			IP:        event.IP,
			FirstSeen: now,
			Buckets:   make([]bucket, w.bucketCount),
			lastTick:  now.Truncate(w.bucketSize),
		}
		w.ips[event.IP] = state
	}

	// 更新时间
	state.LastSeen = now

	// 轮转桶（如果时间已跨过桶边界）
	w.rotateBuckets(state, now)

	// 写入当前桶
	b := &state.Buckets[state.currentIdx]
	b.hits++
	b.ts = now.Unix()

	// 按状态码分类计数
	switch {
	case event.Status >= 400 && event.Status < 500:
		b.status4xx++
		state.Status4xx++
	case event.Status >= 500:
		b.status5xx++
		state.Status5xx++
	}

	state.TotalHits++

	// 恶意路径检测（简单前缀匹配，后续由规则引擎细化）
	if isEvilPath(event.Path) {
		b.evil++
		state.EvilPaths++
	}

	// 登录路径检测
	if isLoginPath(event.Path) {
		state.LoginHits++
	}

	w.stats.TotalEvents++
}

// rotateBuckets 轮转过期的桶（清零旧数据）
func (w *Window) rotateBuckets(state *IPState, now time.Time) {
	currentBucketTime := now.Truncate(w.bucketSize)
	elapsed := currentBucketTime.Sub(state.lastTick)
	bucketsToRotate := int(elapsed / w.bucketSize)

	if bucketsToRotate <= 0 {
		return
	}

	// 最多轮转一圈（避免长时间无事件后大量无效操作）
	if bucketsToRotate > w.bucketCount {
		bucketsToRotate = w.bucketCount
	}

	for i := 0; i < bucketsToRotate; i++ {
		state.currentIdx = (state.currentIdx + 1) % w.bucketCount
		// 清零新桶
		state.Buckets[state.currentIdx] = bucket{}
	}

	state.lastTick = currentBucketTime

	// 重新计算窗口内聚合值（从桶中汇总）
	w.recalcFromBuckets(state)
}

// recalcFromBuckets 从环形桶重新计算聚合值
func (w *Window) recalcFromBuckets(state *IPState) {
	var totalHits, total4xx, total5xx, totalEvil int
	for _, b := range state.Buckets {
		totalHits += b.hits
		total4xx += b.status4xx
		total5xx += b.status5xx
		totalEvil += b.evil
	}
	state.TotalHits = totalHits
	state.Status4xx = total4xx
	state.Status5xx = total5xx
	state.EvilPaths = totalEvil
}

// evictOldest 淘汰最久未活动的 IP
func (w *Window) evictOldest() {
	var oldestIP string
	var oldestTime time.Time

	for ip, state := range w.ips {
		if oldestIP == "" || state.LastSeen.Before(oldestTime) {
			oldestIP = ip
			oldestTime = state.LastSeen
		}
	}

	if oldestIP != "" {
		delete(w.ips, oldestIP)
		w.stats.Evicted++
	}
}

// GetState 获取指定 IP 的当前窗口状态（用于决策引擎查询）
func (w *Window) GetState(ip string) *IPState {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.ips[ip]
}

// GetSuspiciousIPs 获取所有超过阈值的可疑 IP 列表
func (w *Window) GetSuspiciousIPs(threshold int) []*IPState {
	w.mu.RLock()
	defer w.mu.RUnlock()

	var result []*IPState
	for _, state := range w.ips {
		if state.TotalHits >= threshold || state.EvilPaths >= threshold/2 {
			result = append(result, state)
		}
	}
	return result
}

// Cleanup 清理窗口内长时间无活动的 IP（定时调用）
func (w *Window) Cleanup(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.mu.Lock()
			now := time.Now()
			for ip, state := range w.ips {
				// 超过窗口大小无活动的 IP 清除
				if now.Sub(state.LastSeen) > w.windowSize {
					delete(w.ips, ip)
				}
			}
			w.stats.TrackedIPs = len(w.ips)
			w.mu.Unlock()
		}
	}
}

// Stats 返回窗口统计信息
func (w *Window) Stats() WindowStats {
	w.mu.RLock()
	defer w.mu.RUnlock()
	w.stats.TrackedIPs = len(w.ips)
	return w.stats
}

// isEvilPath 判断路径是否为恶意路径（快速前缀/关键字匹配）
func isEvilPath(path string) bool {
	evilPrefixes := []string{
		"/wp-admin", "/wp-login", "/xmlrpc.php",
		"/phpmyadmin", "/admin", "/.env",
		"/shell", "/cmd", "/exec",
		"/cgi-bin/", "/setup.cgi",
		"/vendor/", "/composer.json",
		"/.git/", "/.svn/", "/.DS_Store",
		"/etc/passwd", "/proc/self",
	}
	for _, prefix := range evilPrefixes {
		if len(path) >= len(prefix) && path[:len(prefix)] == prefix {
			return true
		}
	}

	evilKeywords := []string{
		"../", "..%2f", "%2e%2e",
		"union+select", "union%20select",
		"<script", "javascript:",
		"/bin/bash", "/bin/sh",
		"eval(", "base64_decode",
	}
	lowerPath := strings.ToLower(path)
	for _, kw := range evilKeywords {
		if strings.Contains(lowerPath, kw) {
			return true
		}
	}
	return false
}

// IsEvilPathExported 导出的恶意路径判断（供 daemon 信誉扣分使用）
func IsEvilPathExported(path string) bool {
	return isEvilPath(path)
}

// isLoginPath 判断路径是否为登录相关路径
func isLoginPath(path string) bool {
	loginPaths := []string{
		"/login", "/signin", "/auth", "/oauth",
		"/wp-login.php", "/admin/login",
		"/api/login", "/api/auth",
		"/session", "/token",
	}
	lowerPath := strings.ToLower(path)
	for _, lp := range loginPaths {
		if strings.Contains(lowerPath, lp) {
			return true
		}
	}
	return false
}
