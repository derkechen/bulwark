// 限速响应：分级响应的最低级动作（警告→限速而非直接封禁）
// 对轻度可疑 IP 施加每秒请求速率限制，超出部分丢弃，既缓解压力又不完全阻断。
// nftables 后端：使用 meter 实现按源 IP 的动态限速（单条规则覆盖所有被限速 IP）
// iptables 后端：为每个被限速 IP 添加 limit 规则对（降级方案）
package firewall

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"
)

// RateLimitConfig 限速参数
type RateLimitConfig struct {
	Rate  int           // 每秒允许请求数
	Burst int           // 突发容量（packets）
	TTL   time.Duration // 限速持续时长
}

// InitRateLimit 初始化限速规则结构（创建 throttled set + ratelimit 链）
// 仅 nftables 后端创建共享 meter 链；iptables 后端按需逐 IP 添加规则
func (m *Manager) InitRateLimit(cfg RateLimitConfig) error {
	// 记录速率参数（iptables 降级规则需要）
	m.rlRate = cfg.Rate
	m.rlBurst = cfg.Burst
	if m.rlRate <= 0 {
		m.rlRate = 50
	}
	if m.rlBurst <= 0 {
		m.rlBurst = 100
	}

	if m.backend != BackendNftables {
		// iptables 降级：创建限速专用链并挂到主链
		for _, ipt := range []string{"iptables", "ip6tables"} {
			exec.Command(ipt, "-N", "BULWARK_RL").Run()
			exec.Command(ipt, "-C", m.chain, "-j", "BULWARK_RL").Run()
			exec.Command(ipt, "-I", m.chain, "1", "-j", "BULWARK_RL").Run()
		}
		m.logger.Info("iptables 限速链初始化完成")
		return nil
	}

	script := fmt.Sprintf(`
table inet %s {
    set throttled_v4 {
        type ipv4_addr
        flags timeout
    }
    set throttled_v6 {
        type ipv6_addr
        flags timeout
    }
    chain ratelimit {
        type filter hook input priority -5; policy accept;
        ip saddr @throttled_v4 meter bulwark_rl_v4 size 65535 { ip saddr limit rate over %d/second burst %d packets } counter drop
        ip6 saddr @throttled_v6 meter bulwark_rl_v6 size 65535 { ip6 saddr limit rate over %d/second burst %d packets } counter drop
    }
}
`, m.table, cfg.Rate, cfg.Burst, cfg.Rate, cfg.Burst)

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if output, err := cmd.CombinedOutput(); err != nil {
		// 表可能已存在，检查限速链是否可用
		if !m.checkNftablesChain("ratelimit") {
			return fmt.Errorf("nftables 限速初始化失败: %s, %w", string(output), err)
		}
	}

	m.logger.Info("nftables 限速初始化完成",
		"速率", fmt.Sprintf("%d/s", cfg.Rate),
		"突发", cfg.Burst,
	)
	return nil
}

// checkNftablesChain 检查指定链是否存在
func (m *Manager) checkNftablesChain(chain string) bool {
	cmd := exec.Command("nft", "list", "chain", "inet", m.table, chain)
	return cmd.Run() == nil
}

// Throttle 对指定 IP 施加限速（加入 throttled set，带 TTL 自动过期）
func (m *Manager) Throttle(ip string, ttl time.Duration) error {
	// 白名单前置检查（强制规则 S-1）
	if m.IsWhitelisted(ip) {
		m.logger.Debug("IP 在白名单中，跳过限速", "IP", ip)
		return nil
	}
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("无效 IP 地址: %s", ip)
	}

	isIPv6 := strings.Contains(ip, ":")

	switch m.backend {
	case BackendNftables:
		return m.throttleNftables(ip, isIPv6, ttl)
	case BackendIptables:
		return m.throttleIptables(ip, isIPv6, ttl)
	}
	return nil
}

// throttleNftables 将 IP 加入 throttled set（meter 自动按 IP 限速）
func (m *Manager) throttleNftables(ip string, isIPv6 bool, ttl time.Duration) error {
	setName := "throttled_v4"
	family := "ip"
	if isIPv6 {
		setName = "throttled_v6"
		family = "ip6"
	}

	var elem string
	if ttl > 0 {
		elem = fmt.Sprintf("%s timeout %ds", ip, int(ttl.Seconds()))
	} else {
		elem = ip
	}

	script := fmt.Sprintf("add element inet %s %s { %s }\n", m.table, setName, elem)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if output, err := cmd.CombinedOutput(); err != nil {
		// 元素可能已存在（幂等），忽略 "File exists"
		if !strings.Contains(string(output), "exists") {
			return fmt.Errorf("添加限速元素失败(%s): %s, %w", family, string(output), err)
		}
	}

	m.logger.Debug("已施加限速", "IP", ip, "时长", ttl)
	return nil
}

// throttleIptables 为指定 IP 添加 limit 规则对（降级方案）
// 规则：匹配该 IP 且未超速 → ACCEPT；匹配该 IP 且超速 → DROP
func (m *Manager) throttleIptables(ip string, isIPv6 bool, ttl time.Duration) error {
	ipt := "iptables"
	if isIPv6 {
		ipt = "ip6tables"
	}

	// 先移除可能存在的旧规则（幂等）
	m.removeIptablesThrottle(ipt, ip)

	// 未超速放行
	accept := exec.Command(ipt, "-I", "BULWARK_RL",
		"-s", ip,
		"-m", "limit", "--limit", fmt.Sprintf("%d/sec", m.rlRate), "--limit-burst", fmt.Sprintf("%d", m.rlBurst),
		"-j", "ACCEPT")
	if output, err := accept.CombinedOutput(); err != nil {
		return fmt.Errorf("添加限速 ACCEPT 规则失败: %s, %w", string(output), err)
	}

	// 超速丢弃
	drop := exec.Command(ipt, "-A", "BULWARK_RL", "-s", ip, "-j", "DROP")
	if output, err := drop.CombinedOutput(); err != nil {
		return fmt.Errorf("添加限速 DROP 规则失败: %s, %w", string(output), err)
	}

	// iptables 无原生 TTL，记录到期时间由清理循环移除
	if ttl > 0 {
		m.trackThrottleExpiry(ip, isIPv6, ttl)
	}

	m.logger.Debug("已施加限速(iptables)", "IP", ip, "时长", ttl)
	return nil
}

// Unthrottle 解除指定 IP 的限速
func (m *Manager) Unthrottle(ip string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("无效 IP 地址: %s", ip)
	}
	isIPv6 := strings.Contains(ip, ":")

	switch m.backend {
	case BackendNftables:
		setName := "throttled_v4"
		if isIPv6 {
			setName = "throttled_v6"
		}
		script := fmt.Sprintf("delete element inet %s %s { %s }\n", m.table, setName, ip)
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		// 元素可能不存在，忽略错误
		cmd.CombinedOutput()
	case BackendIptables:
		ipt := "iptables"
		if isIPv6 {
			ipt = "ip6tables"
		}
		m.removeIptablesThrottle(ipt, ip)
	}
	return nil
}

// removeIptablesThrottle 移除指定 IP 的所有限速规则
func (m *Manager) removeIptablesThrottle(ipt, ip string) {
	// 反复删除直到不存在（ACCEPT 和 DROP 各一条）
	for i := 0; i < 4; i++ {
		del := exec.Command(ipt, "-D", "BULWARK_RL", "-s", ip, "-j", "DROP")
		if err := del.Run(); err != nil {
			break
		}
	}
	for i := 0; i < 4; i++ {
		del := exec.Command(ipt, "-D", "BULWARK_RL",
			"-s", ip,
			"-m", "limit", "--limit", fmt.Sprintf("%d/sec", m.rlRate), "--limit-burst", fmt.Sprintf("%d", m.rlBurst),
			"-j", "ACCEPT")
		if err := del.Run(); err != nil {
			break
		}
	}
}

// trackThrottleExpiry 记录被限速 IP 的到期时间（iptables 无原生 TTL，用代码模拟）
func (m *Manager) trackThrottleExpiry(ip string, isIPv6 bool, ttl time.Duration) {
	m.throttleMu.Lock()
	defer m.throttleMu.Unlock()
	m.throttleExp[ip] = time.Now().Add(ttl)
}

// RunThrottleCleanup 启动限速到期清理循环（仅 iptables 后端需要）
// nftables 后端的 throttled set 带原生 timeout，无需此循环
func (m *Manager) RunThrottleCleanup(stop <-chan struct{}) {
	if m.backend == BackendNftables {
		return // nftables 原生 TTL，无需清理
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			m.cleanupExpiredThrottles()
		}
	}
}

// cleanupExpiredThrottles 清理已到期的限速规则
func (m *Manager) cleanupExpiredThrottles() {
	m.throttleMu.Lock()
	now := time.Now()
	var expired []string
	for ip, exp := range m.throttleExp {
		if now.After(exp) {
			expired = append(expired, ip)
			delete(m.throttleExp, ip)
		}
	}
	m.throttleMu.Unlock()

	for _, ip := range expired {
		ipt := "iptables"
		if strings.Contains(ip, ":") {
			ipt = "ip6tables"
		}
		m.removeIptablesThrottle(ipt, ip)
		m.logger.Debug("限速到期自动解除", "IP", ip)
	}
}
