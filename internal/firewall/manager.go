// 防火墙管理器：抽象 nftables / iptables 后端，统一封禁/解封接口
// 核心特性：批量原子提交、白名单前置检查、规则归属标记、自愈恢复
package firewall

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Backend 防火墙后端类型
type Backend string

const (
	BackendAuto     Backend = "auto"     // 自动检测
	BackendNftables Backend = "nftables" // nftables（优先）
	BackendIptables Backend = "iptables" // iptables（兼容降级）
)

// Manager 防火墙管理器
type Manager struct {
	backend   Backend         // 实际使用的后端
	chain     string          // 防火墙链名
	table     string          // nftables 表名
	batchSize int             // 批量提交大小
	flushInt  time.Duration   // 最大等待时间
	whitelist map[string]bool // 白名单（快速查找）
	wlMu      sync.RWMutex

	pendingBans []BanRequest // 待提交的封禁请求
	pendingMu   sync.Mutex
	lastFlush   time.Time

	// 限速状态（iptables 降级需要记录速率与到期）
	rlRate      int                  // 限速速率（req/s）
	rlBurst     int                  // 突发容量
	throttleExp map[string]time.Time // 被限速 IP 的到期时间（iptables TTL 模拟）
	throttleMu  sync.Mutex

	logger *slog.Logger
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// BanRequest 封禁请求
type BanRequest struct {
	IP     string        // IP 地址
	TTL    time.Duration // 封禁时长（0=永久）
	Reason string        // 封禁原因
	IsIPv6 bool          // 是否为 IPv6
}

// UnbanRequest 解封请求
type UnbanRequest struct {
	IP     string
	IsIPv6 bool
}

// NewManager 创建防火墙管理器
func NewManager(backend Backend, chain, table string, batchSize int, flushInterval time.Duration, logger *slog.Logger) (*Manager, error) {
	// 自动检测后端
	actual := backend
	if backend == BackendAuto {
		actual = detectBackend()
		logger.Info("防火墙后端自动检测", "结果", string(actual))
	}

	ctx, cancel := context.WithCancel(context.Background())

	m := &Manager{
		backend:     actual,
		chain:       chain,
		table:       table,
		batchSize:   batchSize,
		flushInt:    flushInterval,
		whitelist:   make(map[string]bool),
		logger:      logger,
		ctx:         ctx,
		cancel:      cancel,
		lastFlush:   time.Now(),
		throttleExp: make(map[string]time.Time),
	}

	// 初始化防火墙规则（创建表/链/set）
	if err := m.init(); err != nil {
		cancel()
		return nil, fmt.Errorf("防火墙初始化失败: %w", err)
	}

	return m, nil
}

// init 初始化防火墙规则结构
func (m *Manager) init() error {
	switch m.backend {
	case BackendNftables:
		return m.initNftables()
	case BackendIptables:
		return m.initIptables()
	default:
		return fmt.Errorf("未知防火墙后端: %s", m.backend)
	}
}

// initNftables 初始化 nftables 表和 set
func (m *Manager) initNftables() error {
	// 创建表和 set（幂等操作）
	script := fmt.Sprintf(`
table inet %s {
    set banned_v4 {
        type ipv4_addr
        flags timeout
    }
    set banned_v6 {
        type ipv6_addr
        flags timeout
    }
    chain input {
        type filter hook input priority -10; policy accept;
        ip saddr @banned_v4 drop
        ip6 saddr @banned_v6 drop
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        ip saddr @banned_v4 drop
        ip6 saddr @banned_v6 drop
    }
}
`, m.table)

	// 先尝试创建，如果表已存在则跳过
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if output, err := cmd.CombinedOutput(); err != nil {
		// 表可能已存在，检查是否可用
		if !m.checkNftablesTable() {
			return fmt.Errorf("nftables 初始化失败: %s, %w", string(output), err)
		}
	}

	m.logger.Info("nftables 初始化完成", "表", m.table)
	return nil
}

// checkNftablesTable 检查 nftables 表是否存在
func (m *Manager) checkNftablesTable() bool {
	cmd := exec.Command("nft", "list", "table", "inet", m.table)
	return cmd.Run() == nil
}

// initIptables 初始化 iptables 链
func (m *Manager) initIptables() error {
	// 创建自定义链（幂等）
	for _, ipt := range []string{"iptables", "ip6tables"} {
		exec.Command(ipt, "-N", "BULWARK").Run()
		// 确保主链引用自定义链
		exec.Command(ipt, "-C", m.chain, "-j", "BULWARK").Run()
		if err := exec.Command(ipt, "-I", m.chain, "1", "-j", "BULWARK").Run(); err != nil {
			// 可能已存在，忽略
			_ = err
		}
	}
	m.logger.Info("iptables 初始化完成", "链", m.chain)
	return nil
}

// Run 启动批量提交循环（阻塞，直到 ctx 取消）
func (m *Manager) Run() {
	m.logger.Info("防火墙执行器启动", "后端", m.backend, "批量大小", m.batchSize)

	ticker := time.NewTicker(m.flushInt)
	defer ticker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			m.Flush() // 关闭前提交剩余
			return
		case <-ticker.C:
			m.Flush()
		}
	}
}

// Ban 请求封禁 IP（加入批量队列）
func (m *Manager) Ban(req BanRequest) error {
	// 白名单前置检查（强制规则 S-1）
	if m.IsWhitelisted(req.IP) {
		m.logger.Debug("IP 在白名单中，跳过封禁", "IP", req.IP)
		return nil
	}

	// 验证 IP 格式
	if net.ParseIP(req.IP) == nil {
		return fmt.Errorf("无效 IP 地址: %s", req.IP)
	}

	req.IsIPv6 = strings.Contains(req.IP, ":")

	m.pendingMu.Lock()
	m.pendingBans = append(m.pendingBans, req)
	shouldFlush := len(m.pendingBans) >= m.batchSize
	m.pendingMu.Unlock()

	// 达到批量大小立即提交
	if shouldFlush {
		m.Flush()
	}
	return nil
}

// Unban 解封 IP
func (m *Manager) Unban(ip string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("无效 IP 地址: %s", ip)
	}

	isIPv6 := strings.Contains(ip, ":")

	switch m.backend {
	case BackendNftables:
		return m.unbanNftables(ip, isIPv6)
	case BackendIptables:
		return m.unbanIptables(ip, isIPv6)
	}
	return nil
}

// Flush 提交所有待处理的封禁请求（原子批量）
func (m *Manager) Flush() {
	m.pendingMu.Lock()
	if len(m.pendingBans) == 0 {
		m.pendingMu.Unlock()
		return
	}
	batch := m.pendingBans
	m.pendingBans = nil
	m.pendingMu.Unlock()

	m.lastFlush = time.Now()

	switch m.backend {
	case BackendNftables:
		if err := m.flushNftables(batch); err != nil {
			m.logger.Error("nftables 批量提交失败", "错误", err, "条数", len(batch))
		}
	case BackendIptables:
		if err := m.flushIptables(batch); err != nil {
			m.logger.Error("iptables 批量提交失败", "错误", err, "条数", len(batch))
		}
	}

	m.logger.Debug("防火墙批量提交完成", "条数", len(batch))
}

// flushNftables 使用 nft 命令批量添加封禁（原子事务）
func (m *Manager) flushNftables(batch []BanRequest) error {
	var sb strings.Builder

	for _, req := range batch {
		setName := "banned_v4"
		if req.IsIPv6 {
			setName = "banned_v6"
		}
		// add element 是顶层语句：add element inet <table> <set> { ... }
		// 注：不使用元素 comment（旧版 nft 不支持 set comment flag），封禁原因保留在存储层/面板
		if req.TTL > 0 {
			sb.WriteString(fmt.Sprintf("add element inet %s %s { %s timeout %s }\n",
				m.table, setName, req.IP, formatDuration(req.TTL)))
		} else {
			sb.WriteString(fmt.Sprintf("add element inet %s %s { %s }\n",
				m.table, setName, req.IP))
		}
	}

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(sb.String())
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft 执行失败: %s, %w", string(output), err)
	}
	return nil
}

// flushIptables 使用 iptables 逐条添加（兼容模式，非原子）
func (m *Manager) flushIptables(batch []BanRequest) error {
	var lastErr error
	for _, req := range batch {
		ipt := "iptables"
		if req.IsIPv6 {
			ipt = "ip6tables"
		}
		args := []string{"-A", "BULWARK", "-s", req.IP, "-j", "DROP",
			"-m", "comment", "--comment", truncate(req.Reason, 100)}
		if output, err := exec.Command(ipt, args...).CombinedOutput(); err != nil {
			lastErr = fmt.Errorf("%s 规则添加失败 [%s]: %s", ipt, req.IP, string(output))
			m.logger.Warn("iptables 单条失败", "IP", req.IP, "错误", err)
		}
	}
	return lastErr
}

// unbanNftables 从 nftables set 中删除 IP
func (m *Manager) unbanNftables(ip string, isIPv6 bool) error {
	setName := "banned_v4"
	if isIPv6 {
		setName = "banned_v6"
	}
	script := fmt.Sprintf("delete element inet %s %s { %s }", m.table, setName, ip)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if output, err := cmd.CombinedOutput(); err != nil {
		// 元素可能不存在，不算错误
		if strings.Contains(string(output), "No such file or directory") {
			return nil
		}
		return fmt.Errorf("nft 删除失败: %s", string(output))
	}
	return nil
}

// unbanIptables 从 iptables 链中删除 IP
func (m *Manager) unbanIptables(ip string, isIPv6 bool) error {
	ipt := "iptables"
	if isIPv6 {
		ipt = "ip6tables"
	}
	cmd := exec.Command(ipt, "-D", "BULWARK", "-s", ip, "-j", "DROP")
	if output, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(string(output), "does a matching rule exist") {
			return nil // 规则不存在，视为已解封
		}
		return fmt.Errorf("%s 删除失败: %s", ipt, string(output))
	}
	return nil
}

// Cleanup 清理所有磐盾创建的规则（进程退出时调用）
func (m *Manager) Cleanup() {
	m.logger.Info("清理防火墙规则...")
	switch m.backend {
	case BackendNftables:
		exec.Command("nft", "delete", "table", "inet", m.table).Run()
	case BackendIptables:
		// 清空自定义链并删除
		for _, ipt := range []string{"iptables", "ip6tables"} {
			exec.Command(ipt, "-D", m.chain, "-j", "BULWARK").Run()
			exec.Command(ipt, "-F", "BULWARK").Run()
			exec.Command(ipt, "-X", "BULWARK").Run()
		}
	}
}

// Shutdown 关闭防火墙管理器
func (m *Manager) Shutdown() {
	m.Flush()   // 提交剩余
	m.Cleanup() // 清理规则
	m.cancel()
}

// SetWhitelist 设置白名单（从配置加载）
func (m *Manager) SetWhitelist(ips []string) {
	m.wlMu.Lock()
	defer m.wlMu.Unlock()
	m.whitelist = make(map[string]bool, len(ips))
	for _, ip := range ips {
		m.whitelist[ip] = true
	}
	m.logger.Info("白名单已加载", "条数", len(ips))
}

// AddWhitelist 运行时添加单个白名单条目（IP 或 CIDR）
func (m *Manager) AddWhitelist(ip string) {
	m.wlMu.Lock()
	defer m.wlMu.Unlock()
	if m.whitelist == nil {
		m.whitelist = make(map[string]bool)
	}
	m.whitelist[ip] = true
}

// RemoveWhitelist 运行时移除单个白名单条目
func (m *Manager) RemoveWhitelist(ip string) {
	m.wlMu.Lock()
	defer m.wlMu.Unlock()
	delete(m.whitelist, ip)
}

// IsWhitelisted 检查 IP 是否在白名单中（支持 CIDR）
func (m *Manager) IsWhitelisted(ip string) bool {
	m.wlMu.RLock()
	defer m.wlMu.RUnlock()

	// 精确匹配
	if m.whitelist[ip] {
		return true
	}

	// CIDR 匹配
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false
	}
	for entry := range m.whitelist {
		if strings.Contains(entry, "/") {
			_, cidr, err := net.ParseCIDR(entry)
			if err == nil && cidr.Contains(parsedIP) {
				return true
			}
		}
	}
	return false
}

// Backend 返回当前使用的后端
func (m *Manager) Backend() Backend {
	return m.backend
}

// detectBackend 自动检测可用的防火墙后端
func detectBackend() Backend {
	// 优先检测 nftables
	if _, err := exec.LookPath("nft"); err == nil {
		cmd := exec.Command("nft", "list", "ruleset")
		if cmd.Run() == nil {
			return BackendNftables
		}
	}
	// 降级到 iptables
	if _, err := exec.LookPath("iptables"); err == nil {
		return BackendIptables
	}
	return BackendIptables
}

// formatDuration 格式化时间为 nftables timeout 格式
func formatDuration(d time.Duration) string {
	if d >= 24*time.Hour {
		days := int(d.Hours()) / 24
		return fmt.Sprintf("%dd", days)
	}
	if d >= time.Hour {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	if d >= time.Minute {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%ds", int(d.Seconds()))
}

// truncate 截断字符串到指定长度
func truncate(s string, maxLen int) string {
	s = strings.ReplaceAll(s, `"`, "'") // 移除引号避免注入
	s = strings.ReplaceAll(s, `\`, "/") // 反斜杠会破坏 nft 字符串字面量
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) > maxLen {
		// 按 rune 边界截断，避免切断多字节字符产生非法 UTF-8 导致 nft 解析失败
		s = strings.ToValidUTF8(s[:maxLen], "")
	}
	return s
}
