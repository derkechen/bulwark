// 自定义检测规则引擎 + 热更新
// 支持通过 YAML 规则文件扩展检测逻辑，无需重新编译/重启：
//   - 路径规则：匹配恶意路径模式
//   - User-Agent 规则：匹配已知扫描器 UA
//   - 阈值规则：自定义触发条件与响应动作
// 文件变更时通过 fsnotify 自动重载（规则热更新）。
package rules

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"gopkg.in/yaml.v3"
)

// Action 规则触发后的响应动作
type Action string

const (
	ActionLog      Action = "log"      // 仅记录
	ActionThrottle Action = "throttle" // 限速
	ActionBan      Action = "ban"      // 封禁
)

// RuleType 规则类型
type RuleType string

const (
	TypePath      RuleType = "path"       // 路径匹配
	TypeUserAgent RuleType = "user_agent" // UA 匹配
	TypeStatus    RuleType = "status"     // 状态码匹配
	TypeComposite RuleType = "composite"  // 组合条件
)

// MatchCondition 匹配条件
type MatchCondition struct {
	Paths      []string `yaml:"paths"`       // 路径子串（任一命中）
	PathRegex  []string `yaml:"path_regex"`  // 路径正则（预留）
	UserAgents []string `yaml:"user_agents"` // UA 子串（任一命中）
	Status     []int    `yaml:"status"`      // 状态码（任一命中）
	Methods    []string `yaml:"methods"`     // HTTP 方法（任一命中）
}

// Rule 单条检测规则
type Rule struct {
	Name      string         `yaml:"name"`      // 规则名称（用于封禁原因）
	Enabled   bool           `yaml:"enabled"`   // 是否启用
	Type      RuleType       `yaml:"type"`      // 规则类型
	Match     MatchCondition `yaml:"match"`     // 匹配条件
	Threshold int            `yaml:"threshold"` // 触发阈值（窗口内命中次数）
	Window    string         `yaml:"window"`    // 统计窗口（如 "5m"）
	Action    Action         `yaml:"action"`    // 响应动作
	TTL       string         `yaml:"ttl"`       // 封禁/限速时长
	Severity  int            `yaml:"severity"`  // 严重度（1-5）

	windowDur time.Duration // 解析后的窗口（缓存）
	ttlDur    time.Duration // 解析后的 TTL（缓存）
}

// RuleSet 规则集合（一个规则文件）
type RuleSet struct {
	Version int    `yaml:"version"` // 规则文件版本
	Rules   []Rule `yaml:"rules"`   // 规则列表
}

// Event 待匹配的事件（从解析引擎转换而来，避免循环依赖）
type Event struct {
	IP        string
	Path      string
	UserAgent string
	Status    int
	Method    string
	Timestamp time.Time
}

// Hit 规则命中结果
type Hit struct {
	Rule   Rule
	Action Action
	TTL    time.Duration
	Reason string
}

// Engine 规则引擎（线程安全，支持热更新）
type Engine struct {
	ruleSet *RuleSet
	byIP    map[string]map[string][]time.Time // IP → 规则名 → 命中时间序列（阈值统计）
	mu      sync.RWMutex
	logger  *slog.Logger
	path    string // 规则文件路径
}

// NewEngine 创建规则引擎并加载规则文件
func NewEngine(path string, logger *slog.Logger) (*Engine, error) {
	e := &Engine{
		byIP:   make(map[string]map[string][]time.Time),
		logger: logger,
		path:   path,
	}
	if path != "" {
		if err := e.Load(path); err != nil {
			return nil, err
		}
	} else {
		e.ruleSet = &RuleSet{Version: 1}
	}
	return e, nil
}

// Load 从文件加载规则集（热更新时调用）
func (e *Engine) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取规则文件失败: %w", err)
	}

	var rs RuleSet
	if err := yaml.Unmarshal(data, &rs); err != nil {
		return fmt.Errorf("解析规则文件失败: %w", err)
	}

	// 预解析时间字段并校验
	for i := range rs.Rules {
		if err := normalizeRule(&rs.Rules[i]); err != nil {
			return err
		}
	}

	e.mu.Lock()
	e.ruleSet = &rs
	e.byIP = make(map[string]map[string][]time.Time) // 重载后清空命中统计
	e.mu.Unlock()

	e.logger.Info("规则集已加载", "版本", rs.Version, "规则数", len(rs.Rules), "文件", path)
	return nil
}

// Evaluate 评估事件是否命中规则，返回命中结果（含阈值统计）
func (e *Engine) Evaluate(ev Event) []Hit {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.ruleSet == nil || len(e.ruleSet.Rules) == 0 {
		return nil
	}

	var hits []Hit
	for _, rule := range e.ruleSet.Rules {
		if !rule.Enabled {
			continue
		}
		if !matchRule(rule, ev) {
			continue
		}

		// 阈值统计：记录命中时间，检查窗口内命中次数
		if rule.Threshold > 1 {
			count := e.recordHit(ev.IP, rule.Name, ev.Timestamp, rule.windowDur)
			if count < rule.Threshold {
				continue // 未达阈值
			}
		}

		hits = append(hits, Hit{
			Rule:   rule,
			Action: rule.Action,
			TTL:    rule.ttlDur,
			Reason: fmt.Sprintf("规则[%s]", rule.Name),
		})
	}
	return hits
}

// recordHit 记录一次命中并返回窗口内的累计命中次数（调用方需持有写锁）
func (e *Engine) recordHit(ip, ruleName string, ts time.Time, window time.Duration) int {
	if e.byIP[ip] == nil {
		e.byIP[ip] = make(map[string][]time.Time)
	}
	seq := e.byIP[ip][ruleName]

	// 清理窗口外的旧命中
	cutoff := ts.Add(-window)
	kept := seq[:0]
	for _, t := range seq {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, ts)
	e.byIP[ip][ruleName] = kept

	return len(kept)
}

// matchRule 判断事件是否匹配单条规则的条件
func matchRule(rule Rule, ev Event) bool {
	m := rule.Match
	matched := false

	// 路径匹配
	if len(m.Paths) > 0 {
		for _, p := range m.Paths {
			if strings.Contains(strings.ToLower(ev.Path), strings.ToLower(p)) {
				matched = true
				break
			}
		}
	}

	// UA 匹配
	if !matched && len(m.UserAgents) > 0 {
		for _, ua := range m.UserAgents {
			if strings.Contains(strings.ToLower(ev.UserAgent), strings.ToLower(ua)) {
				matched = true
				break
			}
		}
	}

	// 状态码匹配
	if !matched && len(m.Status) > 0 {
		for _, s := range m.Status {
			if ev.Status == s {
				matched = true
				break
			}
		}
	}

	// 方法匹配
	if !matched && len(m.Methods) > 0 {
		for _, meth := range m.Methods {
			if strings.EqualFold(ev.Method, meth) {
				matched = true
				break
			}
		}
	}

	// 组合类型要求所有非空条件都命中（AND 语义）
	if rule.Type == TypeComposite {
		return matchAll(rule, ev)
	}

	return matched
}

// matchAll 组合规则的 AND 匹配（所有非空条件都需命中）
func matchAll(rule Rule, ev Event) bool {
	m := rule.Match
	any := false

	if len(m.Paths) > 0 {
		any = true
		if !containsFoldAny(ev.Path, m.Paths) {
			return false
		}
	}
	if len(m.UserAgents) > 0 {
		any = true
		if !containsFoldAny(ev.UserAgent, m.UserAgents) {
			return false
		}
	}
	if len(m.Status) > 0 {
		any = true
		if !intInSlice(ev.Status, m.Status) {
			return false
		}
	}
	if len(m.Methods) > 0 {
		any = true
		if !containsFoldAny(ev.Method, m.Methods) {
			return false
		}
	}
	return any
}

// containsFoldAny 不区分大小写的任一子串匹配
func containsFoldAny(s string, subs []string) bool {
	lower := strings.ToLower(s)
	for _, sub := range subs {
		if strings.Contains(lower, strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

// intInSlice 判断整数是否在切片中
func intInSlice(v int, slice []int) bool {
	for _, s := range slice {
		if v == s {
			return true
		}
	}
	return false
}

// Count 返回已加载规则数
func (e *Engine) Count() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.ruleSet == nil {
		return 0
	}
	return len(e.ruleSet.Rules)
}

// List 返回当前规则列表的副本（供 Web 面板展示）
func (e *Engine) List() []Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.ruleSet == nil {
		return []Rule{}
	}
	out := make([]Rule, len(e.ruleSet.Rules))
	copy(out, e.ruleSet.Rules)
	return out
}

// Path 返回规则文件路径（空表示未配置文件，不可持久化编辑）
func (e *Engine) Path() string {
	return e.path
}

// === 规则持久化变更（供 Web 面板可视化编辑）===
// 变更策略：先构造规则集副本 → 原子写回 YAML 文件 → 成功后提交到内存。
// 若写文件失败则内存不变，保证一致性；写入后 fsnotify 会触发一次幂等热重载。

// UpsertRule 新增或更新规则（按名称匹配），并持久化到规则文件
func (e *Engine) UpsertRule(rule Rule) error {
	if strings.TrimSpace(rule.Name) == "" {
		return errors.New("规则名称不能为空")
	}
	if err := normalizeRule(&rule); err != nil {
		return err
	}
	if err := validateRuleType(rule.Type); err != nil {
		return err
	}
	if err := validateAction(rule.Action); err != nil {
		return err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.path == "" {
		return errors.New("未配置规则文件（rules.file），无法持久化编辑")
	}

	newSet := e.cloneRuleSetLocked()
	found := false
	for i := range newSet.Rules {
		if newSet.Rules[i].Name == rule.Name {
			newSet.Rules[i] = rule
			found = true
			break
		}
	}
	if !found {
		newSet.Rules = append(newSet.Rules, rule)
	}
	if err := e.writeRuleSetLocked(newSet); err != nil {
		return err
	}
	e.ruleSet = newSet
	for ip := range e.byIP {
		delete(e.byIP[ip], rule.Name) // 清除旧命中统计
	}
	e.logger.Info("规则已保存", "规则", rule.Name, "更新", found, "总数", len(newSet.Rules))
	return nil
}

// DeleteRule 按名称删除规则并持久化
func (e *Engine) DeleteRule(name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.path == "" {
		return errors.New("未配置规则文件（rules.file），无法持久化编辑")
	}
	newSet := e.cloneRuleSetLocked()
	out := make([]Rule, 0, len(newSet.Rules))
	found := false
	for _, r := range newSet.Rules {
		if r.Name == name {
			found = true
			continue
		}
		out = append(out, r)
	}
	if !found {
		return fmt.Errorf("规则 %q 不存在", name)
	}
	newSet.Rules = out
	if err := e.writeRuleSetLocked(newSet); err != nil {
		return err
	}
	e.ruleSet = newSet
	for ip := range e.byIP {
		delete(e.byIP[ip], name)
	}
	e.logger.Info("规则已删除", "规则", name, "剩余", len(out))
	return nil
}

// SetRuleEnabled 启用/禁用指定规则并持久化
func (e *Engine) SetRuleEnabled(name string, enabled bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.path == "" {
		return errors.New("未配置规则文件（rules.file），无法持久化编辑")
	}
	newSet := e.cloneRuleSetLocked()
	found := false
	for i := range newSet.Rules {
		if newSet.Rules[i].Name == name {
			newSet.Rules[i].Enabled = enabled
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("规则 %q 不存在", name)
	}
	if err := e.writeRuleSetLocked(newSet); err != nil {
		return err
	}
	e.ruleSet = newSet
	e.logger.Info("规则启用状态已更新", "规则", name, "启用", enabled)
	return nil
}

// cloneRuleSetLocked 复制当前规则集（调用方需持有写锁）
func (e *Engine) cloneRuleSetLocked() *RuleSet {
	if e.ruleSet == nil {
		return &RuleSet{Version: 1}
	}
	rs := &RuleSet{Version: e.ruleSet.Version, Rules: make([]Rule, len(e.ruleSet.Rules))}
	copy(rs.Rules, e.ruleSet.Rules)
	return rs
}

// writeRuleSetLocked 将规则集序列化并原子写回文件（临时文件 + rename，调用方需持有写锁）
func (e *Engine) writeRuleSetLocked(rs *RuleSet) error {
	data, err := yaml.Marshal(rs)
	if err != nil {
		return fmt.Errorf("序列化规则失败: %w", err)
	}
	tmp := e.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return fmt.Errorf("写入规则文件失败: %w", err)
	}
	if err := os.Rename(tmp, e.path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("替换规则文件失败: %w", err)
	}
	return nil
}

// normalizeRule 填充规则默认值并预解析时间字段（校验格式）
func normalizeRule(r *Rule) error {
	if r.Window != "" {
		d, err := parseDuration(r.Window)
		if err != nil {
			return fmt.Errorf("规则 %q 窗口格式错误: %w", r.Name, err)
		}
		r.windowDur = d
	} else {
		r.windowDur = 5 * time.Minute
	}
	if r.TTL != "" {
		d, err := parseDuration(r.TTL)
		if err != nil {
			return fmt.Errorf("规则 %q TTL 格式错误: %w", r.Name, err)
		}
		r.ttlDur = d
	} else {
		r.ttlDur = time.Hour
	}
	if r.Threshold <= 0 {
		r.Threshold = 1 // 默认命中 1 次即触发
	}
	if r.Action == "" {
		r.Action = ActionBan
	}
	if r.Severity <= 0 {
		r.Severity = 3
	}
	return nil
}

// validateRuleType 校验规则类型合法性
func validateRuleType(t RuleType) error {
	switch t {
	case TypePath, TypeUserAgent, TypeStatus, TypeComposite:
		return nil
	}
	return fmt.Errorf("无效规则类型: %q（可选 path/user_agent/status/composite）", t)
}

// validateAction 校验响应动作合法性
func validateAction(a Action) error {
	switch a {
	case ActionLog, ActionThrottle, ActionBan:
		return nil
	}
	return fmt.Errorf("无效动作: %q（可选 log/throttle/ban）", a)
}

// Watch 启动规则文件热更新监听（阻塞，直到 stop）
// 检测到文件写入/创建时自动重载规则集
func (e *Engine) Watch(stop <-chan struct{}) error {
	if e.path == "" {
		return nil // 无规则文件，跳过
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("创建规则文件监听器失败: %w", err)
	}

	// 监听文件所在目录（编辑器常以 rename+create 方式保存，直接监听文件会丢失）
	dir := e.path
	if idx := strings.LastIndex(dir, string(os.PathSeparator)); idx > 0 {
		dir = dir[:idx]
	}
	if err := watcher.Add(dir); err != nil {
		watcher.Close()
		return fmt.Errorf("监听规则目录失败: %w", err)
	}

	e.logger.Info("规则热更新监听已启动", "文件", e.path)

	go func() {
		defer watcher.Close()
		// 防抖：短时间内多次事件只重载一次
		var debounce *time.Timer
		for {
			select {
			case <-stop:
				if debounce != nil {
					debounce.Stop()
				}
				return
			case event, ok := <-watcher.Events:
				if !ok {
					return
				}
				// 只关心目标规则文件的写入/创建/重命名
				if !isTargetFile(event.Name, e.path) {
					continue
				}
				if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
					continue
				}
				// 防抖 300ms
				if debounce != nil {
					debounce.Stop()
				}
				debounce = time.AfterFunc(300*time.Millisecond, func() {
					if err := e.Load(e.path); err != nil {
						e.logger.Error("规则热更新失败", "错误", err)
					} else {
						e.logger.Info("规则热更新成功", "规则数", e.Count())
					}
				})
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				e.logger.Error("规则文件监听错误", "错误", err)
			}
		}
	}()

	return nil
}

// isTargetFile 判断事件文件是否为目标规则文件（按基础名比较）
func isTargetFile(eventPath, targetPath string) bool {
	base := func(p string) string {
		if idx := strings.LastIndex(p, string(os.PathSeparator)); idx >= 0 {
			return p[idx+1:]
		}
		return p
	}
	return base(eventPath) == base(targetPath)
}

// parseDuration 解析时长字符串（支持 "72h"/"10m"/"30s"/纯数字秒）
func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	// 纯数字 → 秒（仅当整个字符串都是数字时才走此分支，
	// 避免 "72h" 被 Sscanf 误解析为 72 秒）
	if sec, err := strconv.Atoi(s); err == nil {
		return time.Duration(sec) * time.Second, nil
	}
	return time.ParseDuration(s)
}
