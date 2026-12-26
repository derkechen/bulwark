// API 端点处理器：仪表盘、封禁管理、观察列表、地域、规则、配置、诊断
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/derkechen/bulwark/internal/config"
	"github.com/derkechen/bulwark/internal/firewall"
	"github.com/derkechen/bulwark/internal/rules"
	"github.com/derkechen/bulwark/internal/store"
)

// === 仪表盘 / 统计 ===

// statsResponse 仪表盘统计响应
type statsResponse struct {
	Status      string            `json:"status"`       // 运行状态
	Uptime      string            `json:"uptime"`       // 运行时长
	UptimeSec   int64             `json:"uptime_sec"`   // 运行秒数
	Version     string            `json:"version"`      // 版本
	Commit      string            `json:"commit"`       // 提交
	Mode        string            `json:"mode"`         // 部署模式
	Backend     string            `json:"backend"`      // 防火墙后端
	CurrentBans int               `json:"current_bans"` // 当前封禁数
	TrackedIPs  int               `json:"tracked_ips"`  // 跟踪 IP 数
	TotalEvents int64             `json:"total_events"` // 窗口内事件数
	Parsed      uint64            `json:"parsed"`       // 已解析行数
	ParseFailed uint64            `json:"parse_failed"` // 解析失败行数
	Dropped     uint64            `json:"dropped"`      // 丢弃行数
	GeoAvail    bool              `json:"geo_available"`// 地域查询可用
	RuleCount   int               `json:"rule_count"`   // 自定义规则数
	MemStats    runtime.MemStats  `json:"-"`            // 内存统计（不直接序列化）
	MemAllocMB  float64           `json:"mem_alloc_mb"` // 已分配内存 MB
	Goroutines  int               `json:"goroutines"`   // goroutine 数
	AttackDist  map[string]int    `json:"attack_dist"`  // 攻击类型分布
}

// handleStats 仪表盘统计
func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	uptime := time.Since(s.deps.StartTime)

	resp := statsResponse{
		Status:    "正常防护中",
		Uptime:    formatDuration(uptime),
		UptimeSec: int64(uptime.Seconds()),
		Version:   s.deps.Version,
		Commit:    s.deps.Commit,
		Mode:      s.deps.Mode,
		Goroutines: runtime.NumGoroutine(),
	}

	// 防火墙后端
	if s.deps.Firewall != nil {
		resp.Backend = string(s.deps.Firewall.Backend())
	}

	// 封禁数
	if s.deps.Store != nil {
		resp.CurrentBans = s.deps.Store.CountBans()
		// 攻击类型分布（从封禁原因归类）
		resp.AttackDist = s.computeAttackDist()
	}

	// 窗口统计
	if s.deps.Window != nil {
		ws := s.deps.Window.Stats()
		resp.TrackedIPs = ws.TrackedIPs
		resp.TotalEvents = ws.TotalEvents
	}

	// 解析统计
	if s.deps.Parser != nil {
		resp.Parsed, resp.ParseFailed, resp.Dropped = s.deps.Parser.Stats()
	}

	// 地域可用性
	if s.deps.Geo != nil {
		resp.GeoAvail = s.deps.Geo.Available()
	}

	// 规则数
	if s.deps.Rules != nil {
		resp.RuleCount = s.deps.Rules.Count()
	}

	// 内存统计
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	resp.MemAllocMB = float64(m.Alloc) / 1024 / 1024

	writeOK(w, resp)
}

// computeAttackDist 从封禁原因归类攻击类型分布
func (s *Server) computeAttackDist() map[string]int {
	dist := make(map[string]int)
	bans, err := s.deps.Store.ListBans()
	if err != nil {
		return dist
	}
	for _, b := range bans {
		dist[classifyReason(b.Reason)]++
	}
	return dist
}

// classifyReason 将封禁原因归类为攻击类型
func classifyReason(reason string) string {
	r := strings.ToLower(reason)
	switch {
	case strings.Contains(r, "恶意路径") || strings.Contains(r, "扫描") || strings.Contains(r, "recon"):
		return "路径扫描"
	case strings.Contains(r, "暴力") || strings.Contains(r, "登录") || strings.Contains(r, "brute"):
		return "暴力破解"
	case strings.Contains(r, "注入") || strings.Contains(r, "sql"):
		return "SQL注入"
	case strings.Contains(r, "xss") || strings.Contains(r, "脚本"):
		return "XSS"
	case strings.Contains(r, "攻击链"):
		return "攻击链"
	case strings.Contains(r, "地域") || strings.Contains(r, "国家"):
		return "地域封禁"
	case strings.Contains(r, "4xx"):
		return "探测"
	case strings.Contains(r, "5xx"):
		return "服务异常"
	default:
		return "其他"
	}
}

// === 健康诊断 ===

// handleHealth 系统诊断
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	health := map[string]interface{}{
		"status":     "ok",
		"version":    s.deps.Version,
		"mode":       s.deps.Mode,
		"goroutines": runtime.NumGoroutine(),
		"go_version": runtime.Version(),
	}

	// 防火墙后端
	if s.deps.Firewall != nil {
		health["firewall_backend"] = string(s.deps.Firewall.Backend())
	}
	// 地域引擎
	if s.deps.Geo != nil {
		health["geo_available"] = s.deps.Geo.Available()
		health["geo_cached_ips"] = s.deps.Geo.Count()
	}
	// 存储
	if s.deps.Store != nil {
		health["db_path"] = s.deps.Store.Path()
		health["ban_count"] = s.deps.Store.CountBans()
	}
	// 内存
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	health["mem_alloc_mb"] = float64(m.Alloc) / 1024 / 1024
	health["mem_sys_mb"] = float64(m.Sys) / 1024 / 1024

	writeOK(w, health)
}

// === 封禁管理 ===

// banView 封禁记录视图（附加实时信誉分）
type banView struct {
	*store.BanRecord
	Reputation float64 `json:"reputation"` // 实时信誉分
	Expired    bool    `json:"expired"`    // 是否已过期
}

// handleListBans 列出封禁（支持 ?search= 过滤）
func (s *Server) handleListBans(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeOK(w, []banView{})
		return
	}
	bans, err := s.deps.Store.ListBans()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取封禁列表失败")
		return
	}

	search := strings.TrimSpace(r.URL.Query().Get("search"))
	now := time.Now()
	views := make([]banView, 0, len(bans))
	for _, b := range bans {
		if search != "" && !strings.Contains(b.IP, search) && !strings.Contains(b.Reason, search) {
			continue
		}
		v := banView{BanRecord: b}
		if !b.ExpiresAt.IsZero() {
			v.Expired = now.After(b.ExpiresAt)
		}
		if s.deps.Reputation != nil {
			v.Reputation = s.deps.Reputation.Score(b.IP)
		}
		views = append(views, v)
	}

	// 按封禁时间倒序
	sort.Slice(views, func(i, j int) bool {
		return views[i].CreatedAt.After(views[j].CreatedAt)
	})

	writeOK(w, views)
}

// createBanRequest 手动封禁请求
type createBanRequest struct {
	IP     string `json:"ip"`
	Reason string `json:"reason"`
	TTL    string `json:"ttl"` // 如 "24h"，空=永久
}

// handleCreateBan 手动封禁 IP
func (s *Server) handleCreateBan(w http.ResponseWriter, r *http.Request) {
	var req createBanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	req.IP = strings.TrimSpace(req.IP)
	if net.ParseIP(req.IP) == nil {
		writeError(w, http.StatusBadRequest, "无效 IP 地址")
		return
	}
	if s.deps.Firewall == nil {
		writeError(w, http.StatusServiceUnavailable, "防火墙未就绪")
		return
	}

	ttl, _ := time.ParseDuration(req.TTL) // 空或错误 → 0（永久）
	reason := req.Reason
	if reason == "" {
		reason = "手动封禁"
	}

	if err := s.deps.Firewall.Ban(firewall.BanRequest{IP: req.IP, TTL: ttl, Reason: reason}); err != nil {
		writeError(w, http.StatusInternalServerError, "封禁失败: "+err.Error())
		return
	}

	// 持久化封禁记录
	if s.deps.Store != nil {
		rec := &store.BanRecord{
			IP:        req.IP,
			Reason:    reason,
			Rule:      "manual",
			CreatedAt: time.Now(),
			Count:     1,
		}
		if ttl > 0 {
			rec.ExpiresAt = time.Now().Add(ttl)
		}
		if s.deps.Geo != nil {
			rec.Country = s.deps.Geo.Country(req.IP)
		}
		s.deps.Store.PutBan(rec)
	}

	writeJSON(w, http.StatusCreated, map[string]string{"status": "banned", "ip": req.IP})
}

// handleGetBan 查询单个封禁记录
func (s *Server) handleGetBan(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if s.deps.Store == nil {
		writeError(w, http.StatusNotFound, "未找到封禁记录")
		return
	}
	rec, err := s.deps.Store.GetBan(ip)
	if err != nil {
		writeError(w, http.StatusNotFound, "未找到封禁记录: "+ip)
		return
	}
	v := banView{BanRecord: rec}
	if s.deps.Reputation != nil {
		v.Reputation = s.deps.Reputation.Score(ip)
	}
	writeOK(w, v)
}

// handleUnban 解封 IP
func (s *Server) handleUnban(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if net.ParseIP(ip) == nil {
		writeError(w, http.StatusBadRequest, "无效 IP 地址")
		return
	}
	if s.deps.Firewall != nil {
		if err := s.deps.Firewall.Unban(ip); err != nil {
			s.logger.Warn("防火墙解封失败", "IP", ip, "错误", err)
		}
	}
	if s.deps.Store != nil {
		s.deps.Store.DeleteBan(ip)
	}
	writeOK(w, map[string]string{"status": "unbanned", "ip": ip})
}

// === 观察列表 ===

// observationView 观察列表条目
type observationView struct {
	IP         string  `json:"ip"`
	TotalHits  int     `json:"total_hits"`
	Status4xx  int     `json:"status_4xx"`
	Status5xx  int     `json:"status_5xx"`
	EvilPaths  int     `json:"evil_paths"`
	LoginHits  int     `json:"login_hits"`
	Reputation float64 `json:"reputation"`
	Level      string  `json:"level"`
	Country    string  `json:"country"`
	LastSeen   string  `json:"last_seen"`
}

// handleObservation 可疑未封禁 IP 列表
func (s *Server) handleObservation(w http.ResponseWriter, r *http.Request) {
	if s.deps.Window == nil {
		writeOK(w, []observationView{})
		return
	}
	suspects := s.deps.Window.GetSuspiciousIPs(10)
	views := make([]observationView, 0, len(suspects))
	for _, st := range suspects {
		// 已封禁的跳过（观察列表只显示未封禁）
		if s.deps.Store != nil {
			if _, err := s.deps.Store.GetBan(st.IP); err == nil {
				continue
			}
		}
		v := observationView{
			IP:        st.IP,
			TotalHits: st.TotalHits,
			Status4xx: st.Status4xx,
			Status5xx: st.Status5xx,
			EvilPaths: st.EvilPaths,
			LoginHits: st.LoginHits,
			LastSeen:  st.LastSeen.Format(time.RFC3339),
		}
		if s.deps.Reputation != nil {
			v.Reputation = s.deps.Reputation.Score(st.IP)
			v.Level = s.deps.Reputation.Level(st.IP).String()
		}
		if s.deps.Geo != nil {
			v.Country = s.deps.Geo.Country(st.IP)
		}
		views = append(views, v)
	}
	// 按信誉分升序（越可疑越靠前）
	sort.Slice(views, func(i, j int) bool {
		return views[i].Reputation < views[j].Reputation
	})
	writeOK(w, views)
}

// === 白名单 ===

// whitelistView 白名单条目（含来源标记）
type whitelistView struct {
	IP        string `json:"ip"`                  // IP 或 CIDR
	Source    string `json:"source"`              // builtin / custom / dynamic
	Reason    string `json:"reason"`              // 加白原因（仅 dynamic）
	Removable bool   `json:"removable"`           // 是否可运行时移除
	CreatedAt string `json:"created_at,omitempty"` // 添加时间（仅 dynamic）
}

// handleListWhitelist 列出白名单（内置 + 配置自定义 + 运行时动态）
func (s *Server) handleListWhitelist(w http.ResponseWriter, r *http.Request) {
	views := make([]whitelistView, 0)
	for _, ip := range s.deps.Config.Whitelist.Builtin {
		views = append(views, whitelistView{IP: ip, Source: "builtin"})
	}
	for _, ip := range s.deps.Config.Whitelist.Custom {
		views = append(views, whitelistView{IP: ip, Source: "custom"})
	}
	if s.deps.Store != nil {
		if recs, err := s.deps.Store.ListWhitelist(); err == nil {
			for _, rec := range recs {
				views = append(views, whitelistView{
					IP:        rec.IP,
					Source:    "dynamic",
					Reason:    rec.Reason,
					Removable: true,
					CreatedAt: rec.CreatedAt.Format(time.RFC3339),
				})
			}
		}
	}
	writeOK(w, map[string]interface{}{
		"count":     len(views),
		"whitelist": views,
	})
}

// handleAddWhitelist 添加运行时白名单（IP 或 CIDR），并解除其现有封禁（零误封兜底）
func (s *Server) handleAddWhitelist(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP     string `json:"ip"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	req.IP = strings.TrimSpace(req.IP)
	if !isValidIPOrCIDR(req.IP) {
		writeError(w, http.StatusBadRequest, "无效的 IP 或 CIDR")
		return
	}
	if s.deps.Store == nil || s.deps.Firewall == nil {
		writeError(w, http.StatusServiceUnavailable, "存储/防火墙不可用")
		return
	}

	rec := &store.WhitelistRecord{IP: req.IP, Reason: strings.TrimSpace(req.Reason), CreatedAt: time.Now()}
	if err := s.deps.Store.PutWhitelist(rec); err != nil {
		writeError(w, http.StatusInternalServerError, "持久化白名单失败")
		return
	}
	s.deps.Firewall.AddWhitelist(req.IP)

	// 零误封兜底：若为单一 IP 且当前被封禁，立即解除
	unbanned := false
	if net.ParseIP(req.IP) != nil {
		if err := s.deps.Firewall.Unban(req.IP); err == nil {
			s.deps.Store.DeleteBan(req.IP)
			unbanned = true
		}
	}
	s.logger.Info("白名单已添加", "IP", req.IP, "解除封禁", unbanned)
	writeOK(w, map[string]interface{}{"status": "added", "ip": req.IP, "unbanned": unbanned})
}

// handleRemoveWhitelist 移除运行时白名单条目（仅 dynamic 可移除）
func (s *Server) handleRemoveWhitelist(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if !isValidIPOrCIDR(ip) {
		writeError(w, http.StatusBadRequest, "无效的 IP 或 CIDR")
		return
	}
	if s.deps.Store != nil {
		if err := s.deps.Store.DeleteWhitelist(ip); err != nil {
			writeError(w, http.StatusInternalServerError, "删除白名单失败")
			return
		}
	}
	if s.deps.Firewall != nil {
		s.deps.Firewall.RemoveWhitelist(ip)
	}
	s.logger.Info("白名单已移除", "IP", ip)
	writeOK(w, map[string]string{"status": "removed", "ip": ip})
}

// isValidIPOrCIDR 校验是否为合法 IP 或 CIDR 网段
func isValidIPOrCIDR(s string) bool {
	if s == "" {
		return false
	}
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

// === 地域 ===

// handleGeoLookup 查询单个 IP 归属地
func (s *Server) handleGeoLookup(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if net.ParseIP(ip) == nil {
		writeError(w, http.StatusBadRequest, "无效 IP 地址")
		return
	}
	if s.deps.Geo == nil || !s.deps.Geo.Available() {
		writeError(w, http.StatusServiceUnavailable, "地域查询不可用（xdb 未加载）")
		return
	}
	region := s.deps.Geo.Lookup(ip)
	writeOK(w, map[string]interface{}{
		"ip":      ip,
		"country": region.Country,
		"region":  region.Region,
		"province": region.Province,
		"city":    region.City,
		"isp":     region.ISP,
		"display": region.String(),
	})
}

// handleGeoStatus 地域引擎状态
func (s *Server) handleGeoStatus(w http.ResponseWriter, r *http.Request) {
	if s.deps.Geo == nil {
		writeOK(w, map[string]interface{}{"available": false})
		return
	}
	writeOK(w, map[string]interface{}{
		"available":  s.deps.Geo.Available(),
		"cached_ips": s.deps.Geo.Count(),
	})
}

// === 规则 ===

// handleListRules 列出自定义规则
func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	if s.deps.Rules == nil {
		writeOK(w, map[string]interface{}{"count": 0, "rules": []interface{}{}, "editable": false})
		return
	}
	writeOK(w, map[string]interface{}{
		"count":    s.deps.Rules.Count(),
		"rules":    s.deps.Rules.List(),
		"editable": s.deps.Rules.Path() != "", // 已配置 rules.file 方可持久化编辑
	})
}

// testRuleRequest 规则测试请求
type testRuleRequest struct {
	IP        string `json:"ip"`
	Path      string `json:"path"`
	UserAgent string `json:"user_agent"`
	Status    int    `json:"status"`
	Method    string `json:"method"`
}

// handleTestRule 测试样本事件是否命中规则
func (s *Server) handleTestRule(w http.ResponseWriter, r *http.Request) {
	if s.deps.Rules == nil {
		writeError(w, http.StatusServiceUnavailable, "规则引擎未启用")
		return
	}
	var req testRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	hits := s.deps.Rules.Evaluate(rules.Event{
		IP:        req.IP,
		Path:      req.Path,
		UserAgent: req.UserAgent,
		Status:    req.Status,
		Method:    req.Method,
		Timestamp: time.Now(),
	})
	matched := make([]map[string]interface{}, 0, len(hits))
	for _, h := range hits {
		matched = append(matched, map[string]interface{}{
			"rule":   h.Rule.Name,
			"action": h.Action,
			"reason": h.Reason,
		})
	}
	writeOK(w, map[string]interface{}{
		"hit":     len(hits) > 0,
		"matches": matched,
	})
}

// handleUpsertRule 新增或更新规则（可视化编辑，按名称 upsert）
func (s *Server) handleUpsertRule(w http.ResponseWriter, r *http.Request) {
	if s.deps.Rules == nil {
		writeError(w, http.StatusServiceUnavailable, "规则引擎未启用")
		return
	}
	var rule rules.Rule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeError(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	if err := s.deps.Rules.UpsertRule(rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeOK(w, map[string]interface{}{"status": "saved", "name": rule.Name})
}

// handleDeleteRule 删除规则（DELETE /api/v1/rules?name=xxx）
func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	if s.deps.Rules == nil {
		writeError(w, http.StatusServiceUnavailable, "规则引擎未启用")
		return
	}
	name := r.URL.Query().Get("name")
	if strings.TrimSpace(name) == "" {
		writeError(w, http.StatusBadRequest, "缺少规则名称")
		return
	}
	if err := s.deps.Rules.DeleteRule(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeOK(w, map[string]interface{}{"status": "deleted", "name": name})
}

// toggleRuleRequest 启用/禁用规则请求
type toggleRuleRequest struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// handleToggleRule 启用/禁用规则
func (s *Server) handleToggleRule(w http.ResponseWriter, r *http.Request) {
	if s.deps.Rules == nil {
		writeError(w, http.StatusServiceUnavailable, "规则引擎未启用")
		return
	}
	var req toggleRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	if err := s.deps.Rules.SetRuleEnabled(req.Name, req.Enabled); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeOK(w, map[string]interface{}{"status": "toggled", "name": req.Name, "enabled": req.Enabled})
}

// === TOTP 二次验证 ===

// handleTOTPStatus 返回 TOTP 启用状态
func (s *Server) handleTOTPStatus(w http.ResponseWriter, r *http.Request) {
	writeOK(w, map[string]interface{}{"enabled": s.auth.TOTPEnabled()})
}

// handleTOTPSetup 发起 TOTP 设置：返回 base32 密钥与 otpauth:// 配置 URI
func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	secret, uri, err := s.auth.SetupTOTP(s.auth.Username())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成 TOTP 密钥失败")
		return
	}
	writeOK(w, map[string]interface{}{
		"secret": secret,
		"uri":    uri,
		"hint":   "用验证器应用（Google Authenticator/Authy 等）录入密钥或扫描 URI，然后输入 6 位动态口令确认启用",
	})
}

// totpCodeRequest TOTP 口令请求体
type totpCodeRequest struct {
	Code string `json:"code"`
}

// handleTOTPConfirm 确认并启用 TOTP（口令校验通过方生效）
func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	var req totpCodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	if err := s.auth.ConfirmTOTP(strings.TrimSpace(req.Code)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeOK(w, map[string]interface{}{"status": "enabled", "enabled": true})
}

// handleTOTPDisable 关闭 TOTP（需校验当前口令）
func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	var req totpCodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	if err := s.auth.DisableTOTP(strings.TrimSpace(req.Code)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeOK(w, map[string]interface{}{"status": "disabled", "enabled": false})
}

// === 配置 ===

// handleGetConfig 返回脱敏配置（隐藏密码等敏感字段）
func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	cfg := s.deps.Config
	// 脱敏：不返回认证密码
	safe := map[string]interface{}{
		"server": map[string]interface{}{
			"listen":    cfg.Server.Listen,
			"auth_user": cfg.Server.AuthUser,
			"tls":       cfg.Server.TLS,
		},
		"log":       cfg.Log,
		"detection": cfg.Detection,
		"ban":       cfg.Ban,
		"whitelist": cfg.Whitelist,
		"rules":     cfg.Rules,
		"geo":       cfg.Geo,
		"performance": cfg.Performance,
		"resource":  cfg.Resource,
		"logging":   cfg.Logging,
		// edit：供前端表单读写的扁平字段（snake_case，与 PUT 请求体一致）
		"edit": map[string]interface{}{
			"web_listen":         cfg.Server.Listen,
			"auth_user":          cfg.Server.AuthUser,
			"detection_window":   cfg.Detection.Window,
			"adaptive_threshold": cfg.Detection.AdaptiveThreshold,
			"reputation_enabled": cfg.Detection.Reputation.Enabled,
			"default_ttl":        cfg.Ban.DefaultTTL,
			"max_ttl":            cfg.Ban.MaxTTL,
			"fw_backend":         cfg.Ban.Firewall.Backend,
			"fw_chain":           cfg.Ban.Firewall.Chain,
			"ratelimit_enabled":  cfg.Ban.RateLimit.Enabled,
			"ratelimit_rate":     cfg.Ban.RateLimit.Rate,
			"ratelimit_burst":    cfg.Ban.RateLimit.Burst,
			"rules_file":         cfg.Rules.File,
			"rules_auto_reload":  cfg.Rules.AutoReload,
			"geo_auto_update":    cfg.Geo.AutoUpdate.Enabled,
			"geo_interval":       cfg.Geo.AutoUpdate.Interval,
			"log_level":          cfg.Logging.Level,
			"max_memory_mb":      cfg.Resource.MaxMemoryMB,
		},
	}
	writeOK(w, safe)
}

// configEdit Web 表单可编辑的配置字段（指针区分“未提供”与零值）
type configEdit struct {
	WebListen         string  `json:"web_listen"`
	AuthUser          string  `json:"auth_user"`
	DetectionWindow   string  `json:"detection_window"`
	AdaptiveThreshold *bool   `json:"adaptive_threshold"`
	ReputationEnabled *bool   `json:"reputation_enabled"`
	DefaultTTL        string  `json:"default_ttl"`
	MaxTTL            string  `json:"max_ttl"`
	FwBackend         string  `json:"fw_backend"`
	FwChain           string  `json:"fw_chain"`
	RateLimitEnabled  *bool   `json:"ratelimit_enabled"`
	RateLimitRate     *int    `json:"ratelimit_rate"`
	RateLimitBurst    *int    `json:"ratelimit_burst"`
	RulesFile         *string `json:"rules_file"`
	RulesAutoReload   *bool   `json:"rules_auto_reload"`
	GeoAutoUpdate     *bool   `json:"geo_auto_update"`
	GeoInterval       string  `json:"geo_interval"`
	LogLevel          string  `json:"log_level"`
	MaxMemoryMB       *int    `json:"max_memory_mb"`
}

// applyConfigEdit 将表单字段应用到完整配置（保留未在表单中的字段）
func applyConfigEdit(cfg *config.Config, e *configEdit) {
	if e.WebListen != "" {
		cfg.Server.Listen = e.WebListen
	}
	if e.AuthUser != "" {
		cfg.Server.AuthUser = e.AuthUser
	}
	if e.DetectionWindow != "" {
		cfg.Detection.Window = e.DetectionWindow
	}
	if e.AdaptiveThreshold != nil {
		cfg.Detection.AdaptiveThreshold = *e.AdaptiveThreshold
	}
	if e.ReputationEnabled != nil {
		cfg.Detection.Reputation.Enabled = *e.ReputationEnabled
	}
	if e.DefaultTTL != "" {
		cfg.Ban.DefaultTTL = e.DefaultTTL
	}
	if e.MaxTTL != "" {
		cfg.Ban.MaxTTL = e.MaxTTL
	}
	if e.FwBackend != "" {
		cfg.Ban.Firewall.Backend = e.FwBackend
	}
	if e.FwChain != "" {
		cfg.Ban.Firewall.Chain = e.FwChain
	}
	if e.RateLimitEnabled != nil {
		cfg.Ban.RateLimit.Enabled = *e.RateLimitEnabled
	}
	if e.RateLimitRate != nil {
		cfg.Ban.RateLimit.Rate = *e.RateLimitRate
	}
	if e.RateLimitBurst != nil {
		cfg.Ban.RateLimit.Burst = *e.RateLimitBurst
	}
	if e.RulesFile != nil {
		cfg.Rules.File = *e.RulesFile
	}
	if e.RulesAutoReload != nil {
		cfg.Rules.AutoReload = *e.RulesAutoReload
	}
	if e.GeoAutoUpdate != nil {
		cfg.Geo.AutoUpdate.Enabled = *e.GeoAutoUpdate
	}
	if e.GeoInterval != "" {
		cfg.Geo.AutoUpdate.Interval = e.GeoInterval
	}
	if e.LogLevel != "" {
		cfg.Logging.Level = e.LogLevel
	}
	if e.MaxMemoryMB != nil {
		cfg.Resource.MaxMemoryMB = *e.MaxMemoryMB
		cfg.Performance.MaxMemoryMB = *e.MaxMemoryMB
	}
}

// validateConfigEdit 校验编辑后的关键配置项
func validateConfigEdit(cfg *config.Config) error {
	if _, _, err := net.SplitHostPort(cfg.Server.Listen); err != nil {
		return fmt.Errorf("Web 监听地址无效: %s", cfg.Server.Listen)
	}
	for _, d := range []struct{ name, val string }{
		{"检测窗口", cfg.Detection.Window},
		{"默认封禁时长", cfg.Ban.DefaultTTL},
		{"最大封禁时长", cfg.Ban.MaxTTL},
		{"归属地更新间隔", cfg.Geo.AutoUpdate.Interval},
	} {
		if _, err := config.ParseDuration(d.val); err != nil {
			return fmt.Errorf("%s无效: %s", d.name, d.val)
		}
	}
	switch cfg.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("日志级别无效: %s（可选 debug/info/warn/error）", cfg.Logging.Level)
	}
	if cfg.Ban.RateLimit.Enabled && (cfg.Ban.RateLimit.Rate <= 0 || cfg.Ban.RateLimit.Burst <= 0) {
		return fmt.Errorf("限速速率/突发必须为正数")
	}
	if cfg.Resource.MaxMemoryMB <= 0 {
		return fmt.Errorf("内存上限必须为正数")
	}
	return nil
}

// handleUpdateConfig 保存 Web 表单提交的配置（读现有配置→合并→校验→原子写回→热加载）
func (s *Server) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	if s.deps.ConfigPath == "" {
		writeError(w, http.StatusServiceUnavailable, "配置路径不可用，无法保存")
		return
	}
	var edit configEdit
	if err := json.NewDecoder(r.Body).Decode(&edit); err != nil {
		writeError(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	cfg, err := config.ReadFile(s.deps.ConfigPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取配置失败: "+err.Error())
		return
	}
	applyConfigEdit(cfg, &edit)
	if err := validateConfigEdit(cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := config.WriteAtomic(s.deps.ConfigPath, cfg); err != nil {
		writeError(w, http.StatusInternalServerError, "保存配置失败: "+err.Error())
		return
	}
	if s.deps.OnConfigReload != nil {
		s.deps.OnConfigReload()
	}
	s.logger.Info("配置已通过 Web 面板更新并热加载", "路径", s.deps.ConfigPath)
	writeOK(w, map[string]string{"status": "saved"})
}

// handleGeoRefresh 手动触发归属地数据库（xdb）刷新
func (s *Server) handleGeoRefresh(w http.ResponseWriter, r *http.Request) {
	if s.deps.Geo == nil {
		writeError(w, http.StatusServiceUnavailable, "地域引擎不可用")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	if err := s.deps.Geo.Refresh(ctx, ""); err != nil {
		writeError(w, http.StatusInternalServerError, "归属地数据库刷新失败: "+err.Error())
		return
	}
	s.logger.Info("归属地数据库已手动刷新")
	writeOK(w, map[string]interface{}{"status": "refreshed", "available": s.deps.Geo.Available()})
}

// === 认证信息 ===

// handleAuthInfo 返回认证信息（用户名 + CSRF token + TOTP 状态，供前端初始化使用）
func (s *Server) handleAuthInfo(w http.ResponseWriter, r *http.Request) {
	writeOK(w, map[string]interface{}{
		"username":     s.auth.Username(),
		"csrf_token":   s.auth.CSRFToken(),
		"totp_enabled": s.auth.TOTPEnabled(),
	})
}

// formatDuration 格式化时长为中文可读串
func formatDuration(d time.Duration) string {
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60
	if days > 0 {
		return strings.TrimSpace(itoa(days) + "天" + itoa(hours) + "小时")
	}
	if hours > 0 {
		return itoa(hours) + "小时" + itoa(minutes) + "分"
	}
	return itoa(minutes) + "分钟"
}

// itoa 整数转字符串（避免额外导入 strconv）
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
