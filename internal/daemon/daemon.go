// 守护进程：协调所有子系统的生命周期
// 负责启动/停止各模块、健康检查、配置热加载
package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/derkechen/bulwark/internal/api"
	"github.com/derkechen/bulwark/internal/config"
	"github.com/derkechen/bulwark/internal/deploy"
	"github.com/derkechen/bulwark/internal/engine"
	"github.com/derkechen/bulwark/internal/firewall"
	"github.com/derkechen/bulwark/internal/geo"
	"github.com/derkechen/bulwark/internal/reputation"
	"github.com/derkechen/bulwark/internal/rules"
	"github.com/derkechen/bulwark/internal/store"
)

// toSet 将字符串切片转为集合（用于国家名快速查找）
func toSet(items []string) map[string]bool {
	set := make(map[string]bool, len(items))
	for _, it := range items {
		if it != "" {
			set[it] = true
		}
	}
	return set
}

// Daemon 主守护进程
type Daemon struct {
	cfg    *config.Config
	store  *store.Store
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	logger *slog.Logger

	// 子系统
	watcher  *engine.Watcher      // 日志监听器（inotify）
	parser   *engine.Parser       // 解析引擎（多 worker）
	window   *engine.Window       // 滑动窗口聚合器
	decider  *engine.Decider      // 决策引擎
	fwMgr    *firewall.Manager    // 防火墙管理器
	reput    *reputation.Scorer   // IP 信誉评分引擎
	chain    *engine.ChainDetector // 攻击链关联检测器
	adaptive *engine.AdaptiveThreshold // 自适应阈值
	rulesEng *rules.Engine        // 自定义规则引擎（热更新）
	geoEng   *geo.Engine          // 地域引擎（ip2region）
	apiSrv   *api.Server          // Web 面板 / RESTful API 服务

	// 通道
	rawCh    chan engine.RawLogLine   // Watcher → Parser
	eventCh  chan engine.ParsedEvent  // Parser → Window

	// 速率采样状态（供自适应阈值）
	rateMu         sync.Mutex
	lastSampleTime time.Time
	lastEventCount int64
}

// New 创建守护进程实例
func New(cfg *config.Config) (*Daemon, error) {
	// 初始化日志
	logger := initLogger(cfg)

	// 设置 GC 策略
	if cfg.Resource.GCTargetPct > 0 {
		debug.SetGCPercent(cfg.Resource.GCTargetPct)
	}

	// 确定 worker 数量
	workers := cfg.Performance.Workers
	if workers <= 0 {
		workers = min(runtime.NumCPU(), 4)
	}

	logger.Info("磐盾守护进程初始化",
		"部署模式", deploy.Detect().String(),
		"worker数", workers,
		"内存上限MB", cfg.Resource.MaxMemoryMB,
	)

	// 打开持久化存储
	dataDir := cfg.Storage.DataDir
	if dataDir == "" {
		dataDir = deploy.DataDir()
	}
	st, err := store.Open(dataDir)
	if err != nil {
		return nil, fmt.Errorf("打开数据存储失败: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	return &Daemon{
		cfg:    cfg,
		store:  st,
		ctx:    ctx,
		cancel: cancel,
		logger: logger,
	}, nil
}

// Start 启动守护进程（阻塞，直到 ctx 取消）
func (d *Daemon) Start() error {
	d.logger.Info("磐盾启动中...", "版本", "dev")

	// 确保数据目录存在
	d.ensureDirs()

	// === 初始化子系统 ===

	// 1. 防火墙管理器
	flushInterval, _ := config.ParseDuration(d.cfg.Ban.Firewall.FlushInterval)
	if flushInterval == 0 {
		flushInterval = 100 * time.Millisecond
	}
	fwMgr, err := firewall.NewManager(
		firewall.Backend(d.cfg.Ban.Firewall.Backend),
		d.cfg.Ban.Firewall.Chain,
		d.cfg.Ban.Firewall.Table,
		d.cfg.Ban.Firewall.BatchSize,
		flushInterval,
		d.logger,
	)
	if err != nil {
		return fmt.Errorf("防火墙初始化失败: %w", err)
	}
	d.fwMgr = fwMgr

	// 加载白名单
	allWhitelist := append(d.cfg.Whitelist.Builtin, d.cfg.Whitelist.Custom...)
	d.fwMgr.SetWhitelist(allWhitelist)

	// 加载运行时动态白名单（持久化于 store，Web 面板管理）
	d.loadDynamicWhitelist()

	// 初始化限速响应（分级响应最轻级）
	if d.cfg.Ban.RateLimit.Enabled {
		rlTTL, _ := config.ParseDuration(d.cfg.Ban.RateLimit.TTL)
		if rlTTL == 0 {
			rlTTL = 10 * time.Minute
		}
		err := d.fwMgr.InitRateLimit(firewall.RateLimitConfig{
			Rate:  d.cfg.Ban.RateLimit.Rate,
			Burst: d.cfg.Ban.RateLimit.Burst,
			TTL:   rlTTL,
		})
		if err != nil {
			d.logger.Error("限速初始化失败（降级为仅限速不可用）", "错误", err)
		} else {
			d.logger.Info("限速响应已启用",
				"速率", d.cfg.Ban.RateLimit.Rate,
				"突发", d.cfg.Ban.RateLimit.Burst,
			)
		}
	}

	// 2. 创建数据通道
	d.rawCh = make(chan engine.RawLogLine, 8192)    // 缓冲 8192 行
	d.eventCh = make(chan engine.ParsedEvent, 4096) // 缓冲 4096 事件

	// 3. 日志监听器（inotify）
	logDirs := d.cfg.Log.Directories
	if len(logDirs) == 0 {
		logDirs = []string{"/var/log/nginx"} // 默认
	}
	watcher, err := engine.NewWatcher(
		logDirs, d.store, d.logger, d.rawCh,
		d.cfg.Log.MaxFileSizeMB, d.cfg.Log.IncludeRotated,
	)
	if err != nil {
		return fmt.Errorf("日志监听器初始化失败: %w", err)
	}
	d.watcher = watcher

	// 4. 解析引擎（多 worker）
	workers := d.cfg.Performance.Workers
	if workers <= 0 {
		workers = min(runtime.NumCPU(), 4)
	}
	d.parser = engine.NewParser(workers, d.cfg.Log.Format, d.logger, d.rawCh, d.eventCh)

	// 5. 滑动窗口
	windowSize, _ := config.ParseDuration(d.cfg.Detection.Window)
	if windowSize == 0 {
		windowSize = 2 * time.Hour
	}
	d.window = engine.NewWindow(windowSize, d.cfg.Performance.MaxIPs, d.logger)

	// 6. 决策引擎
	defaultTTL, _ := config.ParseDuration(d.cfg.Ban.DefaultTTL)
	if defaultTTL == 0 {
		defaultTTL = 72 * time.Hour
	}
	thresholds := engine.DefaultThresholds()
	thresholds.DefaultTTL = defaultTTL
	d.decider = engine.NewDecider(d.window, d.fwMgr, d.logger, thresholds)

	// === Phase 2 智能防护组件 ===

	// 7. IP 信誉评分引擎
	if d.cfg.Detection.Reputation.Enabled {
		halfLife, _ := config.ParseDuration(d.cfg.Detection.Reputation.HalfLife)
		if halfLife == 0 {
			halfLife = 24 * time.Hour
		}
		repCfg := reputation.Config{
			Enabled:      true,
			HalfLife:     halfLife,
			InitialScore: float64(d.cfg.Detection.Reputation.InitialScore),
			MinScore:     0,
			BlockLevel:   reputation.LevelBlock,
		}
		if repCfg.InitialScore <= 0 {
			repCfg.InitialScore = 100
		}
		d.reput = reputation.NewScorer(repCfg)
		d.decider.SetReputation(d.reput)
		d.logger.Info("IP 信誉评分引擎已启用", "半衰期", halfLife)
	}

	// 8. 攻击链关联检测器
	if d.cfg.Detection.ChainDetection.Enabled {
		chainWindow, _ := config.ParseDuration(d.cfg.Detection.ChainDetection.Window)
		if chainWindow == 0 {
			chainWindow = 10 * time.Minute
		}
		d.chain = engine.NewChainDetector(chainWindow, d.logger)
		// 攻击链形成时升级响应：直接封禁 + 信誉重扣
		d.chain.SetOnDetect(func(ip string, pattern engine.ChainPattern) {
			if d.reput != nil {
				d.reput.PenaltyCustom(ip, float64(pattern.Severity)*10)
			}
			d.fwMgr.Ban(firewall.BanRequest{
				IP:     ip,
				TTL:    defaultTTL,
				Reason: fmt.Sprintf("攻击链: %s(严重度%d)", pattern.Name, pattern.Severity),
			})
		})
		d.decider.SetChainDetector(d.chain)
		d.logger.Info("攻击链关联检测已启用", "关联窗口", chainWindow)
	}

	// 9. 自适应阈值
	if d.cfg.Detection.AdaptiveThreshold {
		d.adaptive = engine.NewAdaptiveThreshold(thresholds, true, d.logger)
		d.decider.SetAdaptive(d.adaptive)
		d.logger.Info("自适应阈值已启用")
	}

	// 10. 限速响应接入决策引擎（警告级走限速）
	if d.cfg.Ban.RateLimit.Enabled {
		rlTTL, _ := config.ParseDuration(d.cfg.Ban.RateLimit.TTL)
		if rlTTL == 0 {
			rlTTL = 10 * time.Minute
		}
		d.decider.SetRateLimit(true, d.cfg.Ban.RateLimit.TriggerLvl, rlTTL)
	}

	// 11. 自定义规则引擎（热更新）
	if d.cfg.Rules.File != "" {
		eng, err := rules.NewEngine(d.cfg.Rules.File, d.logger)
		if err != nil {
			d.logger.Error("规则引擎初始化失败（降级为无自定义规则）", "错误", err)
		} else {
			d.rulesEng = eng
			d.logger.Info("自定义规则引擎已加载", "规则数", eng.Count())
			// 启动热更新监听
			if d.cfg.Rules.AutoReload {
				if err := eng.Watch(d.ctx.Done()); err != nil {
					d.logger.Error("规则热更新监听启动失败", "错误", err)
				}
			}
		}
	}

	// 12. 地域引擎（ip2region）
	if d.cfg.Geo.Engine != "" {
		geoDir := d.cfg.Geo.DataDir
		if geoDir == "" {
			geoDir = deploy.GeoDir()
		}
		xdbPath := geo.DefaultXdbPath(geoDir)

		// 解析 xdb 更新源（自定义 URL 优先，否则官方默认）
		updateURL := d.cfg.Geo.AutoUpdate.CustomURL
		if updateURL == "" {
			updateURL = geo.DefaultXdbURL
		}

		// 构建地域策略
		policy := geo.Policy{
			BlockedCountries:    toSet(d.cfg.Geo.Policy.BlockedCountries),
			SuspiciousCountries: toSet(d.cfg.Geo.Policy.SuspiciousCountries),
		}

		geoEng, err := geo.NewEngine(geo.Config{
			XdbPath:   xdbPath,
			Policy:    policy,
			Logger:    d.logger,
			UpdateURL: updateURL,
		})
		if err != nil {
			d.logger.Error("地域引擎初始化失败（降级为无地域功能）", "错误", err)
		} else {
			d.geoEng = geoEng
			d.decider.SetGeo(geoEng)
			d.logger.Info("地域引擎已初始化",
				"xdb", xdbPath,
				"可用", geoEng.Available(),
				"禁止国家数", len(policy.BlockedCountries),
			)
			// 启动 xdb 自动更新
			if d.cfg.Geo.AutoUpdate.Enabled {
				interval, _ := config.ParseDuration(d.cfg.Geo.AutoUpdate.Interval)
				if interval == 0 {
					interval = 24 * time.Hour
				}
				d.wg.Add(1)
				go func() {
					defer d.wg.Done()
					geoEng.RunAutoUpdate(d.ctx, geo.UpdateConfig{
						Enabled:  true,
						Interval: interval,
						URL:      updateURL,
					})
				}()
			}
		}
	}

	// 13. Web 面板 / RESTful API 服务
	if d.cfg.Server.Listen != "" {
		version := "dev"
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			version = bi.Main.Version
		}
		apiSrv, err := api.NewServer(api.Deps{
			Store:      d.store,
			Config:     d.cfg,
			Firewall:   d.fwMgr,
			Window:     d.window,
			Parser:     d.parser,
			Reputation: d.reput,
			Geo:        d.geoEng,
			Rules:      d.rulesEng,
			Decider:    d.decider,
			StartTime:  time.Now(),
			Version:    version,
			Mode:       deploy.Detect().String(),
			Logger:     d.logger,
			ConfigPath:     config.Path(),
			OnConfigReload: d.Reload,
		})
		if err != nil {
			d.logger.Error("Web 服务初始化失败（降级为无面板）", "错误", err)
		} else {
			d.apiSrv = apiSrv
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				if err := apiSrv.Start(d.ctx); err != nil {
					d.logger.Error("Web 服务异常退出", "错误", err)
				}
			}()
		}
	}

	// === 启动子系统 ===

	// 启动防火墙批量提交循环
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.fwMgr.Run()
	}()

	// 启动自愈：从 bbolt 恢复所有未过期封禁，消除重启（含容器重建、
	// 防火墙 flush）后的防护空窗期。须在批量提交循环启动后下发。
	d.restoreBans()

	// 启动限速到期清理循环（仅 iptables 后端生效）
	if d.cfg.Ban.RateLimit.Enabled {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.fwMgr.RunThrottleCleanup(d.ctx.Done())
		}()
	}

	// 启动自动备份循环（数据目录/backup，保留最近 N 份）
	if d.cfg.Storage.Backup.Enabled {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.runBackupLoop()
		}()
	}

	// 启动日志监听器
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		if err := d.watcher.Run(d.ctx); err != nil {
			d.logger.Error("日志监听器异常退出", "错误", err)
		}
	}()

	// 启动解析引擎
	d.parser.Run(d.ctx, &d.wg)

	// 启动窗口事件消费（从 eventCh 读取并写入窗口）
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.consumeEvents()
	}()

	// 启动窗口定时清理
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.window.Cleanup(d.ctx)
	}()

	// 启动决策引擎
	d.decider.Run(d.ctx, &d.wg)

	// 启动自适应阈值重算循环（基于窗口统计的请求速率）
	if d.adaptive != nil {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.adaptive.Run(d.ctx.Done(), d.currentRate)
		}()
	}

	d.logger.Info("磐盾已启动，所有子系统就绪",
		"日志目录", logDirs,
		"worker数", workers,
		"窗口大小", windowSize,
		"防火墙后端", d.fwMgr.Backend(),
	)

	// 通知 systemd 就绪（Type=notify）
	notifySystemd()

	// 阻塞等待关闭信号
	<-d.ctx.Done()
	d.logger.Info("磐盾正在关闭...")

	// 关闭防火墙（提交剩余 + 清理规则）
	d.fwMgr.Shutdown()

	// 等待所有子系统退出
	d.wg.Wait()

	// 关闭存储
	if d.store != nil {
		d.store.Close()
	}

	d.logger.Info("磐盾已安全关闭")
	return nil
}

// consumeEvents 从解析通道消费事件，写入滑动窗口 + 攻击链检测 + 信誉扣分
func (d *Daemon) consumeEvents() {
	for {
		select {
		case <-d.ctx.Done():
			return
		case event, ok := <-d.eventCh:
			if !ok {
				return
			}
			// 1. 写入滑动窗口
			d.window.AddEvent(event)

			// 2. 分类攻击步骤，喂入攻击链检测器
			if d.chain != nil {
				if step, hit := engine.ClassifyEvent(event); hit {
					d.chain.AddStep(event.IP, step, time.Unix(event.Timestamp, 0))
				}
			}

			// 3. 对恶意行为施加信誉扣分
			if d.reput != nil {
				d.applyReputationPenalty(event)
			}

			// 4. 自定义规则评估（热更新规则）
			if d.rulesEng != nil {
				d.evaluateRules(event)
			}
		}
	}
}

// evaluateRules 将事件交给自定义规则引擎评估，执行命中动作
func (d *Daemon) evaluateRules(event engine.ParsedEvent) {
	hits := d.rulesEng.Evaluate(rules.Event{
		IP:        event.IP,
		Path:      event.Path,
		UserAgent: event.UserAgent,
		Status:    int(event.Status),
		Method:    event.Method,
		Timestamp: time.Unix(event.Timestamp, 0),
	})
	for _, hit := range hits {
		switch hit.Action {
		case rules.ActionBan:
			d.fwMgr.Ban(firewall.BanRequest{IP: event.IP, TTL: hit.TTL, Reason: hit.Reason})
		case rules.ActionThrottle:
			d.fwMgr.Throttle(event.IP, hit.TTL)
		case rules.ActionLog:
			d.logger.Info("规则命中(仅记录)", "IP", event.IP, "规则", hit.Reason)
		}
		// 规则命中也施加信誉扣分
		if d.reput != nil {
			d.reput.PenaltyCustom(event.IP, float64(hit.Rule.Severity)*5)
		}
	}
}

// currentRate 计算当前请求速率(req/s)和 4xx 比率，供自适应阈值采样
// 基于两次采样间的事件增量计算
func (d *Daemon) currentRate() (float64, float64) {
	d.rateMu.Lock()
	defer d.rateMu.Unlock()

	stats := d.window.Stats()
	now := time.Now()

	// 首次采样，无速率
	if d.lastSampleTime.IsZero() {
		d.lastSampleTime = now
		d.lastEventCount = stats.TotalEvents
		return 0, 0
	}

	elapsed := now.Sub(d.lastSampleTime).Seconds()
	if elapsed <= 0 {
		return 0, 0
	}

	// 请求速率 = 事件增量 / 时间间隔
	delta := stats.TotalEvents - d.lastEventCount
	reqRate := float64(delta) / elapsed

	// 4xx 比率：从窗口可疑 IP 粗略估算（简化：用总事件占比）
	var rate4xx float64
	if delta > 0 {
		rate4xx = float64(stats.TrackedIPs) / float64(delta)
		if rate4xx > 1 {
			rate4xx = 1
		}
	}

	// 更新采样点
	d.lastSampleTime = now
	d.lastEventCount = stats.TotalEvents

	return reqRate, rate4xx
}

// applyReputationPenalty 根据事件特征施加信誉扣分
func (d *Daemon) applyReputationPenalty(event engine.ParsedEvent) {
	// 恶意路径
	if engine.IsEvilPathExported(event.Path) {
		d.reput.Penalty(event.IP, "evil_path")
	}
	// 4xx 探测
	if event.Status >= 400 && event.Status < 500 {
		d.reput.Penalty(event.IP, "4xx_flood")
	}
	// 5xx 异常
	if event.Status >= 500 {
		d.reput.Penalty(event.IP, "5xx_flood")
	}
}

// Shutdown 优雅关闭
func (d *Daemon) Shutdown() {
	d.logger.Info("收到关闭信号")
	d.cancel()
}

// restoreBans 启动自愈：从 bbolt 恢复所有未过期封禁到防火墙。
// 消除重启（含容器重建、宿主防火墙被 flush）后的防护空窗期；
// 已过期记录顺带从存储中清理，避免陈旧数据堆积。
func (d *Daemon) restoreBans() {
	records, err := d.store.ListBans()
	if err != nil {
		d.logger.Error("启动自愈失败：读取封禁记录出错", "错误", err)
		return
	}
	if len(records) == 0 {
		return
	}

	now := time.Now()
	var restored, expired int
	for _, r := range records {
		// 计算剩余 TTL；ExpiresAt 为零值表示永久封禁（TTL=0）
		var ttl time.Duration
		if !r.ExpiresAt.IsZero() {
			remaining := r.ExpiresAt.Sub(now)
			if remaining <= 0 {
				// 已过期：清理陈旧记录，不再下发
				expired++
				if derr := d.store.DeleteBan(r.IP); derr != nil {
					d.logger.Warn("清理过期封禁记录失败", "IP", r.IP, "错误", derr)
				}
				continue
			}
			ttl = remaining
		}

		// 依据 IP 版本选择对应的 nftables set / iptables 规则
		parsed := net.ParseIP(r.IP)
		isV6 := parsed != nil && parsed.To4() == nil
		if berr := d.fwMgr.Ban(firewall.BanRequest{
			IP:     r.IP,
			TTL:    ttl,
			Reason: r.Reason,
			IsIPv6: isV6,
		}); berr != nil {
			d.logger.Warn("恢复封禁下发失败", "IP", r.IP, "错误", berr)
			continue
		}
		restored++
	}

	d.logger.Info("启动自愈完成：已从存储恢复封禁规则",
		"恢复", restored, "清理过期", expired, "总记录", len(records))
}

// runBackupLoop 定时备份 bbolt 数据库到数据目录下的 backup/，
// 按 Keep 保留最近 N 份，超出则清理最旧的。阻塞直到 ctx 取消。
func (d *Daemon) runBackupLoop() {
	interval, _ := config.ParseDuration(d.cfg.Storage.Backup.Interval)
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	keep := d.cfg.Storage.Backup.Keep
	if keep <= 0 {
		keep = 7
	}
	backupDir := filepath.Join(deploy.DataDir(), "backup")
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		d.logger.Error("创建备份目录失败", "目录", backupDir, "错误", err)
		return
	}
	d.logger.Info("自动备份已启用", "间隔", interval.String(), "保留份数", keep, "目录", backupDir)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			d.doBackup(backupDir, keep)
		}
	}
}

// doBackup 执行一次备份并清理超额旧备份。
func (d *Daemon) doBackup(backupDir string, keep int) {
	name := fmt.Sprintf("data-%s.db", time.Now().Format("20060102-150405"))
	dest := filepath.Join(backupDir, name)
	if err := d.store.Backup(dest); err != nil {
		d.logger.Error("数据库备份失败", "错误", err)
		return
	}
	d.logger.Info("数据库备份完成", "文件", dest)
	d.pruneBackups(backupDir, keep)
}

// pruneBackups 仅保留最近 keep 份 data-*.db 备份（时间戳命名，字典序即时间序）。
func (d *Daemon) pruneBackups(backupDir string, keep int) {
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "data-") && strings.HasSuffix(e.Name(), ".db") {
			names = append(names, e.Name())
		}
	}
	if len(names) <= keep {
		return
	}
	sort.Strings(names)
	for _, n := range names[:len(names)-keep] {
		if err := os.Remove(filepath.Join(backupDir, n)); err != nil {
			d.logger.Warn("清理旧备份失败", "文件", n, "错误", err)
		}
	}
}

// loadDynamicWhitelist 从 store 加载运行时白名单并应用到防火墙
func (d *Daemon) loadDynamicWhitelist() {
	if d.store == nil || d.fwMgr == nil {
		return
	}
	records, err := d.store.ListWhitelist()
	if err != nil {
		d.logger.Error("加载运行时白名单失败", "错误", err)
		return
	}
	for _, r := range records {
		d.fwMgr.AddWhitelist(r.IP)
	}
	if len(records) > 0 {
		d.logger.Info("运行时白名单已加载", "条数", len(records))
	}
}

// Reload 热加载配置
func (d *Daemon) Reload() {
	d.logger.Info("收到热加载信号，重新读取配置...")

	newCfg, err := config.Load()
	if err != nil {
		d.logger.Error("配置热加载失败，保持原配置", "错误", err)
		return
	}

	// 原子替换配置
	d.cfg = newCfg
	d.logger.Info("配置热加载成功")

	// 重新应用白名单（配置内置/自定义 + 运行时动态）
	if d.fwMgr != nil {
		allWhitelist := append(newCfg.Whitelist.Builtin, newCfg.Whitelist.Custom...)
		d.fwMgr.SetWhitelist(allWhitelist)
		d.loadDynamicWhitelist()
	}

	// 规则集由 fsnotify 监听自动热重载；阈值/信誉等由各自循环周期重算
}

// ensureDirs 确保必要目录存在
func (d *Daemon) ensureDirs() {
	dirs := []string{
		d.cfg.Storage.DataDir,
		d.cfg.Geo.DataDir,
	}
	if !deploy.IsDocker() {
		dirs = append(dirs, "/var/log/bulwark")
	}
	for _, dir := range dirs {
		if dir == "" {
			dir = deploy.DataDir()
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			d.logger.Warn("创建目录失败", "路径", dir, "错误", err)
		}
	}
}

// notifySystemd 通知 systemd 服务就绪（Type=notify 协议）
func notifySystemd() {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return
	}
	addr := &net.UnixAddr{Name: socket, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.Write([]byte("READY=1"))
}

// initLogger 初始化结构化日志
func initLogger(cfg *config.Config) *slog.Logger {
	var level slog.Level
	switch cfg.Logging.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{Level: level}

	// Docker 模式或配置 stdout 时输出到标准输出
	if cfg.Logging.Stdout || deploy.IsDocker() {
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}

	// 二进制模式输出到文件
	logFile := cfg.Logging.File
	if logFile == "" {
		logFile = "/var/log/bulwark/bulwark.log"
	}
	f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		// 文件打开失败时降级到 stdout
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewTextHandler(f, opts))
}

// min 返回两个整数中的较小值
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
