# 磐盾（Bulwark）架构设计

## 一、设计目标

| 目标 | 实现 |
|------|------|
| 单机自足 | 单静态二进制，内嵌 Web 前端与 ip2region 解析，bbolt 嵌入式存储，零外部运行时依赖 |
| 极致轻量 | 内存 < 50 MiB、二进制 < 25 MiB、镜像 < 40 MiB；inotify 事件驱动而非定时全量扫描 |
| 安全优先 | 面板默认仅本地监听、Basic Auth + CSRF + TOTP、安全响应头、systemd 能力最小化、下载 scheme 校验防 SSRF |
| 零误封兜底 | 白名单前置检查、分级响应（log/throttle/ban）、运行时加白即自动解封、启动自愈恢复 |

## 二、模块划分

```
cmd/bulwark/            CLI 入口（main.go 命令分发 + install.go/geo.go 子命令）
internal/
  deploy/               部署模式自动检测（二进制 / Docker）+ 目录约定
  config/               配置结构体、加载（默认值 < 文件 < 环境变量）、校验、原子读写
  daemon/               守护进程编排：生命周期、信号、热加载、子系统串联、自愈恢复、备份循环
  store/                bbolt 持久化：封禁/信誉/游标/指标/配置/白名单 + 一致性快照备份
  engine/
    watcher.go          inotify 日志监听（轮转检测 + 游标恢复）
    parser.go           多 worker 解析引擎（预编译正则 + 时间解析）
    window.go           滑动窗口聚合（环形桶 + LRU 淘汰 + 定时清理）
    decider.go          决策引擎（阈值 + 分级响应 + 批量评估）
    chain.go            攻击链关联检测
    adaptive.go         自适应阈值（EWMA + Z-score）
  firewall/
    manager.go          防火墙抽象（nftables 批量原子 / iptables 降级 / 白名单 / 段封禁）
    ratelimit.go        限速响应（nftables meter / iptables limit + TTL 清理）
  reputation/           IP 信誉评分（扣分表 + 半衰期衰减 + 4 级分级 + 快照 + LRU）
  rules/                YAML 规则引擎（匹配 + 窗口阈值 + fsnotify 热更新 + 可视化增删改）
  geo/
    xdb.go              自包含 ip2region v2 二进制解析（零外部依赖）
    geo.go              地域引擎（LRU 缓存 + 地域策略 + 自动/手动更新）
  totp/                 TOTP 二次验证（RFC 6238/4226 自包含）
  api/
    server.go           HTTP 服务 + 路由 + go:embed 前端 + 安全头 + 优雅关闭
    handlers.go         RESTful 端点实现
    auth.go             Basic Auth（bcrypt）+ CSRF + 登录限速 + TOTP 集成
    web/                嵌入式前端（index.html / app.js / style.css）
```

## 三、数据流

```
Nginx / Apache 访问日志
      │  ① inotify 事件驱动监听（新增/轮转），按游标读取增量完整行
      ▼
┌──────────────┐  ② 多 worker 预编译正则解析 → 统一事件模型（IP/时间/方法/Host/URI/状态码/UA/Referer）
│   Parser     │     自动识别常见格式（auto），非法记录跳过并计数
└──────┬───────┘
       ▼
┌──────────────┐  ③ 滑动窗口聚合：环形桶按时间分片，LRU 淘汰超限 IP，定时清理过期桶
│   Window     │
└──────┬───────┘
       ▼
┌──────────────┐  ④ 决策：规则命中 + 阈值判断（自适应基线）+ 信誉升级 + 攻击链关联 + 地域策略
│   Decider    │     白名单前置检查 → 分级响应（log / throttle / ban）
└──────┬───────┘
       ▼
┌──────────────┐  ⑤ 执行：nftables 批量原子提交（或 iptables 降级），限速走 meter，段封禁聚合 /24
│   Firewall   │
└──────┬───────┘
       ▼
┌──────────────┐  ⑥ 持久化：bbolt 记录封禁/信誉/游标/指标；TTL 到期自动解封
│    Store     │     启动自愈恢复未过期封禁；定时一致性快照备份
└──────────────┘
```

旁路子系统（不在主数据流上，按需介入）：**规则引擎**（YAML 热更新，喂入 Decider）、**信誉评分**（封禁后扣分、影响升级）、**地域引擎**（ip2region 查询 + 策略）、**Web/API 服务**（只读展示 + 管理写操作）。

## 四、关键子系统

### 4.1 日志监听（Watcher）

基于 inotify 事件驱动，监听配置目录下的访问日志；检测到文件新增/写入即读取游标之后的增量完整行，避免定时全量扫描的开销。感知 rename 轮转（inode 不变可续读）与 copytruncate（大小回退/末行指纹变化时重读去重）。游标持久化于 bbolt，重启后恢复。

### 4.2 解析引擎（Parser）

多 worker 并发解析，预编译正则匹配常见访问日志格式（`auto` 自动识别 Nginx/Apache combined 等）。输出统一事件模型，按日志时区偏移换算 UTC，拒绝未来时间。非法/未知记录跳过并按来源计数，不产生候选。

### 4.3 滑动窗口（Window）

环形桶按时间分片聚合事件，支持 `detection.window`（默认 2h）内的统计；LRU 淘汰超过 `max_ips` 的冷 IP，定时清理过期桶，内存占用可控。

### 4.4 决策引擎（Decider）

- **阈值判断**：规则命中次数在窗口内达到 `threshold` 即触发。
- **自适应阈值**：`adaptive.go` 用 EWMA 跟踪均值/方差，Z-score 检测偏离，动态缩放阈值，适应流量波动。
- **信誉升级**：`applyReputationEscalation` 依据 IP 信誉等级升级处置（如警告级升为封禁）。
- **攻击链关联**：`chain.go` 匹配预定义攻击链模式（有序步骤 + 关联窗口），提升研判准确度。
- **地域策略**：禁止国家直接封禁（默认 30 天），高嫌疑国家信誉扣分。
- **分级响应**：`log`（仅记录）→ `throttle`（限速）→ `ban`（封禁），按严重度与信誉选择。

### 4.5 防火墙（Firewall）

- **后端**：nftables 批量原子提交（默认，`batch_size` + `flush_interval` 聚合下发，减少系统调用）；不可用时自动降级 iptables。
- **白名单前置检查**：`Ban()` 执行前检查白名单（支持 CIDR），命中则跳过（零误封第一道闸）。
- **双栈**：IPv4/IPv6 分别下发；IPv6 用 `net.ParseIP().To4()==nil` 判定。
- **段封禁**：同 /24 段内多个 IP 触发时聚合封禁整段。
- **限速**：`ratelimit.go` 用 nftables meter 按源 IP 动态限速（单规则覆盖），iptables 用 limit 模块降级；TTL 到期清理。

### 4.6 规则引擎（Rules）

YAML 规则集，规则类型 `path` / `user_agent` / `status` / `composite`，匹配条件支持 `paths` / `path_regex` / `user_agents` / `status` / `methods`。每条规则含 `threshold` / `window` / `action` / `ttl` / `severity`。fsnotify 监听规则文件变更（300ms 防抖）自动热重载；支持通过 API/Web 可视化增删改与启停（原子写回，失败则内存不变）。

### 4.7 信誉评分（Reputation）

初始分 100，按攻击行为扣分，半衰期指数衰减恢复；映射 4 级（Trusted → Block）。封禁后扣分，等级影响决策升级。快照持久化于 bbolt，LRU 清理冷条目。

### 4.8 地域引擎（Geo）

`xdb.go` 自包含解析 ip2region v2 二进制格式（Header + VectorIndex + IndexSegment + DataBlock），零外部依赖。每 IP 查询结果 LRU 缓存，避免热路径重查；无 xdb 文件时优雅降级（返回未知，不阻断主流程）。支持从 GitHub 自动拉取最新 xdb（临时文件下载校验 + 原子 rename 热替换 + 清空缓存）与手动刷新；下载仅允许 http/https scheme，防 SSRF。

### 4.9 持久化（Store）

bbolt 嵌入式 KV，桶：`bans` / `reputation` / `cursors` / `metrics` / `config` / `whitelist`。`Backup()` 基于 `tx.WriteTo` 产生一致性在线快照。所有写操作原子提交。

### 4.10 Web / API

`go:embed` 将前端编译进二进制；Go 1.22 方法+路径路由；统一 Basic Auth（bcrypt + 常量时间比较）+ CSRF Token + 登录速率限制；写操作可强制 TOTP（`X-TOTP` 头）。安全响应头（CSP / X-Frame-Options / nosniff 等）+ `ReadHeaderTimeout` 防 Slowloris + 优雅关闭。前端为原生 JS 单页应用，所有动态数据经转义防 XSS。

## 五、生命周期与自愈

1. **启动**：加载配置 → 初始化各子系统 → 启动防火墙批量提交循环 → **`restoreBans()` 从 bbolt 恢复未过期封禁**（按剩余 TTL 下发，`ExpiresAt` 零值=永久，过期记录顺带清理）→ 加载动态白名单 → 写 `READY=1` 通知 systemd（`Type=notify`）。
2. **运行**：inotify 监听 + 解析 + 决策 + 执行；信誉/限速/备份等各自循环周期运行；规则 fsnotify 热重载。
3. **热加载**：`SIGHUP`（`systemctl reload`）或 Web 保存配置触发 `Reload()`——重新加载配置并重新应用白名单（内置/自定义 + 运行时动态）。
4. **备份**：`Storage.Backup.Enabled` 时按 `Interval` 定时快照到数据目录 `backup/`，保留最近 `Keep` 份。
5. **关闭**：捕获 `SIGINT/SIGTERM`，优雅关闭 Web 服务与各 goroutine（`sync.WaitGroup`）。

## 六、部署模式

`deploy.Detect()` 自动识别（`BULWARK_DOCKER=1` / `/.dockerenv` / `/proc/1/cgroup` / `/run/.containerenv`）。

| 目录 | 二进制（systemd） | Docker |
|------|------|------|
| 配置 | `/etc/bulwark` | `/config` |
| 数据 | `/var/lib/bulwark` | `/data` |
| 日志 | `/var/log/bulwark` | stdout |
| 归属地 | `/var/lib/bulwark/geo` | `/data/geo` |

## 七、安全边界

- 白名单 IP 静默跳过，不产生封禁与日志噪音。
- 内置白名单默认含 `127.0.0.1`、`::1`。
- 面板默认仅监听 `127.0.0.1`；外网访问需显式配置并启用认证 + TOTP。
- systemd 加固：`ProtectSystem=strict` + `ReadWritePaths` 白名单 + `CapabilityBoundingSet` 仅保留防火墙与日志读取所需能力。
- xdb 下载仅允许 http/https，临时文件校验后原子替换，防损坏与 SSRF。
- 配置/规则/状态文件权限 `0640`/`0600`，备份目录 `0700`。

## 八、性能与资源预算

| 指标 | 目标 | 现状 |
|------|------|------|
| 二进制体积 | < 25 MiB | 约 8.3 MiB（`-trimpath -ldflags='-s -w'`） |
| 运行内存 | < 50 MiB | 默认上限 80 MiB，systemd `MemoryMax=128M` 兜底 |
| Docker 镜像 | < 40 MiB | Alpine + UPX + 预置 xdb |
| CPU | — | systemd `CPUQuota=20%` 软限制 |

inotify 事件驱动 + 增量游标读取 + 滑动窗口 LRU 淘汰，使资源占用与日志规模解耦；nftables 批量原子提交减少高频封禁时的系统调用开销。
