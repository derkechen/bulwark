# 磐盾（Bulwark）开发进度

> 本文档记录开发进度，每次迭代更新。

---

## 历史状态：Phase 5 — 部署与易用性（✅ 完成）

**开始日期**：2026-12-26
**当前进度**：Phase 1-5 已完成并编译通过（Linux/amd64），go vet 零问题

**Phase 5 交付物**（2026-12-27）：
- `Makefile`：build/test/vet/fmt/coverage/bench/compress/release/docker/docker-multi/clean
- `install/install.sh`：curl 一键安装脚本（检测架构→下载发布二进制→执行 `bulwark install`）
- `Dockerfile`：多阶段构建（golang:1.26-alpine + UPX → ip2region.xdb 下载 → alpine 运行镜像）
- `docker/entrypoint.sh`：目录初始化 + 预置 xdb/config/rules + 防火墙后端检测 + exec daemon
- `docker-compose.yaml`：host 网络 + NET_ADMIN/NET_RAW + DOCKER-USER 链 + 健康检查
- `docker-compose.npm.yaml`：与 Nginx Proxy Manager 协同（共享访问日志目录）
- `deploy/systemd/bulwark.service`：Type=notify + 资源限制 + 安全加固
- `.github/workflows/ci.yml`：test/build/release/docker 四 job（多架构交叉编译 + GHCR 推送）
- `cmd/bulwark/install.go`：实现 install/status/healthcheck + config init/rules init 子命令（systemd 单元写入、默认配置与预置规则生成、Web 端口探活）
- 编译验证：VET_EXIT=0，BUILD_EXIT=0

---

## 历史状态：Phase 4 — Web 面板 + RESTful API（✅ 完成，含 TOTP 二次验证 + 规则可视化编辑）

**开始日期**：2026-12-26
**目标完成**：4 周
**当前进度**：Phase 1-4 已完成并编译通过（Linux/amd64），产物 12.05 MiB（预算 < 25 MiB），reputation 单元测试实际运行通过

**编译验证结果**（2026-12-26）：
- Go 版本：go1.27.5
- GOPROXY：https://goproxy.cn（国内镜像）
- 交叉编译：GOOS=linux GOARCH=amd64 CGO_ENABLED=0
- 产物：`bin/bulwark`，5.86 MiB（预算 < 25 MiB，UPX 后更小）
- go vet：✅ 通过（含 Phase 2 全部新增包）
- **reputation 单元测试：✅ 实际运行 11/11 通过**（纯 Go 逻辑，Windows 原生可执行）
- 测试捕获并修复的真实 bug：
  - `ShouldBlock` 比较方向反了（`<=` 应为 `>=`，因等级枚举 Trusted=0→Block=3）
- Phase 1 修复的编译错误：
  1. `firewall/manager.go` 多余右括号
  2. `engine/window.go` 缺失 `strings` 导入
  3. `daemon/daemon.go` `runtime.SetGCPercent` → `debug.SetGCPercent`

---

## Phase 1：核心引擎

| 模块 | 状态 | 文件 | 说明 |
|------|------|------|------|
| 项目骨架 | ✅ 完成 | `go.mod`, `cmd/bulwark/main.go` | Go module + CLI 入口 + 命令分发 |
| 部署模式检测 | ✅ 完成 | `internal/deploy/mode.go` | 自动检测二进制/Docker，路径适配 |
| 配置管理 | ✅ 完成 | `internal/config/config.go` | 全量配置结构体 + YAML 加载 + 环境变量覆盖 + 默认值 |
| 守护进程框架 | ✅ 完成 | `internal/daemon/daemon.go` | 生命周期管理 + 信号处理 + 热加载 + systemd notify |
| bbolt 持久化 | ✅ 完成 | `internal/store/store.go` | 封禁/信誉/游标/指标 CRUD + 桶初始化 |
| inotify 日志监听 | ✅ 完成 | `internal/engine/watcher.go` | 事件驱动文件监听 + 轮转检测 + 游标持久化 |
| 日志解析引擎 | ✅ 完成 | `internal/engine/parser.go` | 多 worker 并行 + 预编译正则 + 6 种格式 |
| 滑动窗口聚合 | ✅ 完成 | `internal/engine/window.go` | 内存环形桶 + O(1) 写入/查询 + LRU 淘汰 |
| 决策引擎 | ✅ 完成 | `internal/engine/decider.go` | 阈值判断 + 分级响应 + 批量评估 |
| nftables 执行器 | ✅ 完成 | `internal/firewall/manager.go` | 批量原子提交 + set 管理 + 自愈 |
| iptables 兼容层 | ✅ 完成 | `internal/firewall/manager.go` | 降级方案（同一文件内实现） |
| 防火墙管理器 | ✅ 完成 | `internal/firewall/manager.go` | 后端自动选择 + 白名单检查 + Cleanup |

---

## Phase 2：智能防护（✅ 核心完成）

| 模块 | 状态 | 文件 | 说明 |
|------|------|------|------|
| IP 信誉评分引擎 | ✅ 完成 | `internal/reputation/scorer.go` | 扣分 + 半衰期衰减恢复 + 4 级分级 + 封禁判定 |
| 攻击链关联检测 | ✅ 完成 | `internal/engine/chain.go` | 5 种链模式 + 有序步骤匹配 + 关联窗口 + 事件分类 |
| 自适应阈值 | ✅ 完成 | `internal/engine/adaptive.go` | EWMA 基线 + Z-score 偏离 + 动态缩放因子 |
| 组件接入 daemon | ✅ 完成 | `internal/daemon/daemon.go` | 信誉/攻击链/自适应注入决策引擎 + 事件消费喂入 |
| 决策引擎升级 | ✅ 完成 | `internal/engine/decider.go` | 信誉升级封禁级别 + 封禁后扣分 |
| 行为分析规则 | ✅ 完成 | `internal/engine/chain.go` | 已含侦察/探测/暴力/利用/协议违规分类 |
| 分级响应 | ✅ 完成 | `internal/engine/decider.go` + `internal/firewall/ratelimit.go` | 1-5 级；警告级走限速（nftables meter / iptables limit） |
| 规则热更新 | ✅ 完成 | `internal/rules/rules.go` | fsnotify 监听 + 防抖重载 + 路径/UA/状态码/组合规则 + 阈值统计 |

---

## Phase 3：ip2region 集成（✅ 核心完成）

| 模块 | 状态 | 文件 | 说明 |
|------|------|------|------|
| xdb 查询引擎 | ✅ 完成 | `internal/geo/xdb.go` | 自包含实现 ip2region v2 格式（零依赖）+ 向量索引二分查找 + IPv4 |
| 每 IP 缓存 | ✅ 完成 | `internal/geo/geo.go` | LRU 缓存（默认 65536）避免热路径重复查询 |
| 地域策略 | ✅ 完成 | `internal/geo/geo.go` + `decider.go` | 禁止国家直接封禁 + 高嫌疑国家信誉扣分 |
| 定时更新器 | ✅ 完成 | `internal/geo/geo.go` | GitHub 拉取最新 xdb + 临时文件原子替换 + 热替换查询器 + scheme 校验 |
| 接入 daemon | ✅ 完成 | `internal/daemon/daemon.go` | 按配置初始化 + 注入决策引擎 + 自动更新 goroutine + 优雅降级 |

---

## Phase 4：Web 面板（✅ 核心完成）

| 模块 | 状态 | 文件 | 说明 |
|------|------|------|------|
| RESTful API 服务 | ✅ 完成 | `internal/api/server.go` | 内嵌 net/http + Go 1.22 方法路由 + 优雅关闭 + 超时防护 |
| 认证与安全 | ✅ 完成 | `internal/api/auth.go` | Basic Auth(bcrypt) + 常量时间比较 + 登录限速 5/分 + CSRF Token + 安全头 |
| API 端点 | ✅ 完成 | `internal/api/handlers.go` | 仪表盘/健康/封禁 CRUD/观察列表/白名单/地域/规则/配置 |
| 嵌入式前端 | ✅ 完成 | `internal/api/web/*` | go:embed 静态页 + 原生 JS 单页应用 + 深色主题（零构建链） |
| 仪表盘 | ✅ 完成 | `web/app.js` | 概览卡片 + 攻击类型分布 + 运行信息 + 10s 自刷新 |
| 封禁管理 | ✅ 完成 | `web/app.js` | 列表/搜索/解封/手动封禁 |
| 观察列表 | ✅ 完成 | `web/app.js` | 可疑 IP 按信誉排序 + 一键封禁 |
| 白名单管理 | ✅ 完成 | `web/app.js` + `internal/api/handlers.go` + `store` | 运行时增删白名单（IP/CIDR）+ 持久化 + 加白自动解封（零误封兜底） |
| 规则管理 | ✅ 完成 | `web/app.js` + `internal/rules/rules.go` | 列表/测试 + 可视化编辑（新建/编辑/启停/删除，原子写回 YAML 触发热更新） |
| 地域/配置/诊断 | ✅ 完成 | `web/app.js` | IP 归属地查询 + 配置展示 + 健康诊断 |
| 接入 daemon | ✅ 完成 | `internal/daemon/daemon.go` | 组件 13：注入全子系统 + 启动 goroutine + 降级容错 |
| TOTP 二次验证 | ✅ 完成 | `internal/totp/totp.go` + `internal/api/auth.go` | RFC 6238 自包含实现（零依赖）+ 写操作强制校验 + 设置/确认/禁用三态 + RFC 4226 官方向量测试通过 |

> 实现说明：前端采用原生 JS 单页应用直接嵌入（而非设计中的 Vue 3 构建产物），以契合“单机自足/极致轻量/零构建链”原则，避免 npm 工具链；后续可无缝替换为 Vue 构建产物。

---

## Phase 5：部署与易用性（✅ 完成）

| 模块 | 状态 | 文件 | 说明 |
|------|------|------|------|
| 一键安装脚本 | ✅ 完成 | `install/install.sh` + `cmd/bulwark/install.go` | curl 下载二进制 + `bulwark install` 写 systemd/生成配置/启动 |
| Dockerfile | ✅ 完成 | `Dockerfile` | 多阶段构建 + UPX + 预置 ip2region.xdb |
| docker-compose | ✅ 完成 | `docker-compose.yaml` / `docker-compose.npm.yaml` | host 网络 + NET_ADMIN + NPM 协同 |
| entrypoint | ✅ 完成 | `docker/entrypoint.sh` | 目录初始化 + 预置 config/rules + 防火墙检测 |
| systemd 服务 | ✅ 完成 | `deploy/systemd/bulwark.service` | Type=notify + 资源限制 + 安全加固 |
| CI/CD | ✅ 完成 | `.github/workflows/ci.yml` | test/build/release/docker 四 job + GHCR 推送 |
| CLI 工具 | ✅ 完成 | `cmd/bulwark/` | daemon/install/status/healthcheck/config init/rules init |
| 启动自愈恢复 | ✅ 完成 | `internal/daemon/daemon.go` | 从 bbolt 恢复未过期封禁，消除重启防护空窗期 |
| 自动备份 | ✅ 完成 | `internal/store/store.go` + `daemon.go` | bbolt 一致性快照 + 定时备份 + 保留 N 份轮转 |

---

## Phase 6：测试与发布（待开始）

| 模块 | 状态 | 说明 |
|------|------|------|
| 单元测试 | ⬜ 待开发 | 覆盖率 > 85% |
| 集成测试 | ⬜ 待开发 | 完整流程验证 |
| 性能基准 | ⬜ 待开发 | 对比预算指标 |

---

## 开发日志

### 2026-12-26

- ✅ 初始化项目骨架：`go.mod`、`cmd/bulwark/main.go`
- ✅ 实现部署模式自动检测：`internal/deploy/mode.go`
- ✅ 实现配置管理（全量结构体 + 加载 + 环境变量覆盖）：`internal/config/config.go`
- ✅ 实现守护进程框架（生命周期 + 信号 + 热加载 + systemd notify）：`internal/daemon/daemon.go`
- ✅ 实现 bbolt 持久化层（封禁/信誉/游标/指标 CRUD）：`internal/store/store.go`
- ✅ 实现 inotify 日志监听器（事件驱动 + 轮转检测 + 游标恢复）：`internal/engine/watcher.go`
- ✅ 实现日志解析引擎（多 worker + 预编译正则 + 时间解析）：`internal/engine/parser.go`
- ✅ 实现滑动窗口聚合器（环形桶 + LRU 淘汰 + 定时清理）：`internal/engine/window.go`
- ✅ 实现决策引擎（阈值判断 + 分级响应 + 批量评估）：`internal/engine/decider.go`
- ✅ 实现防火墙管理器（nftables 批量原子 + iptables 降级 + 白名单）：`internal/firewall/manager.go`
- ✅ 创建 Makefile（构建/测试/Docker）
- ✅ daemon 子系统串联完成（Watcher→Parser→Window→Decider→Firewall 全链路贯通）
- ✅ **编译验证通过**：`go mod tidy` + 交叉编译 Linux/amd64 成功，产物 5.86 MiB
- ✅ `go vet ./...` 零问题
- ✅ 编写解析引擎单元测试 `internal/engine/parser_test.go`（10 个测试 + 1 基准，GOOS=linux 编译通过）
- ⚠️ 测试无法在 Windows 主机运行（engine 包含 Linux 专用 syscall.Stat_t），需 Linux 环境执行 `go test ./...`
- 📋 下一步：在 Linux 环境运行测试，补充 window/store 测试，然后进入 Phase 2

### 2026-12-26（Phase 2 智能防护）

- ✅ 实现 IP 信誉评分引擎：`internal/reputation/scorer.go`（扣分表 + 半衰期指数衰减 + 4 级分级 + 快照 + LRU 清理 + 并发安全）
- ✅ 实现攻击链关联检测：`internal/engine/chain.go`（5 种预定义链模式 + 有序步骤匹配 + 关联窗口 trim + 事件分类 ClassifyEvent + 不区分大小写关键字匹配）
- ✅ 实现自适应阈值：`internal/engine/adaptive.go`（EWMA 均值/方差跟踪 + Z-score 偏离检测 + 动态缩放因子 + 定时重算）
- ✅ 三组件接入 daemon：`internal/daemon/daemon.go`（按配置启用 + setter 注入决策引擎 + 事件消费路径喂入攻击链/信誉扣分 + 速率采样 currentRate）
- ✅ 决策引擎升级：`internal/engine/decider.go`（effectiveThreshold 支持自适应 + applyReputationEscalation 信誉升级封禁 + 封禁后扣分）
- ✅ 导出 `IsEvilPathExported` 供 daemon 信誉扣分复用
- ✅ **reputation 单元测试实际运行通过 11/11**：`internal/reputation/scorer_test.go`（初始分/扣分/等级映射/衰减恢复/封禁判定/触底/快照/禁用/清理/并发）
- ✅ **测试捕获真实 bug 并修复**：`ShouldBlock` 比较方向反了（等级枚举 Trusted=0→Block=3，应为 `>=` 而非 `<=`）
- ✅ 全量 `go vet ./...` 零问题，交叉编译 Linux/amd64 成功
- 📋 下一步：补充限速响应（分级响应补全）、规则热更新，然后进入 Phase 3（ip2region 集成）

### 2026-12-26（Phase 2 补全：限速响应 + 规则热更新）

- ✅ 实现限速响应：`internal/firewall/ratelimit.go`（nftables meter 按源 IP 动态限速单规则覆盖 + iptables limit 规则对降级 + 白名单前置检查 + TTL 到期清理循环）
- ✅ 限速配置：`internal/config/config.go` 新增 `RateLimitCfg`（rate/burst/ttl/trigger_level）+ 默认值
- ✅ 决策引擎接入限速：`internal/engine/decider.go`（警告级 Level≤trigger 走 `executeThrottle` 而非封禁 + 轻微信誉扣分）
- ✅ 实现规则热更新引擎：`internal/rules/rules.go`（YAML 规则集 + 路径/UA/状态码/方法/组合匹配 + 窗口阈值统计 + fsnotify 监听目录 + 300ms 防抖重载）
- ✅ 规则引擎接入 daemon：`internal/daemon/daemon.go`（初始化 + AutoReload 热更新监听 + 事件消费路径 `evaluateRules` 执行 ban/throttle/log 动作 + 信誉扣分）
- ✅ **修复 2 个真实 bug**：
  1. `rules.parseDuration` 用 `fmt.Sscanf("72h","%d")` 会把 "72h" 误解析为 72 秒 → 改用 `strconv.Atoi`（仅纯数字才走秒分支）
  2. `daemon.evaluateRules` 中 `event.Status`（uint16）与 `rules.Event.Status`（int）类型不匹配 → 显式转换 `int(event.Status)`
- ✅ 全量验证：交叉编译 Linux/amd64 成功、`go vet ./...` 零问题、reputation 测试 11/11 仍通过
- 📋 下一步：进入 Phase 3（ip2region xdb 查询引擎 + 地域策略）

### 2026-12-26（Phase 3：ip2region 地域集成）

- ✅ 实现 xdb 查询引擎：`internal/geo/xdb.go`（自包含解析 ip2region v2 二进制格式，零外部依赖；Header+VectorIndex(512KiB)+IndexSegment(14B)+DataBlock 布局；向量索引定位 + 索引段二分查找；归属地字符串解析）
- ✅ 实现地域引擎：`internal/geo/geo.go`（每 IP LRU 缓存避免热路径重查 + 地域策略评估 + 无 xdb 优雅降级）
- ✅ 实现 xdb 自动更新：`internal/geo/geo.go`（定时 GitHub 拉取 + 临时文件下载校验 + 原子 rename 替换 + 热替换查询器 + 清空缓存 + http/https scheme 校验防 SSRF）
- ✅ 地域策略接入决策引擎：`internal/engine/decider.go`（`judgeGeo` 禁止国家直接 30 天封禁 + 高嫌疑国家信誉扣分；地域策略优先于阈值判断）
- ✅ 接入 daemon：`internal/daemon/daemon.go`（组件 12：按 Geo.Engine 初始化 + DataDir 回退 deploy.GeoDir() + 注入决策引擎 + 自动更新 goroutine + toSet/defaultXdbURL 辅助）
- ✅ **修复真实编译错误**：`xdb.go` 中 `dataPtr`(uint32) + `dataLen`(uint16) 类型不匹配 → 统一转 int 后切片
- ✅ 全量验证：交叉编译 Linux/amd64 成功、`go vet ./...` 零问题、reputation 测试仍通过
- ⚠️ xdb 查询需真实 ip2region.xdb 数据文件才能运行验证（首次启动自动下载或手动放置）；当前为编译验证
- 📋 下一步：进入 Phase 4（Web 面板 + RESTful API），或补充 geo 单元测试（构造小型 xdb 样本）

### 2026-12-26（Phase 4：Web 面板 + RESTful API）

- ✅ store 补充查询方法：`internal/store/store.go`（ListReputation/DeleteReputation/AllMetrics/PutConfigItem/GetConfigItem）
- ✅ 实现 API 服务框架：`internal/api/server.go`（Deps 依赖注入避免循环依赖 + Go 1.22 方法路由 + go:embed 静态前端 + SPA 回退 + 安全响应头中间件 + 优雅关闭 + ReadHeaderTimeout 防 Slowloris）
- ✅ 实现认证与安全：`internal/api/auth.go`（bcrypt 密码哈希 + 首次启动生成随机密码 + 常量时间比较防时序攻击 + 登录速率限制 5/分/IP + CSRF Token 写操作校验 + clientIP 提取）
- ✅ 实现 API 端点：`internal/api/handlers.go`（仪表盘统计 + 攻击类型分布归类 + 健康诊断 + 封禁列表/手动封禁/查询/解封 + 观察列表 + 白名单 + 地域查询/状态 + 规则列表/测试 + 脱敏配置）
- ✅ 实现嵌入式前端：`internal/api/web/`（index.html 七页导航 + style.css 深青蓝 #1a5276 深色主题 + app.js 原生 JS 零依赖，所有动态数据经 esc() 转义防 XSS）
- ✅ 接入 daemon：`internal/daemon/daemon.go`（组件 13：按 Server.Listen 初始化 + 注入 store/config/firewall/window/parser/reputation/geo/rules/decider + 启动 goroutine + 初始化失败降级）
- ✅ 新增依赖：`golang.org/x/crypto v0.62.0`（bcrypt），x/sys 升级至 v0.51.0
- ✅ 全量验证：`go mod tidy` 成功、交叉编译 Linux/amd64 成功（产物 **12.05 MiB**，预算 < 25 MiB）、`go vet ./...` 零问题、reputation 测试仍通过
- ⚠️ api 包测试无法在 Windows 运行（传递依赖 engine 的 Linux 专用 syscall.Stat_t），已由 GOOS=linux go vet 验证编译正确性
- 📋 下一步：进入 Phase 5（一键安装脚本 + Dockerfile + docker-compose + CI/CD），或补充规则可视化编辑、TOTP 二次验证

### 2026-12-27（Phase 4 补全：TOTP 二次验证 + 规则可视化编辑）

- ✅ 实现 TOTP 引擎：`internal/totp/totp.go`（RFC 6238/4226 自包含，HMAC-SHA1 动态截断 + 30s 步长 + 6 位口令 + ±1 步漂移容错 + base32 容错解码 + otpauth:// 配置 URI，零外部依赖；抽为独立纯 Go 包以便 Windows 原生测试）
- ✅ TOTP 测试：`internal/totp/totp_test.go`（RFC 4226 附录 D 官方 10 组向量 + 自一致性 + 无效密钥 + 唯一性 + URI 格式，Windows 原生运行全通过）
- ✅ 认证集成 TOTP：`internal/api/auth.go`（写操作强制校验 X-TOTP，TOTP 管理端点豁免；SetupTOTP/ConfirmTOTP/DisableTOTP 三态流程，密钥持久化于 store，sync.RWMutex 保护并发）
- ✅ 规则持久化变更：`internal/rules/rules.go`（UpsertRule/DeleteRule/SetRuleEnabled + cloneRuleSetLocked 副本改写 + writeRuleSetLocked 原子写回[临时文件+rename] + normalizeRule 抽取复用 + 类型/动作校验；写文件失败则内存不变保证一致性）
- ✅ API 端点：`internal/api/handlers.go`（TOTP status/setup/confirm/disable + 规则 upsert/delete/toggle；auth/info 返回 totp_enabled；规则列表返回 editable 标志）
- ✅ 路由注册：`internal/api/server.go`（POST/DELETE /api/v1/rules + POST /api/v1/rules/toggle + GET/POST /api/v1/auth/totp/*）
- ✅ 前端：`internal/api/web/`（顶栏动态口令输入框 + 规则编辑器表单[12 字段网格布局/按名称 upsert] + 规则表操作列[编辑/启停/删除，索引传参防注入] + 配置页 TOTP 设置面板；api() 写操作自动携带 X-TOTP + 403 TOTP 错误提示）
- ✅ 全量验证：TOTP 测试通过（RFC 4226 官方向量）、reputation 测试通过、交叉编译 Linux/amd64 成功（`-trimpath -ldflags='-s -w'` 后 **8.31 MiB**，预算 < 25 MiB）、`go vet ./...` 零问题
- 📋 下一步：进入 Phase 5（一键安装脚本 + Dockerfile + docker-compose + CI/CD）

### 2026-12-27（Phase 5：部署与易用性 + 功能补全）

- ✅ 部署交付物：`Makefile`、`install/install.sh`、`Dockerfile`（多阶段 + UPX + 预置 xdb）、`docker/entrypoint.sh`、`docker-compose.yaml`、`docker-compose.npm.yaml`、`deploy/systemd/bulwark.service`、`.github/workflows/ci.yml`
- ✅ CLI 实现：`cmd/bulwark/install.go`（install 写 systemd 单元 + 生成配置/规则 + 启用服务；status/healthcheck 探活 Web 端口；config init/rules init 子命令）；`config init` 自动将 `rules.file` 指向配置目录使预置规则生效
- ✅ **功能补全：启动自愈恢复**（`daemon.restoreBans`）——启动时从 bbolt `ListBans()` 恢复所有未过期封禁到防火墙，按剩余 TTL 下发（`ExpiresAt` 零值=永久），已过期记录顺带清理；消除重启/容器重建/防火墙 flush 后的防护空窗期（对应设计风险表缓解项）
- ✅ **功能补全：自动备份**（`store.Backup` + `daemon.runBackupLoop/doBackup/pruneBackups`）——基于 bbolt `tx.WriteTo` 的一致性在线快照，按 `Storage.Backup.Interval` 定时备份到数据目录 `backup/`，时间戳命名，保留最近 `Keep` 份并轮转清理
- ✅ 全量验证：交叉编译 Linux/amd64 BUILD_EXIT=0、`go vet ./internal/... ./cmd/...` VET_EXIT=0
- 📋 下一步：进入 Phase 6（单元测试覆盖率 > 85% + 集成测试 + 性能基准），或继续补全其他功能

### 2026-12-27（功能补全：运行时白名单管理 + 配置热加载修复）

- ✅ **运行时白名单管理**（零误封兜底）——新增白名单专页，管理员可在误封时即时加白/移除，无需改配置重启：
  - 存储层：`internal/store/store.go` 新增 `bucketWhitelist` + `WhitelistRecord` + `PutWhitelist/DeleteWhitelist/ListWhitelist`
  - 防火墙：`internal/firewall/manager.go` 新增 `AddWhitelist/RemoveWhitelist`（wlMu 读写锁保护单条增删）
  - daemon：`Start()` 启动时 `loadDynamicWhitelist()` 从 store 回灼持久化白名单到防火墙
  - API：`GET/POST/DELETE /api/v1/whitelist`（list 区分 builtin/custom/dynamic 来源；add 校验 IP/CIDR + 持久化 + 实时下发，单一 IP 加白时自动 Unban 解除现有封禁；delete 用查询参支持 CIDR 斜杠）
  - 前端：`web/index.html` 新增“✅ 白名单”导航与专页；`web/app.js` 新增 loadWhitelist/addWhitelist/__removeWl + 路由注册 + 事件绑定（写操作自动携带 X-TOTP）
- ✅ **配置热加载修复**：`daemon.Reload()` 原为半成品（TODO 未回灼子系统），现改为重新应用白名单（配置内置/自定义 + 运行时动态）；规则集由 fsnotify 自动热重载
- ✅ 全量验证：交叉编译 Linux/amd64 BUILD_EXIT=0、`go vet ./internal/... ./cmd/...` VET_EXIT=0
- 📋 下一步：可选——Web 配置项表单化编辑、归属地手动刷新、CLI geo 命令；或进入 Phase 6 测试体系

### 2026-12-27（功能补全：Web 配置表单化编辑 + 归属地手动刷新 + CLI geo 命令）

- ✅ **Web 配置项表单化编辑**（配置页从只读升级为可写）：
  - config 包：`internal/config/config.go` 新增 `Path()`（与 Load 一致的路径解析）、`ReadFile()`（默认值+文件合并，不含环境变量/部署调整，用于编辑回写）、`WriteAtomic()`（临时文件+rename 原子写回）
  - API：`GET /api/v1/config` 额外返回扁平 snake_case 的 `edit` 对象（供表单读写，与 PUT 请求体一致）+ `logging`；新增 `PUT /api/v1/config`（读现有配置→合并表单字段→校验→原子写回→热加载回调），`configEdit` 用指针字段区分“未提供”与零值，`validateConfigEdit` 校验监听地址/时长/日志级别/限速/内存上限
  - 依赖注入：`api.Deps` 新增 `ConfigPath` + `OnConfigReload`，daemon 注入 `config.Path()` 与 `d.Reload`（保存后热加载，敏感项 auth_pass 不开放表单编辑）
  - 前端：`web/index.html` 配置页新增“⚙️ 常用配置编辑”表单（13 输入项 + 5 开关）；`web/style.css` 新增 form-grid/check-grid；`web/app.js` loadConfig 回填表单 + saveConfig 提交（写操作自动携带 X-TOTP）
- ✅ **归属地手动刷新**：`internal/geo/geo.go` 导出 `DefaultXdbURL` 常量 + Engine 新增 `updateURL` 字段/Config.UpdateURL + `Refresh(ctx, url)` 方法（url 空则回退配置源→官方默认，复用 downloadAndReload 原子热替换）；daemon 移除重复的 defaultXdbURL 常量、统一解析 updateURL 传入引擎；新增 `POST /api/v1/geo/refresh`（60s 超时）+ 地域页“立即更新数据库”按钮
- ✅ **CLI geo 命令**：`cmd/bulwark/geo.go` 新增 `runGeoCmd`——`bulwark geo <ip>...` 离线查询归属地（复用 internal/geo，过滤 xdb 空占位 "0"），`bulwark geo refresh` 下载更新 xdb（自动建目录）；main.go 新增 geo 分发 + printUsage 说明
- ✅ 全量验证：交叉编译 Linux/amd64 BUILD_EXIT=0、`go vet ./internal/... ./cmd/...` VET_EXIT=0
- 📋 下一步：进入 Phase 6（单元测试覆盖率 > 85% + 集成测试 + 性能基准），或继续补全其他功能

### 2026-12-27（修复：补齐实际缺失的 CI/CD 与发布链路）

- ⚠️ **背景**：本文件此前将 `.github/workflows/ci.yml` 标记为“✅ 完成”，但该文件（及整个 `.github` 目录）实际从未存在，导致 Docker 镜像从未推送、GitHub Release 从未发布——`docker-compose`（引用 `ghcr.io/derkechen/bulwark:latest`）与 `install.sh`（下载 Release 二进制）均无法工作。
- ✅ **新建 CI/CD**：`.github/workflows/ci.yml`（四 job）——`test`（ubuntu 上 `go vet` + `go test -race`，因 engine 含 Linux 专用 syscall）、`build`（交叉编译 linux/amd64 + linux/arm64 并上传产物）、`release`（仅 `v*` tag 触发，创建 GitHub Release，产物名 `bulwark-linux-<arch>` 与 install.sh 约定一致 + checksums）、`docker`（buildx 多架构推送 GHCR：tag → `:x.y.z`/`:x.y`/`:latest`，main → `:main`/`:sha`）。
- ✅ **修复 `install/install.sh`**：`FALLBACK_VERSION` v1.0.0 → v2.0.0（与 VERSION 一致）；安装 URL 由未搭建的 `get.bulwark.dev` 改为 `raw.githubusercontent.com`；版本解析去掉 GNU grep `-oP`/`\K` 依赖改用可移植 `sed -E`（兼容 busybox）。
- ✅ **修复 `Makefile`**：`docker` 目标额外打 `$(IMAGE)` GHCR 名（本地构建产物与 compose 引用一致）；`docker-multi` 补上 `--push`（原先无 `--push`/`--load`，多平台构建产物被直接丢弃）。
- ✅ **新增 `.dockerignore`**：排除 `.git`/`bin`/`dist`/`docs`/`tests`/运行时数据等，精简 `COPY . .` 构建上下文。
- ✅ **更新文档**：README 与 docs/index.html 的安装 URL 同步；README Docker 章节说明镜像由 CI 发布及首次需打 tag。
- 📋 下一步：推送后创建首个 tag（`git tag v2.0.0 && git push origin v2.0.0`）触发首次 Release + `:latest` 镜像发布；确认 GHCR Packages 权限已开启。
