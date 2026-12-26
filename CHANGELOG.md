# 更新日志

本文件记录 **磐盾（Bulwark）** 的版本变更。

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.0.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

> 磐盾是原 Bash 版的 **Go 重构**。自 2.0.0 起为全新的 Go 单二进制实现，1.x（Bash）历史不再延续。

---

## [Unreleased]

### 计划中

- Phase 6 测试体系：单元测试覆盖率 > 85%、集成测试、性能基准。
- 告警通知渠道（邮件 / Webhook / 企业微信 / 钉钉）。
- Prometheus 指标导出。

---

## [2.0.0] - 2026-12

Go 重构首个版本：从 Bash + gawk + iptables，重写为 Go 单静态二进制 + nftables + 内嵌 Web 面板的磐盾（Bulwark）。

### 新增

**核心引擎**
- inotify 事件驱动日志监听（轮转检测 + 游标恢复），替代定时全量扫描。
- 多 worker 预编译正则解析引擎，统一事件模型。
- 环形桶滑动窗口聚合 + LRU 淘汰 + 定时清理。
- 决策引擎：阈值判断 + 分级响应（`log` / `throttle` / `ban`）+ 批量评估。
- 防火墙抽象：nftables 批量原子提交（默认）+ iptables 自动降级；IPv4/IPv6 双栈；段封禁（/24 聚合）。

**智能防护**
- IP 信誉评分引擎：扣分表 + 半衰期指数衰减 + 4 级分级 + 快照 + LRU 清理。
- 攻击链关联检测：多种预定义链模式 + 有序步骤匹配 + 关联窗口。
- 自适应阈值：EWMA 均值/方差跟踪 + Z-score 偏离检测 + 动态缩放。
- 限速响应：nftables meter 按源 IP 动态限速 + iptables limit 降级 + TTL 到期清理。
- YAML 规则引擎：路径 / UA / 状态码 / 方法 / 组合匹配 + 窗口阈值统计 + fsnotify 热更新（300ms 防抖）。

**地域集成**
- 自包含 ip2region xdb 解析（零外部依赖）+ 每 IP LRU 缓存 + 无 xdb 优雅降级。
- 地域策略：禁止国家直接封禁 + 高嫌疑国家信誉扣分。
- xdb 自动更新（GitHub 拉取 + 临时文件校验 + 原子 rename 热替换 + http/https scheme 校验防 SSRF）+ 手动刷新（`POST /api/v1/geo/refresh`、`bulwark geo refresh`）。

**持久化与自愈**
- bbolt 存储：封禁 / 信誉 / 游标 / 指标 / 配置 / 白名单。
- 启动自愈恢复：从 bbolt 恢复所有未过期封禁到防火墙（按剩余 TTL 下发，过期记录顺带清理），消除重启 / 容器重建 / 防火墙 flush 后的防护空窗期。
- 自动备份：基于 `tx.WriteTo` 的一致性在线快照，定时备份到数据目录 `backup/`，保留最近 N 份并轮转清理。

**Web 面板 + RESTful API**
- `go:embed` 内嵌前端（原生 JS 零依赖，深色主题），SPA 回退 + 安全响应头中间件。
- 认证与安全：Basic Auth（bcrypt + 首次启动生成随机密码 + 常量时间比较）、登录速率限制、CSRF Token、**TOTP 二次验证**（RFC 6238/4226 自包含实现）。
- 端点：仪表盘统计 / 健康诊断 / 封禁管理 / 观察列表 / 白名单管理 / 地域查询与刷新 / 规则可视化编辑与测试 / 配置读取与表单化保存 / TOTP 管理。
- 运行时白名单管理（零误封兜底）：内置 + 配置 + 运行时动态白名单（支持 CIDR）；Web/API 加白单一 IP 时自动解除其现有封禁。
- 配置表单化编辑：`PUT /api/v1/config` 读现有配置 → 合并表单字段 → 校验 → 原子写回 → 热加载。

**部署与易用性**
- 一键安装脚本（`install/install.sh`）：检测架构 → 下载发布二进制 → `bulwark install` 配置 systemd。
- CLI：`daemon` / `install` / `status` / `healthcheck` / `config init` / `rules init` / `geo <ip>` / `geo refresh` / `version` / `help`。
- systemd 单元：`Type=notify` + `MemoryMax` / `CPUQuota` 资源限制 + `ProtectSystem=strict` + 能力最小化（`CAP_NET_ADMIN` / `CAP_NET_RAW` / `CAP_DAC_READ_SEARCH`）。
- Docker：多阶段构建（Go 编译 + UPX → 下载 xdb → Alpine 运行镜像，< 40 MiB）+ `entrypoint.sh` 自动初始化 + `docker-compose.yaml` 与 NPM 协同编排。
- Makefile：build / test / vet / fmt / tidy / coverage / bench / compress / release / docker / docker-multi / clean。
- GitHub Actions CI（构建 + vet + 测试）。

### 变更

- **实现语言**：Bash + gawk → **Go 1.26**（单静态二进制，`CGO_ENABLED=0`，约 8.3 MiB）。
- **配置格式**：`/etc/bulwark/config.yaml`（YAML，Docker 为 `/config/config.yaml`）；支持 `BULWARK_*` 环境变量覆盖。
- **防火墙后端**：iptables-only → **nftables 优先 + iptables 降级**；默认链 `INPUT`（Docker 场景推荐 `DOCKER-USER`）。
- **IP 归属地**：ip-api.com 在线接口（curl + jq）→ **本地 ip2region xdb**（离线、零外部依赖、无第三方限流）。
- **状态存储**：TSV 文本文件 → **bbolt 嵌入式数据库**。
- **检测模型**：固定 11 维度 → **YAML 规则引擎 + 信誉 + 自适应阈值 + 攻击链 + 地域策略** 多维研判。
- **运行方式**：cron 每分钟扫描 → **常驻守护进程 + inotify 事件驱动**。
- **管理界面**：纯 CLI → **CLI + 内嵌 Web 面板 + RESTful API**。


---

## 规划

见 [docs/roadmap.md](docs/roadmap.md)。
