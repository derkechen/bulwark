<div align="center">

# 🛡️ 磐盾 Bulwark

**高性能单机 Web 应用防护系统（WAF）**

实时日志分析 · 自适应威胁检测 · 自动封禁 · 零误封兜底

[![Version](https://img.shields.io/badge/version-2.0.0-blue.svg)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8.svg?logo=go)](https://go.dev/)
[![CI](https://github.com/derkechen/bulwark/actions/workflows/ci.yml/badge.svg)](https://github.com/derkechen/bulwark/actions/workflows/ci.yml)

[文档](docs/architecture.md) · [配置说明](docs/configuration.md) · [路线图](docs/roadmap.md) · [问题反馈](https://github.com/derkechen/bulwark/issues)

</div>

---

## 🎯 这是什么

磐盾（Bulwark）是一个用 **Go** 编写的单机 Web 应用防护系统。它实时跟踪 Nginx / Apache 访问日志，通过**规则引擎 + IP 信誉评分 + 自适应阈值 + 攻击链关联 + 地域策略**多维研判攻击行为（扫描、注入、爆破、CC），并经 **nftables / iptables** 自动封禁恶意 IP。

单个静态二进制、内嵌 Web 管理面板、bbolt 持久化、零外部运行时依赖——**极致轻量，单机自足**。

**核心理念：只封禁明确攻击特征，误封时一键加白即自动解封（零误封兜底）。**

> 磐盾是原 Bulwark（Bash 版）的 Go 重构，面向需要更低资源占用、Web 可视化管理与更强检测能力的自建站场景。

## ✨ 特性

- 🔍 **多维威胁研判**：YAML 规则引擎（路径 / UA / 状态码 / 方法 / 组合）+ IP 信誉评分（半衰期衰减、4 级分级）+ 攻击链关联检测 + 自适应阈值（EWMA + Z-score 动态基线）
- 🔥 **分级响应**：`log`（仅记录）→ `throttle`（nftables meter 限速）→ `ban`（封禁），按严重度与信誉升级处置，避免一刀切
- 🧱 **防火墙抽象**：nftables 批量原子提交（默认），iptables 自动降级；IPv4/IPv6 双栈；段封禁（/24 聚合）
- 🛡️ **零误封兜底**：内置 + 自定义 + 运行时动态白名单（支持 CIDR）；Web/API 加白单一 IP 时**自动解除其现有封禁**
- 🌐 **IP 归属地**：自包含 ip2region xdb 解析（零外部依赖），每 IP LRU 缓存，地域策略（禁止 / 高嫌疑国家），xdb 自动更新 + 手动刷新
- 💾 **持久化与自愈**：bbolt 存储封禁 / 信誉 / 游标 / 指标 / 白名单；启动时自动恢复未过期封禁（消除重启空窗期）；一致性在线快照自动备份
- 🖥️ **内嵌 Web 面板 + RESTful API**：`go:embed` 前端，仪表盘 / 封禁 / 观察 / 白名单 / 地域 / 规则可视化编辑 / 配置表单化编辑；Basic Auth + CSRF + **TOTP 二次验证** + 安全响应头
- ⚡ **热加载**：规则文件 fsnotify 监听自动重载；配置 `SIGHUP` / Web 保存即热加载，无需重启
- 📦 **极简部署**：单静态二进制（约 8 MiB）/ Docker 镜像（< 40 MiB）；一键安装脚本自动配置 systemd；`Type=notify` + 资源限制 + 能力最小化加固

## 🏗️ 架构

```
Nginx / Apache 访问日志
      │  inotify 事件驱动监听（含轮转检测 + 游标恢复）
      ▼
┌─────────────┐   多 worker 预编译正则解析，统一事件模型
│  Parser     │
└──────┬──────┘
       ▼
┌─────────────┐   环形桶滑动窗口聚合 + LRU 淘汰
│  Window     │
└──────┬──────┘
       ▼
┌─────────────┐   阈值判断 + 自适应基线 + 信誉升级 + 攻击链 + 地域策略
│  Decider    │
└──────┬──────┘
       ▼
┌─────────────┐   nftables 批量原子提交 / iptables 降级；白名单前置检查
│  Firewall   │
└──────┬──────┘
       ▼
┌─────────────┐   bbolt 持久化：封禁/信誉/游标/指标/白名单；启动自愈恢复 + 自动备份
│  Store      │
└─────────────┘
```

旁路子系统：**规则引擎**（YAML 热更新）、**信誉评分**、**地域引擎**（ip2region）、**Web/API 服务**。详见 [docs/architecture.md](docs/architecture.md)。

## 🚀 快速开始

### 方式一：一键安装脚本（推荐，二进制 + systemd）

```bash
curl -fsSL https://raw.githubusercontent.com/derkechen/bulwark/main/install/install.sh | sudo bash
```

脚本检测架构（amd64/arm64）→ 下载最新发布二进制到 `/usr/local/bin` → 执行 `bulwark install`（创建目录、生成配置与预置规则、写入并启用 systemd 服务）。

### 方式二：手动二进制部署

```bash
# 下载对应平台产物（linux/amd64 或 linux/arm64）
sudo install -m 0755 bulwark-linux-amd64 /usr/local/bin/bulwark
sudo bulwark install          # 生成配置/规则 + 配置 systemd + 启动
sudo systemctl status bulwark
```

### 方式三：Docker

镜像由 GitHub Actions 在推送 `v*` tag 时自动构建并推送到 GHCR（多架构 amd64/arm64）：

```bash
docker compose up -d          # 拉取 ghcr.io/derkechen/bulwark:latest 并启动
```

> ⚠️ 首次发布前 `:latest` 尚不存在，需先打 tag 触发流水线：`git tag v2.0.0 && git push origin v2.0.0`。
> 若需在镜像发布前本地构建：`make docker`（产出同名 `ghcr.io/derkechen/bulwark:latest`）后再 `docker compose up -d`。

关键点：`network_mode: host` + `NET_ADMIN`/`NET_RAW`/`DAC_READ_SEARCH` 能力，才能操作宿主防火墙并读取宿主日志。与 Nginx Proxy Manager 协同的编排见 [docker-compose.npm.yaml](docker-compose.npm.yaml)。

安装完成后访问 Web 面板：`http://<服务器IP>:9090`（默认仅监听 `127.0.0.1`，外网访问请改 `BULWARK_WEB_LISTEN` 并启用认证；登录用户名/密码通过 `BULWARK_WEB_USER`/`BULWARK_WEB_PASS` 或配置 `auth_user`/`auth_pass` 设定，未设定则首启生成随机密码并见 `journalctl -u bulwark` / `docker logs`）。

## ⚙️ 配置

配置文件：`/etc/bulwark/config.yaml`（二进制）或 `/config/config.yaml`（Docker）。
优先级：**环境变量（`BULWARK_*`）> 配置文件 > 内置默认值**。

```yaml
server:
  listen: 127.0.0.1:9090      # Web 面板监听地址
  auth_user: admin            # Basic Auth 用户名（密码首次启动自动生成）
detection:
  window: 2h                  # 检测窗口
  adaptive_threshold: true    # 自适应阈值
  reputation: { enabled: true, half_life: 24h, initial_score: 100 }
ban:
  default_ttl: 72h            # 默认封禁时长
  max_ttl: "0"                # 最大封禁时长（0=永久）
  firewall: { backend: auto, chain: INPUT, table: bulwark }
  rate_limit: { enabled: true, rate: 50, burst: 100, ttl: 10m }
rules:
  file: /etc/bulwark/rules.yaml   # 规则文件（fsnotify 热更新）
  auto_reload: true
geo:
  engine: ip2region
  auto_update: { enabled: true, interval: 24h, source: github }
```

常用环境变量：`BULWARK_CONFIG`、`BULWARK_DATA`、`BULWARK_LOGS`、`BULWARK_GEO`、`BULWARK_WEB_LISTEN`、`BULWARK_FIREWALL_CHAIN`、`BULWARK_FIREWALL_BACKEND`、`BULWARK_LOG_LEVEL`、`BULWARK_DOCKER`。

完整配置项见 [docs/configuration.md](docs/configuration.md)。

## 🧰 CLI 命令

```bash
bulwark daemon              # 前台运行守护进程（systemd / Docker 使用）
bulwark install             # 一键安装（生成配置/规则 + systemd + 启动，需 root）
bulwark status              # 查看运行状态（部署模式/目录/服务状态）
bulwark healthcheck         # 健康检查（Docker HEALTHCHECK 用，探活 Web 端口）
bulwark config init [-o 路径]   # 生成默认配置文件
bulwark rules init  [-o 路径]   # 生成预置规则文件
bulwark geo <ip> [ip...]    # 离线查询 IP 归属地
bulwark geo refresh         # 下载并更新 ip2region xdb 数据库
bulwark version             # 显示版本信息
bulwark help                # 显示帮助
```

发送 `SIGHUP`（`systemctl reload bulwark`）可热加载配置。

## 🖥️ Web 面板与 API

内嵌 Web 面板提供：仪表盘统计、封禁列表 / 手动封禁 / 解封、观察列表、白名单管理、地域查询、规则可视化编辑与测试、配置表单化编辑、TOTP 二次验证管理。

RESTful API（`/api/v1/*`）采用 Go 1.22 方法+路径路由，统一 Basic Auth + CSRF 校验，写操作可强制 TOTP。主要端点：

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/stats` `/health` | 仪表盘统计 / 健康诊断 |
| GET/POST/DELETE | `/api/v1/bans[/{ip}]` | 封禁列表 / 手动封禁 / 查询 / 解封 |
| GET | `/api/v1/observation` | 观察列表（可疑未封禁 IP） |
| GET/POST/DELETE | `/api/v1/whitelist` | 白名单查询 / 加白（自动解封）/ 移除 |
| GET | `/api/v1/geo[/{ip}]` | 地域状态 / 归属地查询 |
| POST | `/api/v1/geo/refresh` | 手动刷新 xdb 数据库 |
| GET/POST/DELETE | `/api/v1/rules` | 规则列表 / upsert / 删除 |
| POST | `/api/v1/rules/toggle` `/test` | 规则启停 / 测试 |
| GET/PUT | `/api/v1/config` | 配置读取 / 表单化保存并热加载 |
| GET/POST | `/api/v1/auth/*` | 认证信息 / TOTP 管理 |

## 📈 性能预算

| 指标 | 目标 | 现状 |
|------|------|------|
| 二进制体积 | < 25 MiB | 约 8.3 MiB（`-trimpath -ldflags='-s -w'`） |
| 运行内存 | < 50 MiB | 默认上限 80 MiB，systemd `MemoryMax=128M` 兜底 |
| Docker 镜像 | < 40 MiB | Alpine + UPX 二进制 + 预置 xdb |

## 🧪 开发与构建

```bash
make build          # 编译当前平台二进制到 bin/
make test           # 运行全部单元测试（-race）
make vet            # 以 Linux 为目标静态检查（含平台专用代码）
make release        # 交叉编译 linux/amd64 + linux/arm64 到 dist/
make docker         # 构建本地 Docker 镜像
make help           # 查看全部目标
```

> 说明：`internal/engine` 等包含 Linux 专用 `syscall`，在 Windows/macOS 主机上以 `GOOS=linux go vet` + 交叉编译验证；完整 `go test ./...` 在 Linux / CI 运行。

## 📚 文档

- [架构设计](docs/architecture.md)
- [配置说明](docs/configuration.md)
- [产品路线图](docs/roadmap.md)
- [核心规则](docs/core-rules.md)
- [更新日志](CHANGELOG.md)

## 📄 许可证

[MIT License](LICENSE)
