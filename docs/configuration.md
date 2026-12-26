# 磐盾（Bulwark）配置说明

## 配置文件与优先级

| 部署模式 | 配置文件路径 |
|------|------|
| 二进制（systemd） | `/etc/bulwark/config.yaml` |
| Docker | `/config/config.yaml` |

**优先级：环境变量（`BULWARK_*`）> 配置文件 > 内置默认值。**

生成默认配置：

```bash
bulwark config init                 # 写入部署默认路径
bulwark config init --output /path/to/config.yaml
bulwark rules init                  # 生成预置规则文件
```

配置支持热加载：`systemctl reload bulwark`（`SIGHUP`）或在 Web 面板"配置"页表单化保存（`PUT /api/v1/config`，自动原子写回并热加载）。规则文件由 fsnotify 监听，保存即热更新。

## 环境变量

| 变量 | 覆盖项 | 说明 |
|------|------|------|
| `BULWARK_CONFIG` | 配置文件路径 | 优先于部署默认路径 |
| `BULWARK_DOCKER` | 部署模式 | `=1` 强制 Docker 模式 |
| `BULWARK_DATA` | `storage.data_dir` | 数据目录（bbolt + 备份） |
| `BULWARK_LOGS` | `log.directories` | 被监控的日志目录 |
| `BULWARK_GEO` | `geo.data_dir` | ip2region xdb 目录 |
| `BULWARK_WEB_LISTEN` | `server.listen` | Web 面板监听地址 |
| `BULWARK_WEB_USER` | `server.auth_user` | Web 面板登录用户名 |
| `BULWARK_WEB_PASS` | `server.auth_pass` | Web 面板登录密码（至少 8 位） |
| `BULWARK_FIREWALL_CHAIN` | `ban.firewall.chain` | 防火墙链 |
| `BULWARK_FIREWALL_BACKEND` | `ban.firewall.backend` | 防火墙后端 |
| `BULWARK_LOG_LEVEL` | `logging.level` | 运行日志级别 |

## 一、Web 面板服务（server）

```yaml
server:
  listen: 127.0.0.1:9090   # 监听地址；默认仅本机，外网访问改 0.0.0.0 并启用认证
  auth_user: admin         # Basic Auth 用户名
  auth_pass: ""            # 密码；设置后（至少 8 位）立即生效，留空则首次启动自动生成（见启动日志）
  tls: false               # 是否启用 HTTPS
```

> `auth_pass` 为敏感项，不开放 Web 表单编辑，请通过配置文件或环境变量修改。

## 二、日志监控（log）

```yaml
log:
  directories: []          # 被监控日志目录列表；留空则自动发现（Docker 扫描 /logs 子目录）
  format: auto             # auto / nginx_combined / apache_combined 等；auto 逐行自动识别
  max_file_size_mb: 500    # 单文件最大处理大小
  include_rotated: true    # 是否包含轮转文件
```

解析引擎按日志时区偏移换算 UTC，拒绝未来时间；非法/未知格式记录跳过并按来源计数，不产生封禁候选。

## 三、检测（detection）

```yaml
detection:
  window: 2h               # 滑动窗口时长
  adaptive_threshold: true # 自适应阈值（EWMA + Z-score 动态基线）
  reputation:
    enabled: true          # 启用 IP 信誉评分
    half_life: 24h         # 信誉衰减半衰期
    initial_score: 100     # 初始分数
  chain_detection:
    enabled: true          # 启用攻击链关联检测
    window: 10m            # 攻击链关联时间窗口
```

| 窗口 | 适用场景 |
|------|---------|
| `30m` | 快速响应（阈值需相应降低） |
| `2h` | **默认**，平衡灵敏度与误封 |
| `24h` | 宽松模式 |

## 四、封禁（ban）

```yaml
ban:
  default_ttl: 72h         # 默认封禁时长
  max_ttl: "0"             # 最大封禁时长（0=永久）
  firewall:
    backend: auto          # auto / nftables / iptables（auto 优先 nftables，不可用降级）
    chain: INPUT           # 防火墙链；Docker 端口映射场景推荐 DOCKER-USER
    table: bulwark         # nftables 表名
    batch_size: 50         # 批量提交大小
    flush_interval: 100ms  # 批量提交最大等待时间
  segment_ban:
    enabled: true          # 段封禁
    prefix_v4: 24          # IPv4 段前缀
    threshold: 3           # 段内触发 IP 数阈值
    ttl: 1h                # 段封禁时长
  rate_limit:
    enabled: true          # 限速响应（分级响应最低级）
    rate: 50               # 每秒允许请求数
    burst: 100             # 突发容量（包）
    ttl: 10m               # 限速持续时长
    trigger_level: 1       # 触发限速的封禁级别（1=警告级）
```

| 场景 | 推荐链 |
|------|-----|
| 裸机 Nginx / Apache | `INPUT`（默认） |
| Docker 端口映射（含 NPM） | `DOCKER-USER` |

> `backend: auto` 时优先使用 nftables（批量原子提交），不可用则降级 iptables。IPv6 封禁在支持时自动下发。

## 五、白名单（whitelist）

```yaml
whitelist:
  builtin:                 # 内置白名单（不可删除）
    - 127.0.0.1
    - "::1"
  custom: []               # 自定义白名单（IP 或 CIDR）
  file: ""                 # 白名单文件路径（可选）
```

白名单来源三层：**内置（builtin）+ 配置（custom/file）+ 运行时动态**（Web 面板 / API 增删，持久化于 bbolt）。防火墙 `Ban()` 执行前做白名单前置检查（支持 CIDR），命中即跳过——零误封第一道闸。

**零误封兜底**：通过 Web/API 将**单一 IP** 加白时，自动解除其现有封禁（`Unban` + 删除 bbolt 记录）。

## 六、规则（rules）

```yaml
rules:
  file: /etc/bulwark/rules.yaml   # 规则文件路径（留空则仅用内置逻辑）
  auto_reload: true               # fsnotify 监听变更自动热重载
  preset: default                 # 预设规则包
```

规则文件为 YAML 规则集，保存即热更新：

```yaml
version: 1
rules:
  - name: 已知扫描器 UA        # 规则名（用于封禁原因）
    enabled: true
    type: user_agent           # path / user_agent / status / composite
    match:
      user_agents: [sqlmap, nikto, nmap, masscan, zgrab, acunetix, dirbuster]
    threshold: 1               # 窗口内命中次数阈值
    window: 5m                 # 统计窗口
    action: ban                # log（仅记录）/ throttle（限速）/ ban（封禁）
    ttl: 24h                   # 封禁/限速时长
    severity: 4                # 严重度 1-5
```

匹配条件字段：`paths`（路径子串）、`path_regex`（路径正则，预留）、`user_agents`（UA 子串）、`status`（状态码）、`methods`（HTTP 方法），任一命中即匹配。规则亦可通过 Web 面板"规则"页可视化增删改、启停与测试。

## 七、IP 归属地（geo）

```yaml
geo:
  engine: ip2region        # 归属地引擎
  data_dir: ""             # xdb 目录；留空用部署默认（/var/lib/bulwark/geo 或 /data/geo）
  cache_mode: vindex       # 缓存模式
  auto_update:
    enabled: true          # 自动更新 xdb
    interval: 24h          # 更新间隔
    source: github         # github / custom
    custom_url: ""         # 自定义下载地址（source=custom 时用）
  policy:
    blocked_countries: []      # 禁止访问的国家（直接封禁，默认 30 天）
    suspicious_countries: []   # 高嫌疑国家（信誉扣分）
```

xdb 为单文件 `ip2region.xdb`，自包含解析、零外部依赖、离线查询。更新时临时文件下载校验 + 原子 rename 热替换 + 清空缓存；仅允许 http/https scheme（防 SSRF）。手动刷新：Web 面板"地域"页"立即更新数据库"、`POST /api/v1/geo/refresh` 或 `bulwark geo refresh`。

## 八、性能（performance）

```yaml
performance:
  workers: 0               # 解析 worker 数（0=自动，按 CPU 核数）
  max_memory_mb: 80        # 内存上限
  max_ips: 50000           # 滑动窗口最大跟踪 IP 数（LRU 淘汰）
  gc_percent: 50           # Go GC 激进程度（GOGC）
```

## 九、持久化与备份（storage）

```yaml
storage:
  data_dir: ""             # 数据目录；留空用部署默认（/var/lib/bulwark 或 /data）
  backup:
    enabled: true          # 启用自动备份
    interval: 24h          # 备份间隔
    keep: 7                # 保留最近份数
```

数据存储于 bbolt（封禁/信誉/游标/指标/配置/白名单）。备份基于 `tx.WriteTo` 一致性在线快照，写入数据目录 `backup/`，时间戳命名，超出 `keep` 轮转清理最旧份。启动时自动从 bbolt 恢复未过期封禁（自愈）。

## 十、运行日志（logging）

```yaml
logging:
  level: info              # debug / info / warn / error
  file: ""                 # 日志文件路径；留空且 Docker 模式输出 stdout
  stdout: false            # 是否输出到标准输出
  max_size_mb: 10          # 单文件最大大小
  max_age_days: 7          # 保留天数
  compress: true           # 是否压缩轮转文件
```

## 十一、资源限制（resource）

```yaml
resource:
  max_memory_mb: 80        # 内存硬上限
  max_cpu_percent: 10      # CPU 软上限
  max_ips_tracked: 50000   # 滑动窗口最大 IP 数
  max_ban_entries: 100000  # 最大封禁条目
  gc_target_percent: 50    # Go GC 目标
  worker_count: 0          # 解析 worker 数（0=自动）
```

> systemd 单元另设 `MemoryMax=128M`、`CPUQuota=20%` 作为进程级兜底，与上述应用内限制协同。

## 十二、部署目录约定

| 目录 | 二进制（systemd） | Docker |
|------|------|------|
| 配置 | `/etc/bulwark` | `/config` |
| 数据 | `/var/lib/bulwark` | `/data` |
| 日志 | `/var/log/bulwark` | stdout |
| 归属地 | `/var/lib/bulwark/geo` | `/data/geo` |

## 附：完整默认配置

执行 `bulwark config init` 生成的默认配置即上述各节默认值组合，文件权限 `0640`，头部含优先级说明注释。
