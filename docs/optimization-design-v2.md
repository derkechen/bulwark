# 磐盾（Bulwark）优化设计方案

> 定位：Linux 单机高性能自适应 Web 应用防护系统
> 目标：性能提升 100 倍 · 防护能力提升 100 倍 · 操作难度降低 100 倍 · 资源占用最低化

---

## 一、设计原则

| 原则 | 说明 |
|------|------|
| 单机自足 | 不依赖外部服务、数据库或集群，一个二进制 + 一个 Web 面板搞定一切 |
| 双模式部署 | 同时支持二进制直接部署（systemd）和 Docker 容器部署，一套代码两种交付 |
| 极致轻量 | 常驻内存 < 50 MiB（含 Web 服务），CPU 空闲时 < 0.5%，Docker 镜像 < 40 MiB |
| 零配置可用 | 自动发现日志、自动识别格式、合理默认阈值，装完即工作 |
| 渐进增强 | 开箱有防护，高级用户可深度定制规则和策略 |
| 安全优先 | 所有决策路径零误封兜底，配置变更热加载不中断防护 |
| 中文友好 | 代码注释中文，Web 界面中文，文档中文 |

---

## 二、技术选型

### 2.1 核心语言：Go

| 选型理由 | 对比 Bash |
|---------|----------|
| 编译为单二进制，零运行时依赖 | Bash 需要 awk/grep/find/sort 等数十个外部命令 |
| goroutine 原生并发，轻松利用多核 | Bash 单进程串行，fork 开销巨大 |
| 常驻 daemon，无冷启动 | 每次 cron 触发约 30ms 进程启动开销 |
| 内存管理精确，GC 可调优 | Bash + awk 内存不可控 |
| 内嵌 HTTP 服务，无需 nginx/apache | 无法提供 Web 界面 |
| 丰富的标准库（inotify、nftables、正则） | 依赖外部工具组合 |

### 2.2 关键依赖

| 组件 | 用途 | 资源占用 |
|------|------|---------|
| `github.com/fsnotify/fsnotify` | inotify 实时日志监听 | ~1 MiB |
| `github.com/google/nftables` | nftables 原生 Go 操作（批量提交） | ~2 MiB |
| `github.com/lionsoul2014/ip2region/binding/golang` | 离线 IP 归属地查询（IPv4+IPv6） | xdb 文件约 11 MiB（v4）+ 6 MiB（v6），vIndex 缓存模式仅 512 KiB |
| `net/http`（标准库） | 内嵌 Web 管理面板 | ~3 MiB |
| `embed`（标准库） | 前端静态资源编译进二进制 | ~2 MiB（gzip 压缩后） |
| `go.etcd.io/bbolt` | 轻量 KV 持久化（封禁列表、信誉分、配置） | ~1 MiB + 数据文件 |
| `gopkg.in/yaml.v3` | YAML 配置文件解析 | ~0.5 MiB |

### 2.3 不引入的依赖（控制资源）

- ❌ 数据库（MySQL/PostgreSQL/Redis）— 用 bbolt 嵌入式 KV 替代
- ❌ 消息队列 — 用 Go channel 替代
- ❌ 外部 Web 服务器 — 内嵌 net/http
- ❌ Kubernetes — 仅支持单机部署（二进制 + Docker）
- ❌ Python/Node.js — 前端编译为静态文件嵌入
- ❌ 外部网络服务 — ip2region 离线查询，无需联网

---

## 三、系统架构

```
┌─────────────────────────────────────────────────────────────┐
│                 磐盾（Bulwark）单二进制                    │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌──────────┐    ┌──────────────┐    ┌──────────────────┐  │
│  │ 日志监听器 │───▶│  解析引擎集群  │───▶│  滑动窗口聚合器   │  │
│  │(inotify) │    │(多 goroutine) │    │(内存环形 buffer) │  │
│  └──────────┘    └──────────────┘    └────────┬─────────┘  │
│                                               │            │
│                                               ▼            │
│  ┌──────────┐    ┌──────────────┐    ┌──────────────────┐  │
│  │ nftables │◀───│  批量执行器   │◀───│  智能决策引擎     │  │
│  │ 防火墙    │    │(攒批原子提交) │    │(信誉+关联+自适应) │  │
│  └──────────┘    └──────────────┘    └──────────────────┘  │
│                                                             │
│  ┌──────────┐    ┌──────────────┐    ┌──────────────────┐  │
│  │ Web 面板  │    │  ip2region   │    │   bbolt 持久化    │  │
│  │(中文界面) │    │(离线归属地)   │    │(状态/配置/信誉)   │  │
│  └──────────┘    └──────────────┘    └──────────────────┘  │
│                                                             │
│  ┌──────────────────────────────────────────────────────┐  │
│  │              CLI 命令行（bulwark）                    │  │
│  └──────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

### 3.1 进程模型

```
bulwark daemon（主进程，常驻）
├── goroutine: 日志监听器（inotify 事件循环）
├── goroutine pool: 解析 worker（数量 = min(CPU核数, 4)）
├── goroutine: 滑动窗口维护（定时清理过期事件）
├── goroutine: 决策引擎（批量评估，每秒一次）
├── goroutine: 防火墙执行器（攒批提交，100ms 间隔或满 50 条触发）
├── goroutine: Web HTTP 服务（按需响应）
├── goroutine: ip2region 数据库定时更新（每天一次）
├── goroutine: 健康检查 + 自愈（每分钟）
└── goroutine: bbolt 持久化刷盘（每 5 秒或变更触发）
```

### 3.2 数据流

```
日志文件写入
    │ inotify IN_MODIFY 事件
    ▼
增量读取（记录每文件 offset，只读新内容）
    │ channel 分发
    ▼
并行解析（每个 worker 独立解析一批行）
    │ 输出标准化事件
    ▼
滑动窗口写入（内存 map[IP]*EventWindow）
    │ 每秒评估一次
    ▼
决策引擎（规则匹配 + 信誉评分 + 关联分析）
    │ 输出封禁/告警/限速动作
    ▼
批量执行（攒批 → nftables 原子提交 → bbolt 持久化）
```

---

## 四、性能优化设计（目标 100 倍）

### 4.1 日志采集：inotify 替代轮询

**当前问题**：cron 每分钟触发 → find 扫描目录 → 串行读文件，延迟 0-60 秒。

**优化方案**：

```go
// 日志监听器 - 使用 inotify 实时感知日志变化
// 零轮询开销，日志写入即触发处理
type LogWatcher struct {
    watcher    *fsnotify.Watcher  // inotify 封装
    logDir     string             // 监控目录
    cursors    map[string]*FileCursor // 每文件读取游标
    eventCh    chan RawLogLine    // 输出通道
}

// 文件游标 - 记录每个文件的读取位置，实现增量读取
type FileCursor struct {
    Inode   uint64  // 文件 inode，用于检测轮转
    Offset  int64   // 已读取字节偏移
    Size    int64   // 上次已知文件大小
    ModTime int64   // 最后修改时间
}
```

**性能对比**：

| 指标 | v1.0（Bash cron） | v2.0（Go inotify） | 提升 |
|------|-------------------|-------------------|------|
| 检测延迟 | 0-60 秒 | < 100 毫秒 | 600x |
| 空闲 CPU | 每分钟一次全量扫描 | 接近 0（事件驱动） | ∞ |
| 文件发现 | find 遍历目录 | inotify 自动通知 | 无 IO 开销 |

### 4.2 日志解析：并行 + 预编译正则

**当前问题**：单 awk 进程串行解析，每行执行 `tokens()` 字符级拆分 + 多次正则匹配。

**优化方案**：

```go
// 解析引擎 - 多 worker 并行，预编译正则零开销
type ParseEngine struct {
    workers    int                    // worker 数量 = min(runtime.NumCPU(), 4)
    patterns   *CompiledPatterns      // 预编译正则集合（启动时编译一次）
    inputCh    chan RawLogLine        // 输入通道
    outputCh   chan ParsedEvent       // 输出通道
}

// 预编译正则 - 启动时一次性编译，运行时零开销
// 对比 awk：每次执行都重新解释正则字符串
type CompiledPatterns struct {
    EvilPath    *regexp.Regexp  // 恶意路径
    EvilPayload *regexp.Regexp  // 漏洞载荷
    EvilUA      *regexp.Regexp  // 可疑 UA
    LoginPath   *regexp.Regexp  // 登录路径
    SafePath    *regexp.Regexp  // 安全路径（排除项）
    GitSafe     *regexp.Regexp  // Git 协议路径
}

// 解析后的标准化事件 - 固定大小结构体，零分配
type ParsedEvent struct {
    Timestamp int64   // UTC epoch 秒
    IP        [16]byte // IPv4/IPv6 统一存储（IPv4 映射到前 4 字节）
    Status    uint16  // HTTP 状态码
    Method    uint8   // HTTP 方法枚举（GET=1, POST=2...）
    HostHash  uint64  // Host 的 xxhash（避免存储字符串）
    URIHash   uint64  // URI 的 xxhash
    URIPath   string  // 仅保留路径部分（用于规则匹配）
    UAHash    uint64  // UA 的 xxhash
    Source    string  // 来源文件（仅首次出现时分配）
}
```

**性能对比**：

| 指标 | v1.0（awk） | v2.0（Go 并行） | 提升 |
|------|------------|----------------|------|
| 10 万行解析 | 1,796 ms | ~15 ms（4 worker） | 120x |
| 正则匹配 | 每次解释执行 | 预编译 DFA | 10x |
| 内存分配 | awk 动态字符串 | 结构体池化复用 | 5x |
| 并发度 | 1 | 4（可配） | 4x |

### 4.3 事件聚合：内存滑动窗口

**当前问题**：每轮扫描合并整个 WINDOW 的 TSV 快照，10 万事件需全量读写。

**优化方案**：

```go
// 滑动窗口聚合器 - 纯内存，O(1) 写入，O(1) 查询
// 对比 v1.0：每轮全量读写 TSV 文件，O(N) 开销
type SlidingWindow struct {
    windowSize time.Duration          // 窗口大小（默认 2 小时）
    // 按 IP 索引的事件计数器（核心数据结构）
    ipStats    map[uint64]*IPStats    // key = IP 的 uint128 哈希
    // 时间桶：每分钟一个桶，过期桶整体删除
    timeBuckets []*MinuteBucket       // 环形数组，长度 = windowSize/60s
    bucketIdx  int                    // 当前写入桶索引
}

// IP 统计 - 每个 IP 维护多维度计数，内存紧凑
type IPStats struct {
    Count444      uint32  // 域名扫描计数
    CountScan     uint32  // 404/400 扫描计数
    CountEvilPath uint32  // 恶意路径计数
    CountPayload  uint32  // 漏洞载荷计数
    CountEvilUA   uint32  // 可疑 UA 计数
    CountAuth     uint32  // 登录爆破计数
    CountEmptyUA  uint32  // 空 UA 计数
    CountTotal    uint32  // 总请求数
    // 接口级统计（仅高频接口保留）
    Endpoints     map[uint64]*EndpointStats // key = host+uri 哈希
    // 信誉分（衰减）
    Reputation    int32   // 负值越大越可疑
    LastDecay     int64   // 上次衰减时间
}

// 分钟桶 - 滑动窗口的时间维度
// 每分钟轮转一次，过期桶内的计数自动从 IPStats 中减去
type MinuteBucket struct {
    Timestamp int64                    // 桶对应的 UTC 分钟
    Entries   []BucketEntry            // 该分钟内的增量计数
}
```

**内存占用估算**：

| 场景 | IP 数量 | 内存占用 |
|------|--------|---------|
| 小型站点（日均 1000 IP） | 1,000 | ~2 MiB |
| 中型站点（日均 10,000 IP） | 10,000 | ~20 MiB |
| 大型站点（日均 100,000 IP） | 100,000 | ~200 MiB |

> 通过 LRU 淘汰长时间无活动的 IP 条目，控制上限在 50 MiB。

### 4.4 防火墙执行：nftables 批量原子提交

**当前问题**：每个 IP 单独执行 `iptables -I`，100 个 IP = 100 次系统调用。

**优化方案**：

```go
// nftables 批量执行器 - 攒批原子提交，大幅减少系统调用
// 对比 iptables：100 次独立调用 → 1 次批量提交
type FirewallExecutor struct {
    conn       *nftables.Conn      // nftables 连接
    pending    []FirewallAction    // 待执行动作队列
    batchSize  int                 // 批量大小（默认 50）
    flushInterval time.Duration    // 最大等待时间（默认 100ms）
    // 使用 nftables set 替代逐条规则
    banSetV4   *nftables.Set       // IPv4 封禁集合（O(1) 查找）
    banSetV6   *nftables.Set       // IPv6 封禁集合
}

// nftables 规则结构（一次性初始化）：
// table inet bulwark {
//     set banned_v4 { type ipv4_addr; flags timeout; }
//     set banned_v6 { type ipv6_addr; flags timeout; }
//     chain input {
//         type filter hook input priority -10;
//         ip saddr @banned_v4 drop
//         ip6 saddr @banned_v6 drop
//     }
//     chain forward {
//         type filter hook forward priority -10;
//         ip saddr @banned_v4 drop
//         ip6 saddr @banned_v6 drop
//     }
// }
```

**性能对比**：

| 指标 | v1.0（iptables 逐条） | v2.0（nftables 批量） | 提升 |
|------|---------------------|---------------------|------|
| 封禁 100 IP | ~500 ms（100 次系统调用） | ~5 ms（1 次批量） | 100x |
| 规则查找 | O(N) 线性遍历链 | O(1) 哈希集合 | N 倍 |
| 万级规则性能 | 严重退化 | 恒定 O(1) | 100x+ |
| TTL 自动过期 | 需定时扫描解封 | nftables 原生 timeout | 零开销 |

### 4.5 持久化：bbolt 嵌入式 KV

**当前问题**：TSV 文件全量读-改-写，原子重命名有 IO 开销。

**优化方案**：

```go
// bbolt 持久化 - 嵌入式 KV，事务安全，零外部依赖
// 对比 TSV：随机读写 O(logN)，无需全量加载
type Store struct {
    db *bbolt.DB
}

// 数据桶划分
var (
    BucketBans       = []byte("bans")        // 封禁记录：IP → {时间, TTL, 原因, 规则}
    BucketReputation = []byte("reputation")  // 信誉分：IP → {分数, 最后更新, 历史}
    BucketWhitelist  = []byte("whitelist")   // 白名单：IP/CIDR → {添加时间, 备注}
    BucketConfig     = []byte("config")      // 运行时配置
    BucketMetrics    = []byte("metrics")     // 扫描指标（最近 30 天）
    BucketGeo        = []byte("geo")         // IP 归属地缓存
)
```

### 4.6 综合性能目标

| 指标 | v1.0 实测 | v2.0 目标 | 提升倍数 |
|------|----------|----------|---------|
| 10 万行解析 | 2,126 ms | < 20 ms | 100x+ |
| 检测延迟 | 0-60 s | < 100 ms | 600x |
| 封禁执行（100 IP） | ~500 ms | ~5 ms | 100x |
| 空闲 CPU | 周期性峰值 | < 0.5% | - |
| 常驻内存 | N/A（非常驻） | < 50 MiB | - |
| 支持规则数 | ~10 条 iptables | 100,000+ nftables set | 10,000x |

---

## 五、防护能力提升设计（目标 100 倍）

### 5.1 检测维度扩展（11 → 40+）

#### 第一层：特征匹配（保留并增强现有 11 项）

| # | 维度 | 增强点 |
|---|------|--------|
| 1 | 域名扫描（444） | 增加 SNI 不匹配检测 |
| 2 | 404/400 扫描 | 增加路径遍历模式识别（字典攻击特征） |
| 3 | 恶意路径 | 扩展规则库，支持热更新，增加 CVE 路径 |
| 4 | 漏洞载荷 | 增加编码变体识别（双重 URL 编码、Unicode 绕过） |
| 5 | 可疑 UA | 增加 UA 一致性校验（声称 Chrome 但行为不像） |
| 6 | 登录爆破 | 增加多账号轮替检测（credential stuffing） |
| 7 | 单接口高频 | 保持仅告警 |
| 8 | 单接口速率 | 保持仅告警 |
| 9 | 空 UA | 增加畸形 UA 检测 |
| 10 | 高频观察 | 保持仅记录 |
| 11 | 双栈 | nftables inet 表原生双栈 |

#### 第二层：行为分析（新增）

| # | 维度 | 检测逻辑 | 响应 |
|---|------|---------|------|
| 12 | 侦察行为链 | 同一 IP 短时间内：扫描端口 → 探测路径 → 发送 payload | 高置信封禁 |
| 13 | 爬虫特征 | 无 Referer + 顺序遍历路径 + 固定间隔 | 限速/封禁 |
| 14 | 暴力字典 | 同一接口大量不同参数值（登录/搜索/ID 遍历） | 封禁 |
| 15 | 慢速攻击 | Slowloris 特征：超长请求头、极慢发送速率 | 连接限制 |
| 16 | 协议违规 | 畸形 HTTP 方法、非法 Header、Content-Length 欺骗 | 立即封禁 |
| 17 | 时间模式异常 | 精确等间隔请求（机器特征）或毫秒级突发 | 标记 + 累积 |
| 18 | 会话异常 | 无 Cookie 直接访问需认证接口、跨站 Token | 告警 + 累积 |
| 19 | 资源枚举 | 批量请求 /api/v1/users/1, /2, /3... | 封禁 |
| 20 | 方法滥用 | 非预期 HTTP 方法（TRACE/CONNECT/PROPFIND） | 封禁 |

#### 第三层：智能决策（新增）

| # | 能力 | 说明 |
|---|------|------|
| 21 | IP 信誉评分 | 多维度加权累积，半衰期衰减，分级响应 |
| 22 | 攻击链关联 | 跨规则组合提升置信度（scan + payload = 确认攻击） |
| 23 | 自适应阈值 | 基于历史基线自动调节（高峰期放宽，低谷期收紧） |
| 24 | IP 段聚合 | 同一 /24 段多 IP 触发 → 整段标记 |
| 25 | ASN 聚合 | 同一 ASN 大量恶意 IP → 提升该 ASN 新 IP 的初始嫌疑 |
| 26 | 地域策略 | 可配置禁止特定国家/地区访问特定路径 |

### 5.2 IP 信誉评分系统

```go
// 信誉评分引擎 - 替代简单阈值，实现渐进式防护
// 核心理念：单次可疑不封禁，多次累积才响应，避免误伤
type ReputationEngine struct {
    store    *Store           // 持久化存储
    decay    time.Duration    // 半衰期（默认 24 小时）
    // 分级响应阈值
    levels   []ReputationLevel
}

// 信誉等级 - 分数越低越可疑
type ReputationLevel struct {
    MinScore  int32           // 最低分数
    Action    ResponseAction  // 响应动作
    Label     string          // 中文标签
}

// 默认分级：
// 100 ~ 60  : 正常（无动作）
// 59 ~ 30   : 可疑（记录观察）
// 29 ~ 10   : 高危（限速 + 告警）
// 9 ~ 0     : 恶意（临时封禁 1 小时）
// < 0       : 确认攻击（长期封禁 3 天）

// 各规则的信誉扣分值（可配置）
var defaultDeductions = map[string]int32{
    "evil_path":     -20,  // 恶意路径：高置信
    "payload":       -30,  // 漏洞载荷：极高置信
    "auth_brute":    -15,  // 登录爆破：中高置信
    "scan_404":      -5,   // 404 扫描：低置信（可能是爬虫）
    "suspicious_ua": -10,  // 可疑 UA：中置信
    "empty_ua":      -8,   // 空 UA：中低置信
    "behavior_chain":-40,  // 行为链：极高置信
    "protocol_violation": -50, // 协议违规：确认攻击
}

// 信誉衰减 - 时间越久，历史扣分影响越小
// 公式：score = baseScore + sum(deduction * 0.5^(age/halfLife))
func (e *ReputationEngine) CalculateScore(ip uint128) int32 {
    // 每 24 小时衰减一半，7 天后基本归零
    // 避免永久标记曾经误触的 IP
}
```

### 5.3 攻击链关联分析

```go
// 攻击链检测器 - 识别多步骤攻击行为
// 单条规则可能是误报，但多条规则组合几乎确认是攻击
type AttackChainDetector struct {
    // 每个 IP 的近期行为时间线（最近 10 分钟）
    timelines map[uint128]*BehaviorTimeline
    // 已知攻击链模式
    patterns  []ChainPattern
}

// 行为时间线 - 记录 IP 的近期行为序列
type BehaviorTimeline struct {
    Events []BehaviorEvent  // 最近 100 个行为事件
}

// 攻击链模式定义
var knownChains = []ChainPattern{
    {
        Name:  "侦察-利用链",
        Steps: []string{"scan_404", "evil_path", "payload"},
        Window: 5 * time.Minute,
        Confidence: 95,  // 置信度
        Action: ActionBanPermanent,
    },
    {
        Name:  "爆破-横向链",
        Steps: []string{"auth_brute", "evil_path"},
        Window: 10 * time.Minute,
        Confidence: 90,
        Action: ActionBanLong,
    },
    {
        Name:  "扫描-枚举链",
        Steps: []string{"scan_404", "resource_enum", "empty_ua"},
        Window: 3 * time.Minute,
        Confidence: 85,
        Action: ActionBanTemp,
    },
}
```

### 5.4 自适应阈值

```go
// 自适应阈值引擎 - 根据历史流量基线动态调节
// 解决固定阈值在不同业务场景下的误报/漏报问题
type AdaptiveThreshold struct {
    // 每个规则维度的历史基线（最近 7 天，按小时分桶）
    baselines map[string]*HourlyBaseline
    // 调节系数（0.5 ~ 3.0）
    // 高峰期（如电商促销）自动放宽，低谷期自动收紧
    adjustFactor float64
}

// 小时基线 - 记录每小时的 P50/P95/P99 计数
type HourlyBaseline struct {
    Hours [24]HourStats  // 24 小时统计
}

// 阈值计算：
// effectiveThreshold = baseThreshold * max(1.0, currentHourP95 / historicalP95)
// 确保正常业务高峰不触发误封，但攻击仍能被检出
```

### 5.5 规则热更新

```go
// 规则管理器 - 支持运行时热更新，无需重启
// Web 面板修改规则 → 即时生效 → 零防护中断
type RuleManager struct {
    mu       sync.RWMutex
    rules    []DetectionRule      // 当前生效规则集
    compiled *CompiledPatterns    // 编译后的正则
    store    *Store               // 持久化
}

// 检测规则定义
type DetectionRule struct {
    ID          string        // 规则唯一标识
    Name        string        // 中文名称
    Category    string        // 分类：path/payload/ua/behavior/protocol
    Enabled     bool          // 是否启用
    Pattern     string        // 正则表达式
    Field       string        // 匹配字段：uri/ua/referer/header
    Threshold   int           // 触发阈值
    Window      time.Duration // 统计窗口
    Deduction   int32         // 信誉扣分
    Action      string        // 响应动作：log/watch/ratelimit/ban
    Description string        // 中文描述
}
```

### 5.6 响应能力分级

| 等级 | 动作 | 触发条件 | 说明 |
|------|------|---------|------|
| L0 | 记录 | 任何可疑行为 | 仅写入观察日志 |
| L1 | 限速 | 信誉分 < 60 | nftables limit 规则，降低该 IP 请求速率 |
| L2 | 临时封禁 | 信誉分 < 30 或单规则高置信 | 封禁 1 小时，自动解封 |
| L3 | 标准封禁 | 信誉分 < 10 或攻击链确认 | 封禁 3 天（可配） |
| L4 | 永久封禁 | 协议违规或多次 L3 | 永久封禁，需手动解封 |
| L5 | 段封禁 | 同 /24 段 3+ IP 触发 L3 | 封禁整个 /24 段 1 小时 |

### 5.7 内置规则库（开箱即用）

```yaml
# 默认规则库 - 覆盖 OWASP Top 10 及常见攻击
# 用户可通过 Web 面板增删改，无需编辑文件

rules:
  # === 路径类 ===
  - id: path_admin
    name: "后台路径探测"
    category: path
    pattern: '(?i)(wp-admin|wp-login|phpmyadmin|admin\.php|manager/html|actuator|druid|solr)'
    field: uri
    threshold: 3
    window: 2h
    deduction: -20
    action: ban

  - id: path_sensitive
    name: "敏感文件访问"
    category: path
    pattern: '(?i)(\.env|\.git/|\.svn|\.ssh|etc/passwd|etc/shadow|proc/self|web\.config)'
    field: uri
    threshold: 2
    window: 2h
    deduction: -25
    action: ban

  - id: path_backup
    name: "备份文件探测"
    category: path
    pattern: '(?i)(backup\.(sql|zip|gz|tar|rar|7z|db|bak)|\.sql$|dump\.|mysqldump)'
    field: uri
    threshold: 2
    window: 2h
    deduction: -25
    action: ban

  # === 载荷类 ===
  - id: payload_sqli
    name: "SQL 注入"
    category: payload
    pattern: '(?i)(union\s+.*select|select\s+.*from|insert\s+.*into|delete\s+.*from|sleep\s*\(|benchmark\s*\(|load_file|into\s+outfile)'
    field: uri,ua,referer
    threshold: 1
    window: 2h
    deduction: -35
    action: ban

  - id: payload_xss
    name: "XSS 跨站脚本"
    category: payload
    pattern: '(?i)(<script|javascript:|onerror\s*=|onload\s*=|document\.cookie|alert\s*\(|eval\s*\()'
    field: uri,ua,referer
    threshold: 1
    window: 2h
    deduction: -30
    action: ban

  - id: payload_rce
    name: "远程命令执行"
    category: payload
    pattern: '(?i)(cmd=|exec=|shell=|system\s*\(|passthru\s*\(|popen\s*\(|proc_open|\$\{jndi:)'
    field: uri,ua,referer
    threshold: 1
    window: 2h
    deduction: -40
    action: ban

  - id: payload_traversal
    name: "路径穿越"
    category: payload
    pattern: '(\.\./|\.\.%2f|%2e%2e|/etc/passwd|\\\\windows\\\\)'
    field: uri
    threshold: 2
    window: 2h
    deduction: -25
    action: ban

  # === UA 类 ===
  - id: ua_scanner
    name: "扫描器 UA"
    category: ua
    pattern: '(?i)(sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|wfuzz|burp|acunetix|nessus|openvas|nuclei|httpx)'
    field: ua
    threshold: 1
    window: 2h
    deduction: -30
    action: ban

  - id: ua_bot
    name: "自动化脚本 UA"
    category: ua
    pattern: '(?i)(python-requests|libwww|go-http|curl/|wget/|scrapy|phantomjs|headlesschrome)'
    field: ua
    threshold: 5
    window: 2h
    deduction: -10
    action: watch

  # === 行为类 ===
  - id: behavior_brute
    name: "登录爆破"
    category: behavior
    pattern: '(?i)(login|signin|sign-in|auth|token|oauth|sso)'
    field: uri
    condition: "status in [401, 403]"
    threshold: 10
    window: 5m
    deduction: -20
    action: ban

  - id: behavior_scan
    name: "高频 404 扫描"
    category: behavior
    condition: "status in [404, 400]"
    threshold: 50
    window: 5m
    deduction: -15
    action: ban

  - id: behavior_empty_ua
    name: "空 UA 自动化"
    category: behavior
    condition: "ua == '' || ua == '-'"
    threshold: 20
    window: 2h
    deduction: -10
    action: watch

  # === 协议类 ===
  - id: protocol_method
    name: "非法 HTTP 方法"
    category: protocol
    condition: "method not in [GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS]"
    threshold: 1
    window: 1m
    deduction: -50
    action: ban
```

---

## 六、IP 归属地：ip2region 集成设计

### 6.1 选型理由

| 对比项 | ip-api（当前） | ip2region（v2.0） |
|--------|--------------|------------------|
| 查询方式 | HTTP 在线请求 | 离线 xdb 文件查询 |
| 查询速度 | ~200ms/次（网络延迟） | ~10μs/次（内存级） |
| 限流 | 45 次/分钟 | 无限制 |
| 依赖 | 需要 curl + jq + 网络 | 仅需 xdb 文件（~17 MiB） |
| IPv4 | ✅ | ✅ |
| IPv6 | ✅ | ✅ |
| 数据格式 | 国家/省/城市/ISP/组织/AS | 国家\|省\|城市\|ISP\|ISO代码 |
| 中文支持 | 需 lang=zh-CN 参数 | 中国地区原生中文 |
| 离线可用 | ❌ | ✅ |
| 商业限制 | 免费接口禁止商业使用 | MIT 开源，无限制 |

### 6.2 集成架构

```go
// ip2region 归属地引擎 - 离线查询，10 微秒级响应
// 数据文件从 GitHub 定时拉取更新，无需联网查询
type GeoEngine struct {
    searcherV4 *xdb.Searcher  // IPv4 查询器
    searcherV6 *xdb.Searcher  // IPv6 查询器
    dataDir    string         // xdb 文件目录
    mu         sync.RWMutex   // 读写锁（更新时切换）
    updater    *GeoUpdater    // 定时更新器
}

// 查询接口 - 纯内存操作，零网络开销
func (g *GeoEngine) Lookup(ip string) *GeoResult {
    g.mu.RLock()
    defer g.mu.RUnlock()

    var region string
    var err error

    if isIPv6(ip) {
        region, err = g.searcherV6.SearchByStr(ip)
    } else {
        region, err = g.searcherV4.SearchByStr(ip)
    }

    if err != nil {
        return &GeoResult{IP: ip, Status: "查询失败"}
    }

    // 解析格式：国家|省|城市|ISP|ISO代码
    return parseRegion(ip, region)
}

// 归属地结果
type GeoResult struct {
    IP       string // 查询的 IP
    Country  string // 国家
    Province string // 省份
    City     string // 城市
    ISP      string // 运营商
    ISOCode  string // ISO alpha-2 代码
    Status   string // 查询状态
}
```

### 6.3 数据库定时更新

```go
// 数据库更新器 - 定时从 GitHub 拉取最新 xdb 文件
// 更新策略：每天凌晨 4 点检查，有新版则下载替换
type GeoUpdater struct {
    dataDir     string        // xdb 存储目录
    checkURL    string        // GitHub raw 文件 URL
    interval    time.Duration // 检查间隔（默认 24 小时）
    lastCheck   time.Time     // 上次检查时间
    lastVersion string        // 上次数据版本（文件哈希）
}

// 更新源配置
const (
    // IPv4 数据库下载地址
    GeoURLv4 = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb"
    // IPv6 数据库下载地址
    GeoURLv6 = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb"
)

// 更新流程：
// 1. 下载新 xdb 到临时文件
// 2. 校验文件完整性（大小 > 1MiB，头部魔数正确）
// 3. 计算 SHA256，与当前版本比较
// 4. 若有更新：原子替换文件 → 重新加载 searcher
// 5. 记录更新日志，失败时保留旧版本继续使用
func (u *GeoUpdater) Update() error {
    // 下载 → 校验 → 替换 → 重载
    // 全程不影响查询服务（读写锁保护）
}
```

### 6.4 资源占用控制

| 模式 | 内存占用 | 查询速度 | 适用场景 |
|------|---------|---------|---------|
| 文件查询（默认） | ~0（仅 xdb 文件 IO） | ~100 μs | 内存紧张环境 |
| vIndex 缓存 | 512 KiB × 2 | ~50 μs | **推荐**（平衡） |
| 全量内存 | ~17 MiB | ~10 μs | 内存充裕环境 |

> 默认使用 vIndex 缓存模式：仅占 1 MiB 内存，查询 50 微秒，满足所有场景。

### 6.5 与防护联动

```go
// 地域策略 - 基于 ip2region 归属地实现地域级防护
// 注意：地域信息仅作为辅助决策，不单独作为封禁依据
type GeoPolicy struct {
    // 禁止访问后台的国家列表（可配置）
    BlockedCountries  []string  // 如 ["US", "RU"] 禁止访问 /admin
    // 禁止访问的国家（全站）
    BlockedAll        []string
    // 高嫌疑地域（信誉初始分降低）
    SuspiciousRegions []string
    // 白名单地域（信誉初始分提高）
    TrustedRegions    []string
}
```

---

## 七、易用性设计（目标 100 倍）

### 7.1 安装部署：两种模式

#### 模式 A：二进制部署（裸机 / 虚拟机）

```bash
# 方式一：一键安装脚本（推荐）
curl -fsSL https://get.bulwark.dev/install.sh | sudo bash

# 方式二：下载二进制
wget https://github.com/{org}/bulwark/releases/latest/download/bulwark-linux-amd64
sudo mv bulwark-linux-amd64 /usr/local/bin/bulwark
sudo bulwark install   # 自动配置 systemd 服务 + 下载 xdb + 启动

# 方式三：包管理器（未来）
sudo apt install bulwark   # Debian/Ubuntu
sudo yum install bulwark   # CentOS/RHEL
```

**二进制安装自动完成**：

1. ✅ 检测系统架构（amd64/arm64）
2. ✅ 检测日志目录（自动扫描常见 Nginx/Apache/NPM 路径）
3. ✅ 检测防火墙类型（nftables 优先，iptables 兼容）
4. ✅ 检测 Docker 环境（自动选择 DOCKER-USER 或 INPUT 链）
5. ✅ 下载 ip2region xdb 数据库
6. ✅ 生成默认配置（合理阈值，无需用户理解）
7. ✅ 注册 systemd 服务（开机自启）
8. ✅ 启动 daemon + Web 面板
9. ✅ 输出访问地址（http://IP:9090）

#### 模式 B：Docker 部署

```bash
# 方式一：docker run（快速体验）
docker run -d \
  --name bulwark \
  --network host \
  --cap-add NET_ADMIN \
  --cap-add NET_RAW \
  -v /var/log/nginx:/logs/nginx:ro \
  -v bulwark-data:/data \
  -v bulwark-config:/config \
  -e TZ=Asia/Shanghai \
  ghcr.io/{org}/bulwark:latest

# 方式二：docker compose（推荐生产使用）
curl -fsSL https://get.bulwark.dev/docker-compose.yaml -o docker-compose.yaml
# 编辑 docker-compose.yaml 中的日志挂载路径
docker compose up -d
```

**Docker 部署自动完成**：

1. ✅ 镜像内预置 ip2region xdb 数据库（构建时下载）
2. ✅ 入口脚本自动检测宿主机防火墙（通过 /proc/net 判断 nftables/iptables）
3. ✅ 数据卷持久化（封禁状态、配置、xdb 更新）
4. ✅ Web 面板通过 host 网络或端口映射访问
5. ✅ 容器重启自动恢复封禁规则
6. ✅ 健康检查（/healthz 端点）
7. ✅ 日志输出到 stdout（兼容 docker logs）+ 可选文件

### 7.2 零配置自动发现

```go
// 自动发现引擎 - 安装后无需任何配置即可工作
type AutoDiscovery struct {
    // 常见日志路径（按优先级）
    knownLogPaths = []string{
        "/var/log/nginx/",           // 标准 Nginx
        "/var/log/apache2/",         // 标准 Apache
        "/var/log/httpd/",           // CentOS Apache
        "/root/proxy-manager/data/logs/", // NPM
        "/opt/nginx/logs/",          // 编译安装 Nginx
        "/var/log/caddy/",           // Caddy
    }
    // 自动识别日志格式（读取前 10 行样本）
    // 自动检测防火墙类型和链
    // 自动检测 Docker 环境
}
```

### 7.3 Web 管理面板（中文界面）

**技术栈**：

- 前端：Vue 3 + TypeScript（编译为静态文件，embed 进二进制）
- 图表：ECharts（攻击趋势、地域分布）
- 样式：TailwindCSS（轻量，中文友好）
- 认证：本地 Basic Auth + 可选 TOTP 二次验证
- 监听：默认 127.0.0.1:9090（仅本地），可配置为 0.0.0.0

**页面结构**：

```
┌─────────────────────────────────────────────────┐
│  磐盾防护面板                        [设置] [退出] │
├─────────┬───────────────────────────────────────┤
│ 📊 概览  │                                       │
│ 🛡️ 封禁  │         当前页面内容                    │
│ 👁️ 观察  │                                       │
│ 📋 规则  │                                       │
│ 🌐 归属地 │                                       │
│ ⚙️ 配置  │                                       │
│ 🏥 诊断  │                                       │
└─────────┴───────────────────────────────────────┘
```

#### 页面详细设计

**📊 概览（仪表盘）**

```
┌─────────────────────────────────────────────────────────┐
│ 运行状态: ● 正常防护中    运行时间: 15天3小时    版本: v2.0.0  │
├─────────────────────────────────────────────────────────┤
│                                                         │
│  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌─────────┐   │
│  │ 今日拦截  │  │ 当前封禁  │  │ 今日请求  │  │ 威胁等级  │   │
│  │   127    │  │    43    │  │  52.3万  │  │  ● 低   │   │
│  └─────────┘  └─────────┘  └─────────┘  └─────────┘   │
│                                                         │
│  ┌───────────────────────────────────────────────────┐  │
│  │         最近 24 小时攻击趋势图（ECharts 折线图）      │  │
│  │    ▁▂▃▅▇█▇▅▃▂▁▁▂▃▅▇█▇▅▃▂▁                       │  │
│  └───────────────────────────────────────────────────┘  │
│                                                         │
│  ┌─────────────────────┐  ┌─────────────────────────┐  │
│  │ 攻击类型分布（饼图）   │  │ 最近封禁（表格，前 10 条） │  │
│  │  SQL注入 35%         │  │ IP | 原因 | 时间 | 归属地 │  │
│  │  路径扫描 28%        │  │ ...                      │  │
│  │  暴力破解 20%        │  │                           │  │
│  │  XSS 12%            │  │                           │  │
│  │  其他 5%            │  │                           │  │
│  └─────────────────────┘  └─────────────────────────┘  │
└─────────────────────────────────────────────────────────┘
```

**🛡️ 封禁管理**

- 封禁列表（IP、原因、时间、TTL、归属地、信誉分）
- 搜索/筛选（按 IP、规则、时间范围、归属地）
- 一键解封 / 批量解封
- 手动封禁（输入 IP + 原因）
- 白名单管理（添加/删除/导入/导出）
- IP 详情（点击 IP 查看原始访问日志、信誉历史、归属地）

**👁️ 观察列表**

- 仅告警未封禁的可疑 IP
- 按信誉分排序，显示触发规则
- 一键升级为封禁 / 加入白名单
- 原始日志样本查看

**📋 规则管理**

- 规则列表（启用/禁用开关）
- 规则编辑（表单化，无需写正则）
  - 名称、分类、匹配字段、正则模式、阈值、窗口、动作
  - 实时测试：输入样本日志行，显示是否命中
- 预设规则包（一键导入：WordPress 防护 / API 防护 / 通用 Web）
- 自定义规则（高级用户）
- 规则导入/导出（YAML 格式）

**🌐 归属地**

- ip2region 数据库状态（版本、更新时间、文件大小）
- 手动更新按钮
- 自动更新配置（间隔、源地址）
- IP 查询工具（输入 IP 即时显示归属地）
- 地域策略配置（禁止/限制特定国家访问）

**⚙️ 系统配置**

- 基础配置（日志目录、检测窗口、封禁时长）
- 防火墙配置（链选择、nftables/iptables 切换）
- 性能配置（worker 数量、内存上限、批量大小）
- Web 面板配置（监听地址、端口、认证方式）
- 备份/恢复（一键导出全部配置和状态）
- 所有修改即时生效，无需重启

**🏥 系统诊断**

- 依赖检查（nftables、内核版本、inotify 限制）
- 日志目录权限和可读性
- 防火墙规则一致性（banlist vs 实际规则）
- 性能指标（CPU、内存、解析速率、队列深度）
- 最近错误日志
- 一键修复建议

### 7.4 CLI 命令行（保留终端操作能力）

```bash
# 磐盾 CLI 命令
bulwark daemon start/stop/restart  # 守护进程管理
bulwark status              # 查看运行状态
bulwark list                # 列出封禁
bulwark ban 1.2.3.4         # 手动封禁
bulwark unban 1.2.3.4       # 手动解封
bulwark whitelist add IP    # 白名单管理
bulwark watch               # 观察列表
bulwark geo 1.2.3.4         # 归属地查询（离线即时）
bulwark doctor              # 系统诊断
bulwark config show/edit    # 配置管理
bulwark rules list/test     # 规则管理
bulwark stats               # 性能统计
bulwark backup/restore      # 备份恢复
bulwark healthcheck         # 健康检查（Docker HEALTHCHECK 用）
```

### 7.5 配置热加载

```go
// 配置热加载 - 修改即时生效，零防护中断
// 支持三种修改方式：Web 面板 / CLI / 直接编辑文件
type ConfigManager struct {
    config   *Config
    mu       sync.RWMutex
    watcher  *fsnotify.Watcher  // 监听配置文件变化
    onChange []func(*Config)    // 变更回调
}

// 热加载范围：
// ✅ 阈值调整 → 即时生效
// ✅ 规则增删 → 即时编译生效
// ✅ 白名单变更 → 即时生效 + 自动解封已封禁的白名单 IP
// ✅ 日志目录变更 → 重新初始化 inotify
// ✅ 防火墙链变更 → 迁移规则到新链
// ❌ 监听端口变更 → 需要重启 Web 服务（提示用户）
```

---

## 八、资源占用控制

### 8.1 内存预算

| 组件 | 预算 | 控制手段 |
|------|------|---------|
| Go 运行时 | 8 MiB | GOGC=50（更积极 GC） |
| 解析引擎 | 5 MiB | 对象池复用，限制 channel 缓冲 |
| 滑动窗口 | 20 MiB | LRU 淘汰，IP 条目上限 50,000 |
| ip2region vIndex | 1 MiB | 仅缓存向量索引 |
| bbolt | 5 MiB | mmap 按需加载 |
| Web 服务 | 5 MiB | 静态资源 gzip，无模板引擎 |
| 规则引擎 | 3 MiB | 预编译正则共享 |
| **总计** | **< 50 MiB** | 硬上限 80 MiB（超出触发 GC） |

### 8.2 CPU 预算

| 状态 | CPU 占用 | 说明 |
|------|---------|------|
| 空闲（无日志写入） | < 0.1% | inotify 阻塞等待，零轮询 |
| 正常流量（100 req/s） | < 1% | 解析 + 聚合极轻量 |
| 攻击高峰（10,000 req/s） | < 5% | 多 worker 并行，nftables 批量 |
| Web 面板访问 | < 2% | 静态文件服务，无动态渲染 |
| 数据库更新 | < 3%（短暂） | 每天一次，持续 < 10 秒 |

### 8.3 磁盘预算

| 文件 | 大小 | 说明 |
|------|------|------|
| bulwark 二进制 | ~25 MiB | 含前端静态资源 |
| ip2region_v4.xdb | ~11 MiB | IPv4 数据库 |
| ip2region_v6.xdb | ~6 MiB | IPv6 数据库 |
| bbolt 数据文件 | < 10 MiB | 封禁/信誉/配置/指标 |
| 日志文件 | < 5 MiB | 自动轮转，保留 7 天 |
| **总计** | **< 60 MiB** | |

### 8.4 资源限制配置

```yaml
# 资源控制（可在 Web 面板调整）
resource:
  max_memory_mb: 80        # 内存硬上限（超出触发强制 GC + LRU 淘汰）
  max_cpu_percent: 10      # CPU 软上限（超出降低 worker 数）
  max_ips_tracked: 50000   # 滑动窗口最大 IP 数（超出淘汰最久未活动）
  max_ban_entries: 100000  # 最大封禁条目（超出拒绝新封禁并告警）
  gc_target_percent: 50    # Go GC 目标（GOGC）
  worker_count: 0          # 解析 worker 数（0 = 自动 = min(CPU, 4)）
```

---

## 九、配置文件设计

### 9.1 主配置文件（config.yaml）

```yaml
# 二进制部署: /etc/bulwark/config.yaml
# Docker 部署: /config/config.yaml
# 磐盾（Bulwark）配置文件
# 所有配置均可通过 Web 面板修改，无需手动编辑

# === 基础配置 ===
server:
  listen: "127.0.0.1:9090"    # Web 面板监听地址（默认仅本地）
  auth_user: "admin"           # Basic Auth 用户名
  auth_pass: ""                # Basic Auth 密码（首次启动自动生成并显示）
  tls: false                   # 是否启用 HTTPS

# === 日志监控 ===
log:
  directories:                 # 日志目录列表（支持多个）
    - "/var/log/nginx"         # 二进制部署：宿主机绝对路径
    # - "/logs/nginx"          # Docker 部署：容器内挂载路径
    # - "/logs/npm"            # Docker + NPM 场景
  format: "auto"              # auto / nginx_combined / apache_combined / npm_standard / npm_proxy
  max_file_size_mb: 500       # 单文件最大处理大小
  include_rotated: true       # 是否包含轮转文件

# === 检测配置 ===
detection:
  window: "2h"                # 检测窗口
  adaptive_threshold: true    # 是否启用自适应阈值
  reputation:
    enabled: true             # 是否启用信誉评分
    half_life: "24h"          # 衰减半衰期
    initial_score: 100        # 初始分数
  chain_detection:
    enabled: true             # 是否启用攻击链关联
    window: "10m"             # 关联时间窗口

# === 封禁配置 ===
ban:
  default_ttl: "72h"          # 默认封禁时长
  max_ttl: "0"                # 最大封禁时长（0 = 永久）
  firewall:
    backend: "auto"           # auto / nftables / iptables
    chain: "DOCKER-USER"      # 防火墙链
    table: "bulwark"           # nftables 表名
    batch_size: 50            # 批量提交大小
    flush_interval: "100ms"   # 最大等待时间
  segment_ban:
    enabled: true             # 是否启用段封禁
    prefix_v4: 24             # IPv4 段前缀
    threshold: 3              # 触发段封禁的 IP 数
    ttl: "1h"                 # 段封禁时长

# === 白名单 ===
whitelist:
  builtin:                    # 内置白名单（不可删除）
    - "127.0.0.1"
    - "::1"
  custom: []                  # 自定义白名单（IP 或 CIDR）
  file: "/etc/bulwark/whitelist.txt"  # 白名单文件（每行 IP 或 CIDR，# 注释）

# === 规则配置 ===
rules:
  file: "/etc/bulwark/rules.yaml"     # 规则文件
  auto_reload: true                     # 文件变更自动重载
  preset: "default"                     # 预设规则包：default / wordpress / api / strict

# === IP 归属地 ===
geo:
  engine: "ip2region"         # 归属地引擎
  data_dir: "/var/lib/bulwark/geo"    # xdb 数据目录
  cache_mode: "vindex"        # file / vindex / memory
  auto_update:
    enabled: true             # 是否自动更新
    interval: "24h"           # 更新间隔
    source: "github"          # 更新源：github / custom
    custom_url: ""            # 自定义下载地址
  policy:
    blocked_countries: []     # 禁止访问的国家（ISO alpha-2）
    suspicious_countries: []  # 高嫌疑国家（信誉初始分降低）

# === 性能配置 ===
performance:
  workers: 0                  # 解析 worker 数（0 = 自动）
  max_memory_mb: 80           # 内存上限
  max_ips: 50000              # 最大跟踪 IP 数
  gc_percent: 50              # GC 激进程度

# === 持久化 ===
storage:
  data_dir: "/var/lib/bulwark"        # 二进制部署数据目录
  # data_dir: "/data"                  # Docker 部署数据目录
  backup:
    enabled: true
    interval: "24h"
    keep: 7                   # 保留天数

# === 日志（磐盾自身运行日志）===
logging:
  level: "info"               # debug / info / warn / error
  file: "/var/log/bulwark/bulwark.log"  # 二进制部署日志文件
  # file: ""                           # Docker 部署可置空，输出到 stdout
  stdout: false               # Docker 模式自动设为 true
  max_size_mb: 10
  max_age_days: 7
  compress: true
```

### 9.2 环境变量覆盖（Docker 部署优先）

所有配置项均可通过环境变量覆盖，Docker 部署时特别有用：

| 环境变量 | 对应配置 | 默认值 | 说明 |
|---------|---------|--------|------|
| `BULWARK_CONFIG` | 配置文件路径 | /etc/bulwark/config.yaml | Docker: /config/config.yaml |
| `BULWARK_DATA` | storage.data_dir | /var/lib/bulwark | Docker: /data |
| `BULWARK_LOGS` | log.directories | 自动发现 | Docker: /logs 下子目录 |
| `BULWARK_GEO` | geo.data_dir | {data_dir}/geo | Docker: /data/geo |
| `BULWARK_WEB_LISTEN` | server.listen | 127.0.0.1:9090 | Docker 可设 0.0.0.0:9090 |
| `BULWARK_FIREWALL_CHAIN` | ban.firewall.chain | 自动检测 | DOCKER-USER 或 INPUT |
| `BULWARK_FIREWALL_BACKEND` | ban.firewall.backend | auto | nftables / iptables |
| `BULWARK_LOG_LEVEL` | logging.level | info | debug/info/warn/error |
| `BULWARK_DOCKER` | 强制 Docker 模式 | 自动检测 | 设为 1 强制 |
| `TZ` | 时区 | UTC | 建议 Asia/Shanghai |

```go
// 配置加载优先级（从高到低）：
// 1. 环境变量（BULWARK_* 前缀）
// 2. 配置文件（config.yaml）
// 3. 内置默认值
// Docker 部署时环境变量由 docker-compose.yaml 或 docker run -e 提供，
// 二进制部署时主要依赖配置文件，环境变量作为临时覆盖手段。
func LoadConfig() (*Config, error) {
    // 检测部署模式
    mode := DetectDeployMode()

    // 根据模式确定默认路径
    var defaultConfigPath, defaultDataDir string
    switch mode {
    case ModeDocker:
        defaultConfigPath = "/config/config.yaml"
        defaultDataDir = "/data"
    case ModeBinary:
        defaultConfigPath = "/etc/bulwark/config.yaml"
        defaultDataDir = "/var/lib/bulwark"
    }

    // 环境变量覆盖默认路径
    configPath := envOr("BULWARK_CONFIG", defaultConfigPath)
    dataDir := envOr("BULWARK_DATA", defaultDataDir)

    // 加载配置文件
    cfg := DefaultConfig()
    cfg.Storage.DataDir = dataDir
    if err := loadYAML(configPath, cfg); err != nil && !os.IsNotExist(err) {
        return nil, err
    }

    // 环境变量最终覆盖
    applyEnvOverrides(cfg)

    // Docker 模式自动调整
    if mode == ModeDocker {
        cfg.Logging.Stdout = true
        if cfg.Server.Listen == "127.0.0.1:9090" {
            // Docker 内默认监听所有接口（通过 host 网络或端口映射控制暴露）
            cfg.Server.Listen = "0.0.0.0:9090"
        }
        // 自动发现 /logs 下的子目录作为日志源
        if len(cfg.Log.Directories) == 0 {
            cfg.Log.Directories = discoverDockerLogs("/logs")
        }
    }

    return cfg, nil
}
```

---

## 十、目录结构

### 10.1 二进制部署目录

```
/usr/local/bin/
└── bulwark                           # 单二进制（含 Web 前端资源）

/etc/bulwark/
├── config.yaml                       # 主配置文件
├── rules.yaml                        # 检测规则（可 Web 编辑）
└── whitelist.txt                     # 白名单文件（每行 IP/CIDR）

/var/lib/bulwark/
├── data.db                           # bbolt 数据库（封禁/信誉/指标）
├── geo/
│   ├── ip2region_v4.xdb             # IPv4 归属地数据库
│   ├── ip2region_v6.xdb             # IPv6 归属地数据库
│   └── version.json                  # 数据库版本信息
└── backup/                           # 自动备份

/var/log/bulwark/
└── bulwark.log                      # 运行日志

/etc/systemd/system/
└── bulwark.service                  # systemd 服务单元
```

### 10.2 Docker 部署目录

```
镜像内部（只读）：
/app/
├── bulwark                           # 主程序二进制
└── geo/                              # 预置 xdb 数据库（构建时下载）
    ├── ip2region_v4.xdb
    └── ip2region_v6.xdb

宿主机挂载卷：
/config/            → 宿主机 /etc/bulwark 或自定义路径
├── config.yaml                       # 主配置
├── rules.yaml                        # 规则
└── whitelist.txt                     # 白名单

/data/              → 宿主机持久化卷
├── data.db                           # bbolt 数据库
├── geo/                              # xdb 更新后存储于此（覆盖镜像预置）
│   ├── ip2region_v4.xdb
│   ├── ip2region_v6.xdb
│   └── version.json
└── backup/                           # 自动备份

/logs/              → 宿主机日志目录（只读挂载）
├── nginx/                            # 例如 -v /var/log/nginx:/logs/nginx:ro
├── npm/                              # 例如 -v /root/proxy-manager/data/logs:/logs/npm:ro
└── apache2/                          # 例如 -v /var/log/apache2:/logs/apache2:ro
```

> **设计要点**：配置和数据通过卷持久化，容器重建/升级不丢失状态；日志目录以只读挂载，磐盾不修改源日志。

---

## 十一、systemd 服务

```ini
[Unit]
Description=Bulwark(磐盾) - 高性能 Web 应用防护系统
Documentation=https://github.com/{org}/bulwark
After=network.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=/usr/local/bin/bulwark daemon
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=5s

# 资源限制
MemoryMax=128M
CPUQuota=20%
TasksMax=32

# 安全加固
NoNewPrivileges=false          # 需要 root 操作 nftables
ProtectSystem=strict
ReadWritePaths=/etc/bulwark /var/lib/bulwark /var/log/bulwark
ProtectHome=read-only
PrivateTmp=true

# 能力（仅保留防火墙操作所需）
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH

[Install]
WantedBy=multi-user.target
```

---

## 十二、Docker 部署设计

### 12.1 Dockerfile（多阶段构建）

```dockerfile
#==============================================================
# 磐盾（Bulwark）Docker 镜像
# 多阶段构建：编译阶段 + 运行阶段，最终镜像极小
#==============================================================

# === 阶段 1：编译 Go 二进制 ===
FROM golang:1.23-alpine AS builder

# 安装编译依赖
RUN apk add --no-cache git upx

WORKDIR /src

# 依赖缓存层（利用 Docker 构建缓存）
COPY go.mod go.sum ./
RUN go mod download

# 复制源码并编译
COPY . .

# 编译前端静态资源（如有）
# RUN cd web && npm ci && npm run build

# 构建二进制（静态链接，无 CGO）
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /bulwark ./cmd/bulwark

# UPX 压缩（减小体积约 60%）
RUN upx --best --lzma /bulwark

# === 阶段 2：下载 ip2region 数据库 ===
FROM alpine:3.20 AS geo-downloader

RUN apk add --no-cache curl

# 下载最新 xdb 数据库（构建时固定，运行时可自动更新）
RUN mkdir -p /geo && \
    curl -fsSL -o /geo/ip2region_v4.xdb \
      "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb" && \
    curl -fsSL -o /geo/ip2region_v6.xdb \
      "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb"

# === 阶段 3：最终运行镜像 ===
FROM alpine:3.20

# 中文 locale 支持（Web 面板中文显示）
RUN apk add --no-cache \
    ca-certificates \
    tzdata \
    nftables \
    iptables \
    ip6tables \
    && rm -rf /var/cache/apk/*

# 创建非 root 用户（实际运行需要 NET_ADMIN，但文件权限用 bulwark 用户）
RUN addgroup -S bulwark && adduser -S bulwark -G bulwark

# 复制编译产物
COPY --from=builder /bulwark /app/bulwark
COPY --from=geo-downloader /geo/ /app/geo/

# 复制入口脚本
COPY docker/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

# 创建挂载点
VOLUME ["/config", "/data", "/logs"]

# Web 面板端口
EXPOSE 9090

# 健康检查
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD /app/bulwark healthcheck || exit 1

# 环境变量默认值
ENV TZ=Asia/Shanghai \
    BULWARK_CONFIG=/config/config.yaml \
    BULWARK_DATA=/data \
    BULWARK_LOGS=/logs \
    BULWARK_GEO=/data/geo \
    BULWARK_WEB_LISTEN=0.0.0.0:9090

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["daemon"]
```

### 12.2 docker-compose.yaml

```yaml
# 磐盾（Bulwark）Docker Compose 配置
# 使用方法：
#   1. 修改下方 volumes 中的日志路径为实际环境
#   2. docker compose up -d
#   3. 访问 http://localhost:9090

services:
  bulwark:
    image: ghcr.io/{org}/bulwark:latest
    container_name: bulwark
    restart: unless-stopped

    # === 网络模式 ===
    # host 模式：直接使用宿主机网络栈，可操作宿主机 nftables/iptables
    # 这是封禁功能正常工作的必要条件
    network_mode: host

    # === 权限 ===
    # NET_ADMIN: 操作 nftables/iptables 规则
    # NET_RAW: 读取网络统计信息
    cap_add:
      - NET_ADMIN
      - NET_RAW
    # 不使用 privileged，最小权限原则
    security_opt:
      - no-new-privileges:false

    # === 卷挂载 ===
    volumes:
      # 配置文件（持久化，可编辑）
      - ./bulwark-config:/config
      # 数据目录（封禁状态、信誉分、xdb 更新）
      - bulwark-data:/data
      # 日志目录（只读挂载，按实际环境修改）
      - /var/log/nginx:/logs/nginx:ro
      # - /var/log/apache2:/logs/apache2:ro
      # - /root/proxy-manager/data/logs:/logs/npm:ro
      # - /opt/nginx/logs:/logs/nginx:ro

    # === 环境变量 ===
    environment:
      - TZ=Asia/Shanghai
      # 防火墙链（Docker 端口映射用 DOCKER-USER，裸机用 INPUT）
      - BULWARK_FIREWALL_CHAIN=DOCKER-USER
      # Web 面板监听地址（host 模式下建议仅本地）
      - BULWARK_WEB_LISTEN=127.0.0.1:9090
      # 日志级别
      - BULWARK_LOG_LEVEL=info

    # === 资源限制 ===
    deploy:
      resources:
        limits:
          memory: 128M
          cpus: '0.20'
        reservations:
          memory: 32M
          cpus: '0.05'

    # === 健康检查 ===
    healthcheck:
      test: ["CMD", "/app/bulwark", "healthcheck"]
      interval: 30s
      timeout: 5s
      start_period: 10s
      retries: 3

volumes:
  bulwark-data:
    driver: local
```

### 12.3 入口脚本（entrypoint.sh）

```bash
#!/bin/sh
#==============================================================
# 磐盾（Bulwark）Docker 入口脚本
# 职责：初始化环境 → 检测宿主机防火墙 → 启动主程序
#==============================================================
set -e

# --- 初始化数据目录 ---
mkdir -p /data/geo /data/backup

# --- 复制预置 xdb 到数据卷（仅首次，后续由自动更新维护） ---
if [ ! -f /data/geo/ip2region_v4.xdb ]; then
    cp /app/geo/ip2region_v4.xdb /data/geo/
    echo "[初始化] 已复制 IPv4 归属地数据库"
fi
if [ ! -f /data/geo/ip2region_v6.xdb ]; then
    cp /app/geo/ip2region_v6.xdb /data/geo/
    echo "[初始化] 已复制 IPv6 归属地数据库"
fi

# --- 生成默认配置（仅首次） ---
if [ ! -f /config/config.yaml ]; then
    /app/bulwark config init --output /config/config.yaml
    echo "[初始化] 已生成默认配置: /config/config.yaml"
fi
if [ ! -f /config/rules.yaml ]; then
    /app/bulwark rules init --output /config/rules.yaml
    echo "[初始化] 已生成默认规则: /config/rules.yaml"
fi

# --- 检测宿主机防火墙可用性 ---
# Docker 容器通过 host 网络 + NET_ADMIN 操作宿主机防火墙
if nft list ruleset >/dev/null 2>&1; then
    echo "[检测] 宿主机防火墙: nftables 可用"
    export BULWARK_FIREWALL_BACKEND=${BULWARK_FIREWALL_BACKEND:-nftables}
elif iptables -L >/dev/null 2>&1; then
    echo "[检测] 宿主机防火墙: iptables 可用"
    export BULWARK_FIREWALL_BACKEND=${BULWARK_FIREWALL_BACKEND:-iptables}
else
    echo "[警告] 无法检测宿主机防火墙，封禁功能可能不可用"
    echo "[提示] 请确保使用 --network host 和 --cap-add NET_ADMIN"
fi

# --- 检测日志目录 ---
LOG_COUNT=$(find /logs -name '*access.log*' -type f 2>/dev/null | wc -l)
if [ "$LOG_COUNT" -eq 0 ]; then
    echo "[警告] /logs 下未发现访问日志文件"
    echo "[提示] 请检查 docker-compose.yaml 中的日志卷挂载路径"
else
    echo "[检测] 发现 ${LOG_COUNT} 个日志文件"
fi

# --- 启动主程序 ---
echo "[启动] 磐盾 Bulwark Docker 模式"
exec /app/bulwark "$@"
```

### 12.4 Docker 与二进制部署的差异处理

```go
// 部署模式检测 - 程序启动时自动判断运行环境
type DeployMode int

const (
    ModeBinary DeployMode = iota  // 二进制部署（systemd 管理）
    ModeDocker                    // Docker 容器部署
)

// 自动检测逻辑：
// 1. 存在 /.dockerenv 文件 → Docker
// 2. /proc/1/cgroup 含 "docker" 或 "containerd" → Docker
// 3. 环境变量 BULWARK_DOCKER=1 → Docker
func DetectDeployMode() DeployMode {
    if _, err := os.Stat("/.dockerenv"); err == nil {
        return ModeDocker
    }
    if os.Getenv("BULWARK_DOCKER") == "1" {
        return ModeDocker
    }
    // 检查 cgroup
    data, _ := os.ReadFile("/proc/1/cgroup")
    if strings.Contains(string(data), "docker") ||
       strings.Contains(string(data), "containerd") {
        return ModeDocker
    }
    return ModeBinary
}

// 根据部署模式调整行为：
// | 行为 | 二进制模式 | Docker 模式 |
// // |------|---------|----------|
// | 配置路径 | /etc/bulwark/config.yaml | /config/config.yaml |
// | 数据路径 | /var/lib/bulwark/ | /data/ |
// | 日志路径 | 配置中的绝对路径 | /logs/ 下的挂载目录 |
// | xdb 路径 | /var/lib/bulwark/geo/ | /data/geo/ |
// | 服务管理 | systemd (start/stop/reload) | 容器生命周期 (docker restart) |
// | 日志输出 | 文件 + syslog | stdout + 可选文件 |
// | 防火墙 | 直接操作 | 通过 host 网络 + NET_ADMIN |
// | 安装/卸载 | bulwark install/uninstall | docker compose up/down |
// | 升级 | 替换二进制 + systemctl restart | docker compose pull + up -d |
// | 开机自启 | systemd WantedBy | restart: unless-stopped |
```

### 12.5 Docker 部署注意事项

| 要点 | 说明 |
|------|------|
| **必须 host 网络** | 封禁功能需要操作宿主机防火墙，bridge 网络无法实现 |
| **必须 NET_ADMIN** | nftables/iptables 操作需要此 capability |
| **日志只读挂载** | 磐盾不修改源日志，`:ro` 防止意外写入 |
| **数据卷持久化** | 封禁状态、信誉分、xdb 更新必须持久化，否则容器重建后丢失 |
| **时区一致** | 建议 `TZ` 与宿主机一致，避免日志时间解析偏差 |
| **inotify 限制** | Docker 默认继承宿主机 inotify 限制，大量日志文件时可能需调整 |
| **升级流程** | `docker compose pull && docker compose up -d`，数据卷保留 |
| **回滚** | `docker compose down && 切换镜像 tag && up -d` |

### 12.6 Docker 与 NPM（Nginx Proxy Manager）协同部署

```yaml
# 典型场景：磐盾 + NPM 在同一台服务器
# 磐盾监控 NPM 的访问日志，封禁写入 DOCKER-USER 链

services:
  # Nginx Proxy Manager
  npm:
    image: jc21/nginx-proxy-manager:latest
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
      - "81:81"
    volumes:
      - npm-data:/data
      - npm-letsencrypt:/etc/letsencrypt

  # 磐盾防护
  bulwark:
    image: ghcr.io/derkechen/bulwark:latest
    restart: unless-stopped
    network_mode: host          # 必须 host 才能操作 DOCKER-USER 链
    cap_add:
      - NET_ADMIN
      - NET_RAW
    volumes:
      - ./bulwark-config:/config
      - bulwark-data:/data
      # 挂载 NPM 的日志目录（只读）
      - npm-data:/logs/npm:ro   # NPM 日志在 /data/logs/ 下
    environment:
      - TZ=Asia/Shanghai
      - BULWARK_FIREWALL_CHAIN=DOCKER-USER
      - BULWARK_LOGS=/logs/npm
    depends_on:
      - npm

volumes:
  npm-data:
  npm-letsencrypt:
  bulwark-data:
```

### 12.7 Docker 镜像构建与发布

```yaml
# .github/workflows/docker-publish.yml
# CI/CD 自动构建并发布 Docker 镜像

name: 构建并发布 Docker 镜像

on:
  push:
    tags: ['v*']

jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
    strategy:
      matrix:
        platform: [linux/amd64, linux/arm64]
    steps:
      - uses: actions/checkout@v4

      - name: 设置 QEMU（跨架构构建）
        uses: docker/setup-qemu-action@v3

      - name: 设置 Docker Buildx
        uses: docker/setup-buildx-action@v3

      - name: 登录 GitHub Container Registry
        uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}

      - name: 构建并推送
        uses: docker/build-push-action@v5
        with:
          context: .
          platforms: linux/amd64,linux/arm64
          push: true
          tags: |
            ghcr.io/derkechen/bulwark:latest
            ghcr.io/derkechen/bulwark:${{ github.ref_name }}
          cache-from: type=gha
          cache-to: type=gha,mode=max
```

**镜像体积目标**：

| 组件 | 大小 |
|------|------|
| Alpine 基础层 | ~7 MiB |
| nftables + iptables | ~5 MiB |
| bulwark 二进制（UPX） | ~10 MiB |
| ip2region xdb | ~17 MiB |
| **总计** | **~39 MiB** |

---

## 十三、安全设计

### 13.1 Web 面板安全

| 措施 | 说明 |
|------|------|
| 默认仅本地监听 | 127.0.0.1:9090，不暴露公网 |
| Basic Auth | 首次启动生成随机密码 |
| 可选 TOTP | 二次验证（Google Authenticator） |
| CSRF Token | 所有写操作携带 |
| 速率限制 | 登录接口 5 次/分钟 |
| 会话超时 | 30 分钟无操作自动登出 |
| HTTPS | 可选自签证书或 Let's Encrypt |

### 13.2 防火墙安全

| 措施 | 说明 |
|------|------|
| 白名单优先 | 任何封禁操作前先检查白名单 |
| 原子提交 | nftables 事务，失败自动回滚 |
| 规则归属标记 | 每条规则带 comment 标识，stop 时精确清理 |
| 不 flush 共享链 | 只操作自己的 set，不影响其他规则 |
| 最大条目限制 | 防止误操作导致万级封禁 |

### 13.3 数据安全

| 措施 | 说明 |
|------|------|
| 文件权限 0600 | 数据库和配置仅 root 可读 |
| 目录权限 0700 | 数据目录封闭 |
| 无明文密码 | Web 认证密码 bcrypt 哈希存储 |
| 日志脱敏 | 运行日志不记录完整 URI（可能含敏感参数） |
| 备份加密 | 可选 AES-256 加密备份文件 |

### 13.4 Docker 安全

| 措施 | 说明 |
|------|------|
| 最小权限 | 仅 NET_ADMIN + NET_RAW，不使用 --privileged |
| 只读日志挂载 | 日志卷使用 `:ro`，防止容器内篡改宿主机日志 |
| 非 root 文件 | 镜像内文件属于 bulwark 用户，仅数据卷需 root 写 |
| 镜像签名 | cosign 签名验证，防止篡改 |
| 定期扫描 | Trivy 扫描镜像漏洞，CI 中自动执行 |
| 网络隔离 | Web 面板默认仅监听 127.0.0.1，不暴露公网 |
| 健康检查 | 异常时自动重启，不会静默失败 |

---

## 十四、测试策略

### 14.1 单元测试

```
内部包测试（go test ./...）：
- 解析引擎：6 种日志格式 × 正常/异常/边界用例
- 信誉引擎：衰减计算、分级响应、并发安全
- 滑动窗口：过期清理、LRU 淘汰、计数准确性
- 攻击链：模式匹配、时间窗口、置信度计算
- ip2region：IPv4/IPv6 查询、边界 IP、无效 IP
- 白名单：CIDR 匹配、IPv6 规范化、热更新
- nftables：规则生成、批量提交、回滚
```

### 14.2 集成测试

```
- 完整扫描流程：日志写入 → 检测 → 封禁 → 解封
- 日志轮转：rename / copytruncate / 新文件发现
- 配置热加载：修改规则 → 即时生效验证
- Web API：所有接口的请求/响应验证
- 资源限制：模拟 10 万 IP，验证内存不超限
- Docker 部署：容器启动 → 日志挂载 → 检测 → 封禁宿主机 IP → 重启恢复
- Docker 升级：旧版容器 → 新版镜像 → 数据卷兼容 → 状态保留
```

### 14.3 性能基准测试

```
- 解析吞吐：目标 > 500 万行/秒（4 worker）
- 检测延迟：目标 < 100ms（从日志写入到封禁生效）
- 内存占用：目标 < 50 MiB（10,000 活跃 IP）
- 封禁吞吐：目标 > 10,000 IP/秒（nftables 批量）
- 归属地查询：目标 < 50 μs/次（vIndex 模式）
- Web 响应：目标 < 50ms（面板页面加载）
```

### 14.4 兼容性测试

```
- Linux 发行版：Ubuntu 20.04+、Debian 11+、CentOS 8+、Alpine 3.15+
- 内核版本：5.4+（inotify + nftables 最低要求）
- 架构：amd64、arm64
- 防火墙：nftables（主要）、iptables-nft（兼容）、iptables-legacy（降级）
- 日志格式：Nginx combined、Apache common/combined/vhost、NPM standard/proxy
- 部署模式：二进制 + systemd、Docker + host 网络、Docker Compose
- Docker 版本：Docker 20.10+、Docker Compose v2+
- 容器场景：纯 Docker 宿主机、Docker + NPM、Docker + 裸机 Nginx 混合
```

---

## 十五、开发路线图

### Phase 1：核心引擎（4 周）

- [ ] Go 项目骨架 + CI/CD
- [ ] inotify 日志监听器 + 文件游标
- [ ] 6 种格式并行解析引擎
- [ ] 内存滑动窗口聚合器
- [ ] nftables 批量执行器（含 iptables 兼容层）
- [ ] bbolt 持久化层
- [ ] 基础 CLI（daemon/start/stop/status）
- [ ] 部署模式自动检测（二进制/Docker）

### Phase 2：智能防护（3 周）

- [ ] IP 信誉评分引擎
- [ ] 攻击链关联检测
- [ ] 自适应阈值
- [ ] 行为分析规则（侦察链、字典攻击、协议违规）
- [ ] 分级响应（限速 → 临时封禁 → 永久封禁 → 段封禁）
- [ ] 规则热更新机制

### Phase 3：ip2region 集成（1 周）

- [ ] xdb 查询引擎（IPv4 + IPv6）
- [ ] vIndex 缓存模式
- [ ] 定时更新器（GitHub 拉取）
- [ ] 地域策略（国家/地区级防护）
- [ ] CLI geo 命令

### Phase 4：Web 面板（3 周）

- [ ] Vue 3 前端框架 + TailwindCSS
- [ ] 仪表盘（概览、趋势图、攻击分布）
- [ ] 封禁管理（列表、搜索、解封、手动封禁）
- [ ] 观察列表
- [ ] 规则管理（可视化编辑、测试、预设包）
- [ ] 归属地（状态、更新、查询、策略）
- [ ] 系统配置（所有配置项表单化）
- [ ] 诊断页面
- [ ] 认证（Basic Auth + TOTP）
- [ ] embed 静态资源进二进制

### Phase 5：部署与易用性（2 周）

- [ ] 一键安装脚本（二进制模式：自动发现 + 零配置）
- [ ] systemd 服务 + 资源限制
- [ ] Dockerfile 多阶段构建（amd64 + arm64）
- [ ] docker-compose.yaml 模板（含 NPM 协同场景）
- [ ] entrypoint.sh（自动初始化 + 防火墙检测）
- [ ] GitHub Actions 自动构建并发布镜像（ghcr.io）
- [ ] CLI 命令行工具
- [ ] 配置热加载
- [ ] 自动备份/恢复
- [ ] 自愈机制（防火墙重启恢复、权限修复、容器重启恢复规则）

### Phase 6：测试与发布（2 周）

- [ ] 单元测试（覆盖率 > 85%）
- [ ] 集成测试（含 Docker 部署测试）
- [ ] 性能基准测试
- [ ] 多发行版 + Docker 兼容性测试
- [ ] 安全审计（含镜像漏洞扫描）
- [ ] 文档（中文 README、配置说明、Docker 部署指南）
- [ ] v2.0.0 发布（二进制 + Docker 镜像同时发布）

**总计：约 15 周**

---

## 十六、与 v1.0 对比总结

| 维度 | v1.0（Bash） | v2.0（Go） | 提升 |
|------|-------------|-----------|------|
| **性能** | | | |
| 解析吞吐 | 47,000 行/秒 | > 5,000,000 行/秒 | 100x+ |
| 检测延迟 | 0-60 秒 | < 100 毫秒 | 600x |
| 封禁速度 | ~5 ms/IP | ~0.05 ms/IP（批量） | 100x |
| 规则容量 | ~10 条 iptables | 100,000+ nftables set | 10,000x |
| **防护** | | | |
| 检测维度 | 11 项静态规则 | 40+ 项 + 行为分析 + 信誉 | 4x+ |
| 决策方式 | 固定阈值 | 信誉评分 + 攻击链 + 自适应 | 质变 |
| 响应手段 | 仅 DROP | 限速/临时封/长期封/段封 | 5 级 |
| 归属地 | ip-api 在线（45次/分） | ip2region 离线（无限） | 质变 |
| 规则更新 | 重启生效 | 热加载即时生效 | 质变 |
| **易用** | | | |
| 管理方式 | 纯 CLI | Web 面板 + CLI | 质变 |
| 安装配置 | 手工编辑 conf | 一键安装 + 自动发现 | 100x |
| 规则编辑 | 手写正则 | 可视化表单 + 实时测试 | 50x |
| 状态查看 | 文本输出 | 图表 + 趋势 + 地图 | 质变 |
| **部署** | | | |
| 部署方式 | 仅二进制 + cron | 二进制 + Docker 双模式 | 质变 |
| 服务管理 | cron + 手动 | systemd / Docker restart | 自动化 |
| 升级 | 手动替换文件 | 替换二进制 / docker pull | 一键 |
| 跨架构 | 仅当前系统 | amd64 + arm64 多架构镜像 | 通用 |
| **资源** | | | |
| 常驻内存 | N/A（非常驻） | < 50 MiB | 极轻 |
| 空闲 CPU | 周期性峰值 | < 0.1% | 极低 |
| 磁盘占用 | < 5 MiB | < 60 MiB（含 xdb） | 可控 |
| 外部依赖 | awk/grep/find/sort... | 无（单二进制 / 单镜像） | 零依赖 |

---

## 十七、风险与缓解

| 风险 | 影响 | 缓解措施 |
|------|------|--------|
| nftables 在旧内核不可用 | 无法封禁 | 自动降级到 iptables-nft 或 iptables-legacy |
| inotify watch 数量限制 | 无法监控所有文件 | 自动调整 fs.inotify.max_user_watches |
| ip2region 数据过时 | 归属地不准 | 定时更新 + 手动刷新 + 标注数据日期 |
| Go 二进制体积较大 | 下载慢 | UPX 压缩（25 MiB → ~10 MiB） |
| 内存泄漏 | OOM | MemoryMax 限制 + LRU 淘汰 + 监控告警 |
| Web 面板被攻击 | 管理面暴露 | 默认仅本地 + 认证 + 速率限制 |
| Docker 容器无 NET_ADMIN | 封禁失效 | entrypoint 检测并明确报错，文档强调必须 host + cap_add |
| Docker 日志卷路径错误 | 无法检测 | entrypoint 启动时检查 /logs 下是否有文件，无则警告 |
| 容器重启后规则丢失 | 防护空窗期 | 启动时自动从 bbolt 恢复所有未过期封禁规则 |
| Docker 升级后数据不兼容 | 状态损坏 | 数据库带版本号，升级时自动迁移 schema |
| 多架构镜像构建失败 | arm64 不可用 | CI 中 QEMU 跨架构构建 + 发布前验证 |

---

## 十八、项目命名与重构

### 18.1 项目命名

| 项目 | 内容 |
|------|------|
| **英文名称** | **Bulwark** （防御壁垒，专业、易记、适合 CLI 命令） |
| **中文名称** | **磐盾** （磐石之盾，坚不可摧的防护） |
| CLI 命令 | `bulwark` |
| 配置路径 | `/etc/bulwark/` |
| 数据路径 | `/var/lib/bulwark/` |
| 日志路径 | `/var/log/bulwark/` |
| systemd 服务 | `bulwark.service` |
| Docker 镜像 | `ghcr.io/{org}/bulwark` |
| nftables 表名 | `table inet bulwark` |
| 环境变量前缀 | `BULWARK_*` |
| Go module | `github.com/{org}/bulwark` |
| Web 面板标题 | 磐盾防护面板 |

### 18.3 新仓库初始化流程

```bash
# 1. 创建全新仓库（不 fork、不 clone 原项目）
mkdir bulwark && cd bulwark
git init

# 2. 初始化 Go 项目
go mod init github.com/{org}/bulwark

# 3. 创建项目骨架
mkdir -p cmd/bulwark internal/{engine,firewall,geo,web,config,store} \
         web/frontend docker deploy/systemd scripts tests docs

# 4. 添加基础文件
touch README.md LICENSE CHANGELOG.md Makefile Dockerfile docker-compose.yaml

# 5. 首次提交
git add -A && git commit -m "feat: 初始化磐盾（Bulwark）项目"
```

### 18.4 新项目标识设计方向

| 元素 | 设计方向 |
|------|----------|
| Logo | 盾牌 + 岩石纹理，简约线条风格，单色可用 |
| 主色调 | 深青蓝 (#1a5276) + 石灰色 (#7f8c8d)，传达稳重、可靠 |
| 标语 | 「磐石之盾，御敌于无形」 |
| Web 面板风格 | 深色主题为主，简洁数据可视化，中文界面 |
| 文档风格 | 简洁实用，快速开始优先，中文为主 |

---

*文档版本：v2.0-design-2.0*
*最后更新：2026-12-26*
*适用项目：磐盾（Bulwark）— Linux 单机高性能 Web 应用防护系统*
*部署模式：二进制（systemd）+ Docker（host 网络）*
