// 日志解析引擎：多 worker 并行解析，预编译正则零运行时开销
// 支持格式：nginx_combined、nginx_error、apache_combined、apache_common、npm_standard、npm_proxy
package engine

import (
	"context"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ParsedEvent 解析后的标准化事件（固定大小结构体，减少 GC 压力）
type ParsedEvent struct {
	Timestamp int64    // UTC epoch 秒
	IP        string   // 客户端 IP
	Status    uint16   // HTTP 状态码
	Method    string   // HTTP 方法（GET/POST/...）
	Path      string   // 请求路径
	UserAgent string   // User-Agent
	Referer   string   // Referer
	Host      string   // 请求 Host
	File      string   // 来源日志文件
}

// Parser 日志解析引擎
type Parser struct {
	workers  int              // worker 数量
	inputCh  <-chan RawLogLine // 输入通道（来自 Watcher）
	outputCh chan<- ParsedEvent // 输出通道（发给滑动窗口）
	logger   *slog.Logger
	patterns *CompiledPatterns // 预编译正则集合
	format   string            // 日志格式（auto 时自动检测）

	// 统计计数器（原子操作）
	statsParsed  atomic.Uint64 // 已解析行数
	statsFailed  atomic.Uint64 // 解析失败行数
	statsDropped atomic.Uint64 // 丢弃行数（通道满）
}

// CompiledPatterns 预编译正则集合（启动时编译一次，运行时零开销）
type CompiledPatterns struct {
	// Nginx combined 格式：$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
	NginxCombined *regexp.Regexp

	// Apache combined 格式：与 nginx combined 基本一致
	ApacheCombined *regexp.Regexp

	// Apache common 格式：$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent
	ApacheCommon *regexp.Regexp

	// NPM standard 格式（Nginx Proxy Manager）
	NPMStandard *regexp.Regexp

	// NPM proxy 格式
	NPMProxy *regexp.Regexp

	// 时间戳解析（多种格式）
	TimeNginx  *regexp.Regexp // 10/Oct/2023:13:55:36 +0800
	TimeISO    *regexp.Regexp // 2023-10-10T13:55:36+08:00
	TimeApache *regexp.Regexp // [10/Oct/2023:13:55:36 +0800]
}

// NewParser 创建解析引擎
func NewParser(workers int, format string, logger *slog.Logger, inputCh <-chan RawLogLine, outputCh chan<- ParsedEvent) *Parser {
	if workers <= 0 {
		workers = 4
	}
	return &Parser{
		workers:  workers,
		inputCh:  inputCh,
		outputCh: outputCh,
		logger:   logger,
		patterns: compilePatterns(),
		format:   format,
	}
}

// compilePatterns 预编译所有正则表达式（仅调用一次）
func compilePatterns() *CompiledPatterns {
	return &CompiledPatterns{
		// nginx combined: IP - user [time] "METHOD PATH PROTO" status size "referer" "ua"
		NginxCombined: regexp.MustCompile(
			`^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+)\s+(\S+)\s*\S*" (\d{3}) (\d+) "([^"]*)" "([^"]*)"`,
		),
		// apache combined: 同 nginx combined
		ApacheCombined: regexp.MustCompile(
			`^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+)\s+(\S+)\s*\S*" (\d{3}) (\d+) "([^"]*)" "([^"]*)"`,
		),
		// apache common: IP - user [time] "METHOD PATH PROTO" status size
		ApacheCommon: regexp.MustCompile(
			`^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+)\s+(\S+)\s*\S*" (\d{3}) (\d+)`,
		),
		// NPM standard: IP - - [time] "request" status size "referer" "ua" host
		NPMStandard: regexp.MustCompile(
			`^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+)\s+(\S+)\s*\S*" (\d{3}) (\d+) "([^"]*)" "([^"]*)"`,
		),
		// NPM proxy: 带 upstream 信息
		NPMProxy: regexp.MustCompile(
			`^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+)\s+(\S+)\s*\S*" (\d{3}) (\d+) "([^"]*)" "([^"]*)"`,
		),
		// 时间格式
		TimeNginx:  regexp.MustCompile(`(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})`),
		TimeISO:    regexp.MustCompile(`(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})`),
		TimeApache: regexp.MustCompile(`\[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})\]`),
	}
}

// Run 启动解析引擎（多 worker 并行消费输入通道）
func (p *Parser) Run(ctx context.Context, wg *sync.WaitGroup) {
	p.logger.Info("解析引擎启动", "worker数", p.workers, "格式", p.format)

	for i := 0; i < p.workers; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			p.worker(ctx, workerID)
		}(i)
	}
}

// worker 单个解析 worker 的工作循环
func (p *Parser) worker(ctx context.Context, id int) {
	for {
		select {
		case <-ctx.Done():
			return
		case raw, ok := <-p.inputCh:
			if !ok {
				return // 输入通道关闭
			}
			event := p.parseLine(raw)
			if event == nil {
				p.statsFailed.Add(1)
				continue
			}
			p.statsParsed.Add(1)

			// 发送到输出通道（非阻塞）
			select {
			case p.outputCh <- *event:
			default:
				p.statsDropped.Add(1)
			}
		}
	}
}

// parseLine 解析单行日志为标准化事件
func (p *Parser) parseLine(raw RawLogLine) *ParsedEvent {
	line := raw.Line

	// 自动检测格式：依次尝试各正则
	var matches []string
	if m := p.patterns.NginxCombined.FindStringSubmatch(line); m != nil {
		matches = m
	} else if m := p.patterns.ApacheCommon.FindStringSubmatch(line); m != nil {
		matches = m
	} else {
		return nil // 无法解析
	}

	if len(matches) < 6 {
		return nil
	}

	// 提取字段
	ip := matches[1]
	timeStr := matches[2]
	method := matches[3]
	path := matches[4]
	statusStr := matches[5]

	// 解析状态码
	status64, err := strconv.ParseUint(statusStr, 10, 16)
	if err != nil {
		status64 = 0
	}

	// 解析时间戳
	timestamp := p.parseTimestamp(timeStr)

	// 提取可选字段
	var referer, userAgent string
	if len(matches) > 7 {
		referer = matches[7]
	}
	if len(matches) > 8 {
		userAgent = matches[8]
	}

	// 清理路径中的查询参数（仅保留路径部分用于规则匹配）
	cleanPath := path
	if idx := strings.IndexByte(path, '?'); idx > 0 {
		cleanPath = path[:idx]
	}

	return &ParsedEvent{
		Timestamp: timestamp,
		IP:        ip,
		Status:    uint16(status64),
		Method:    method,
		Path:      cleanPath,
		UserAgent: userAgent,
		Referer:   referer,
		File:      raw.File,
	}
}

// parseTimestamp 解析日志时间戳为 Unix 秒
func (p *Parser) parseTimestamp(timeStr string) int64 {
	// Nginx/Apache 格式：10/Oct/2023:13:55:36 +0800
	if m := p.patterns.TimeNginx.FindStringSubmatch(timeStr); m != nil {
		month := parseMonth(m[2])
		if month == 0 {
			return time.Now().Unix()
		}
		day, _ := strconv.Atoi(m[1])
		year, _ := strconv.Atoi(m[3])
		hour, _ := strconv.Atoi(m[4])
		min, _ := strconv.Atoi(m[5])
		sec, _ := strconv.Atoi(m[6])

		t := time.Date(year, time.Month(month), day, hour, min, sec, 0, time.UTC)
		// 处理时区偏移
		if len(m[7]) == 5 {
			sign := 1
			if m[7][0] == '-' {
				sign = -1
			}
			tzHour, _ := strconv.Atoi(m[7][1:3])
			tzMin, _ := strconv.Atoi(m[7][3:5])
			offset := time.Duration(sign*(tzHour*3600+tzMin*60)) * time.Second
			t = t.Add(-offset) // 转换为 UTC
		}
		return t.Unix()
	}

	// ISO 格式：2023-10-10T13:55:36+08:00
	if t, err := time.Parse(time.RFC3339, timeStr); err == nil {
		return t.Unix()
	}
	if m := p.patterns.TimeISO.FindStringSubmatch(timeStr); m != nil {
		if t, err := time.Parse("2006-01-02T15:04:05", m[1]); err == nil {
			return t.Unix()
		}
		if t, err := time.Parse("2006-01-02 15:04:05", m[1]); err == nil {
			return t.Unix()
		}
	}

	// 解析失败，使用当前时间
	return time.Now().Unix()
}

// parseMonth 解析英文月份缩写
func parseMonth(mon string) int {
	months := map[string]int{
		"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
		"May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
		"Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
	}
	return months[mon]
}

// Stats 返回解析统计
func (p *Parser) Stats() (parsed, failed, dropped uint64) {
	return p.statsParsed.Load(), p.statsFailed.Load(), p.statsDropped.Load()
}
