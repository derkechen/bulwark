// 日志解析引擎单元测试
// 验证：格式解析、时间戳转换、状态码提取、恶意路径识别
package engine

import (
	"log/slog"
	"os"
	"testing"
)

// newTestParser 创建测试用解析器（不启动 worker，仅测试解析逻辑）
func newTestParser() *Parser {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	return NewParser(1, "auto", logger, nil, nil)
}

// TestParseNginxCombined 测试 Nginx combined 格式解析
func TestParseNginxCombined(t *testing.T) {
	p := newTestParser()

	raw := RawLogLine{
		Line: `192.168.1.100 - - [10/Oct/2023:13:55:36 +0800] "GET /api/users HTTP/1.1" 200 1234 "https://example.com" "Mozilla/5.0"`,
		File: "/var/log/nginx/access.log",
	}

	event := p.parseLine(raw)
	if event == nil {
		t.Fatal("解析失败，返回 nil")
	}

	// 验证字段提取
	if event.IP != "192.168.1.100" {
		t.Errorf("IP 解析错误: 期望 192.168.1.100, 得到 %s", event.IP)
	}
	if event.Method != "GET" {
		t.Errorf("方法解析错误: 期望 GET, 得到 %s", event.Method)
	}
	if event.Path != "/api/users" {
		t.Errorf("路径解析错误: 期望 /api/users, 得到 %s", event.Path)
	}
	if event.Status != 200 {
		t.Errorf("状态码解析错误: 期望 200, 得到 %d", event.Status)
	}
	if event.UserAgent != "Mozilla/5.0" {
		t.Errorf("UA 解析错误: 期望 Mozilla/5.0, 得到 %s", event.UserAgent)
	}
	if event.Referer != "https://example.com" {
		t.Errorf("Referer 解析错误: 得到 %s", event.Referer)
	}
}

// TestParseStatusCodes 测试各种状态码解析
func TestParseStatusCodes(t *testing.T) {
	p := newTestParser()

	tests := []struct {
		name   string
		line   string
		status uint16
	}{
		{"200 正常", `"GET / HTTP/1.1" 200 100 "-" "ua"`, 200},
		{"404 未找到", `"GET /x HTTP/1.1" 404 100 "-" "ua"`, 404},
		{"500 服务器错误", `"GET /x HTTP/1.1" 500 100 "-" "ua"`, 500},
		{"403 禁止", `"GET /x HTTP/1.1" 403 100 "-" "ua"`, 403},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := RawLogLine{
				Line: `1.2.3.4 - - [10/Oct/2023:13:55:36 +0800] ` + tt.line,
			}
			event := p.parseLine(raw)
			if event == nil {
				t.Fatalf("解析失败")
			}
			if event.Status != tt.status {
				t.Errorf("状态码错误: 期望 %d, 得到 %d", tt.status, event.Status)
			}
		})
	}
}

// TestParseQueryStringStripped 测试查询参数被剥离（仅保留路径）
func TestParseQueryStringStripped(t *testing.T) {
	p := newTestParser()

	raw := RawLogLine{
		Line: `1.2.3.4 - - [10/Oct/2023:13:55:36 +0800] "GET /search?q=test&id=1 HTTP/1.1" 200 100 "-" "ua"`,
	}
	event := p.parseLine(raw)
	if event == nil {
		t.Fatal("解析失败")
	}
	if event.Path != "/search" {
		t.Errorf("查询参数未剥离: 期望 /search, 得到 %s", event.Path)
	}
}

// TestParseInvalidLine 测试无效日志行返回 nil
func TestParseInvalidLine(t *testing.T) {
	p := newTestParser()

	invalidLines := []string{
		"",
		"这不是日志",
		"random garbage data",
	}

	for _, line := range invalidLines {
		event := p.parseLine(RawLogLine{Line: line})
		if event != nil {
			t.Errorf("无效行应返回 nil, 但解析成功: %s", line)
		}
	}
}

// TestParseTimestamp 测试时间戳解析（含时区转换）
func TestParseTimestamp(t *testing.T) {
	p := newTestParser()

	// 10/Oct/2023:13:55:36 +0800 应转换为 UTC 05:55:36
	ts := p.parseTimestamp("10/Oct/2023:13:55:36 +0800")
	if ts <= 0 {
		t.Errorf("时间戳解析失败: %d", ts)
	}

	// 验证时区转换正确性：+0800 的 13:55:36 = UTC 05:55:36
	// 2023-10-10 05:55:36 UTC 的 Unix 时间戳
	expected := int64(1696917336)
	if ts != expected {
		t.Errorf("时区转换错误: 期望 %d, 得到 %d (差 %d 秒)", expected, ts, ts-expected)
	}
}

// TestIsEvilPath 测试恶意路径识别
func TestIsEvilPath(t *testing.T) {
	tests := []struct {
		path   string
		isEvil bool
	}{
		{"/wp-admin/login.php", true},
		{"/.env", true},
		{"/phpmyadmin/index.php", true},
		{"/cgi-bin/test", true},
		{"/../../etc/passwd", true},
		{"/api/users", false},
		{"/index.html", false},
		{"/static/css/main.css", false},
		{"/products/123", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			result := isEvilPath(tt.path)
			if result != tt.isEvil {
				t.Errorf("isEvilPath(%s) = %v, 期望 %v", tt.path, result, tt.isEvil)
			}
		})
	}
}

// TestIsLoginPath 测试登录路径识别
func TestIsLoginPath(t *testing.T) {
	tests := []struct {
		path      string
		isLogin   bool
	}{
		{"/login", true},
		{"/wp-login.php", true},
		{"/api/auth/token", true},
		{"/admin/login", true},
		{"/api/users", false},
		{"/home", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			result := isLoginPath(tt.path)
			if result != tt.isLogin {
				t.Errorf("isLoginPath(%s) = %v, 期望 %v", tt.path, result, tt.isLogin)
			}
		})
	}
}

// TestParseMonth 测试月份缩写解析
func TestParseMonth(t *testing.T) {
	tests := map[string]int{
		"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
		"May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
		"Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
		"Invalid": 0, "": 0,
	}

	for input, expected := range tests {
		result := parseMonth(input)
		if result != expected {
			t.Errorf("parseMonth(%s) = %d, 期望 %d", input, result, expected)
		}
	}
}

// BenchmarkParseLine 解析性能基准（目标：单行解析 < 1μs）
func BenchmarkParseLine(b *testing.B) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	p := NewParser(1, "auto", logger, nil, nil)

	raw := RawLogLine{
		Line: `192.168.1.100 - - [10/Oct/2023:13:55:36 +0800] "GET /api/users HTTP/1.1" 200 1234 "https://example.com" "Mozilla/5.0"`,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p.parseLine(raw)
	}
}
