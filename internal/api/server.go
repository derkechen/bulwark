// RESTful API 服务 + 嵌入式 Web 面板
// 内嵌 net/http，无需外部 Web 服务器；前端静态资源通过 go:embed 编译进二进制。
// 安全：默认仅本地监听、Basic Auth、安全响应头、CSRF Token、写操作速率限制。
package api

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/derkechen/bulwark/internal/config"
	"github.com/derkechen/bulwark/internal/engine"
	"github.com/derkechen/bulwark/internal/firewall"
	"github.com/derkechen/bulwark/internal/geo"
	"github.com/derkechen/bulwark/internal/reputation"
	"github.com/derkechen/bulwark/internal/rules"
	"github.com/derkechen/bulwark/internal/store"
)

//go:embed web
var webFS embed.FS

// Deps API 服务依赖（由 daemon 注入所有子系统引用）
// 注意：api 包不导入 daemon，避免循环依赖
type Deps struct {
	Store      *store.Store        // 持久化存储
	Config     *config.Config      // 配置（只读快照）
	Firewall   *firewall.Manager   // 防火墙执行器
	Window     *engine.Window      // 滑动窗口（统计）
	Parser     *engine.Parser      // 解析引擎（统计）
	Reputation *reputation.Scorer  // 信誉评分（实时分数）
	Geo        *geo.Engine         // 地域引擎
	Rules      *rules.Engine       // 规则引擎
	Decider    *engine.Decider     // 决策引擎（阈值）
	StartTime  time.Time           // 进程启动时间
	Version    string              // 版本号
	Commit     string              // 提交哈希
	Mode       string              // 部署模式
	Logger     *slog.Logger        // 日志器
	ConfigPath     string          // 配置文件路径（用于 Web 编辑回写）
	OnConfigReload func()          // 配置保存后的热加载回调（由 daemon 注入）
}

// Server Web/API 服务器
type Server struct {
	deps       Deps
	httpServer *http.Server
	auth       *Authenticator
	logger     *slog.Logger
}

// NewServer 创建 API 服务器
func NewServer(deps Deps) (*Server, error) {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}

	// 初始化认证器（加载/生成密码）
	auth, err := NewAuthenticator(deps.Config, deps.Store, deps.Logger)
	if err != nil {
		return nil, fmt.Errorf("认证器初始化失败: %w", err)
	}

	s := &Server{
		deps:   deps,
		auth:   auth,
		logger: deps.Logger,
	}

	mux := s.buildRouter()
	s.httpServer = &http.Server{
		Addr:              deps.Config.Server.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second, // 防 Slowloris
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	return s, nil
}

// buildRouter 构建路由表（Go 1.22+ 方法+路径模式）
func (s *Server) buildRouter() http.Handler {
	mux := http.NewServeMux()

	// === API 端点（需认证）===
	api := http.NewServeMux()

	// 仪表盘 / 统计
	api.HandleFunc("GET /api/v1/stats", s.handleStats)
	api.HandleFunc("GET /api/v1/health", s.handleHealth)

	// 封禁管理
	api.HandleFunc("GET /api/v1/bans", s.handleListBans)
	api.HandleFunc("POST /api/v1/bans", s.handleCreateBan)
	api.HandleFunc("GET /api/v1/bans/{ip}", s.handleGetBan)
	api.HandleFunc("DELETE /api/v1/bans/{ip}", s.handleUnban)

	// 观察列表（可疑未封禁 IP）
	api.HandleFunc("GET /api/v1/observation", s.handleObservation)

	// 白名单（内置/配置只读 + 运行时动态增删）
	api.HandleFunc("GET /api/v1/whitelist", s.handleListWhitelist)
	api.HandleFunc("POST /api/v1/whitelist", s.handleAddWhitelist)
	api.HandleFunc("DELETE /api/v1/whitelist", s.handleRemoveWhitelist)

	// 地域
	api.HandleFunc("GET /api/v1/geo/{ip}", s.handleGeoLookup)
	api.HandleFunc("GET /api/v1/geo", s.handleGeoStatus)

	// 规则（查询 / 可视化编辑 / 测试）
	api.HandleFunc("GET /api/v1/rules", s.handleListRules)
	api.HandleFunc("POST /api/v1/rules", s.handleUpsertRule)
	api.HandleFunc("DELETE /api/v1/rules", s.handleDeleteRule)
	api.HandleFunc("POST /api/v1/rules/toggle", s.handleToggleRule)
	api.HandleFunc("POST /api/v1/rules/test", s.handleTestRule)

	// 配置（只读展示 + 表单化编辑回写）
	api.HandleFunc("GET /api/v1/config", s.handleGetConfig)
	api.HandleFunc("PUT /api/v1/config", s.handleUpdateConfig)

	// 归属地手动刷新
	api.HandleFunc("POST /api/v1/geo/refresh", s.handleGeoRefresh)

	// 认证信息 + TOTP 二次验证管理
	api.HandleFunc("GET /api/v1/auth/info", s.handleAuthInfo)
	api.HandleFunc("GET /api/v1/auth/totp/status", s.handleTOTPStatus)
	api.HandleFunc("POST /api/v1/auth/totp/setup", s.handleTOTPSetup)
	api.HandleFunc("POST /api/v1/auth/totp/confirm", s.handleTOTPConfirm)
	api.HandleFunc("POST /api/v1/auth/totp/disable", s.handleTOTPDisable)

	// API 路由统一加认证 + 安全头 + CSRF
	mux.Handle("/api/", s.auth.Middleware(s.withSecurityHeaders(api)))

	// === 静态前端（无需认证即可加载页面，API 调用才需认证）===
	mux.Handle("/", s.withSecurityHeaders(s.staticHandler()))

	return mux
}

// staticHandler 返回嵌入式前端静态文件处理器
func (s *Server) staticHandler() http.Handler {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		s.logger.Error("加载嵌入式前端失败", "错误", err)
		return http.NotFoundHandler()
	}
	fileServer := http.FileServer(http.FS(sub))

	// SPA 回退：未匹配的路径返回 index.html
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 尝试打开文件，不存在则回退到 index.html
		path := r.URL.Path
		if path == "/" {
			path = "/index.html"
		}
		f, err := sub.Open(path[1:]) // 去掉前导 /
		if err != nil {
			// 回退到 index.html（前端路由）
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/"
			http.ServeFileFS(w, r2, sub, "index.html")
			return
		}
		f.Close()
		fileServer.ServeHTTP(w, r)
	})
}

// withSecurityHeaders 添加安全响应头中间件
func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-XSS-Protection", "1; mode=block")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
		next.ServeHTTP(w, r)
	})
}

// Start 启动 HTTP 服务（阻塞，直到 ctx 取消）
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", s.httpServer.Addr, err)
	}

	s.logger.Info("Web 面板已启动",
		"监听", s.httpServer.Addr,
		"认证", "Basic Auth",
	)

	// 优雅关闭
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.httpServer.Shutdown(shutdownCtx)
	}()

	if err := s.httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("HTTP 服务异常: %w", err)
	}
	return nil
}

// Shutdown 优雅关闭服务
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}

// === JSON 响应辅助 ===

// apiError API 错误响应
type apiError struct {
	Error string `json:"error"`
	Code  int    `json:"code"`
}

// writeJSON 写入 JSON 响应
func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if data != nil {
		json.NewEncoder(w).Encode(data)
	}
}

// writeError 写入错误响应
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, apiError{Error: msg, Code: status})
}

// writeOK 写入成功响应
func writeOK(w http.ResponseWriter, data interface{}) {
	writeJSON(w, http.StatusOK, data)
}
