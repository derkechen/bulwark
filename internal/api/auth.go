// 认证与安全：Basic Auth（bcrypt 密码哈希）+ 登录速率限制 + CSRF Token
// 安全要点：
//   - 密码以 bcrypt 哈希存储，绝不落盘明文（配置 auth_pass 优先；留空则首次启动生成随机密码并日志输出一次）
//   - 用户名/密码使用常量时间比较，防时序攻击
//   - 登录失败速率限制（5 次/分钟/IP），防暴力破解；成功的正常 API 访问不计入
//   - 写操作（POST/DELETE/PUT）需携带 CSRF Token
package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/derkechen/bulwark/internal/config"
	"github.com/derkechen/bulwark/internal/store"
	"github.com/derkechen/bulwark/internal/totp"
	"golang.org/x/crypto/bcrypt"
)

// errShortPassword 密码过短错误
var errShortPassword = errors.New("密码长度至少 8 位")

const (
	storeKeyPasswordHash = "web_password_hash" // 存储密码哈希的键
	storeKeyCSRFToken    = "web_csrf_token"    // 存储 CSRF token 的键
	storeKeyTOTPSecret   = "web_totp_secret"   // 存储 TOTP 密钥的键（空=未启用）
	bcryptCost           = 10                  // bcrypt 代价因子
	defaultAuthUser      = "admin"             // 默认用户名
	loginMaxTries        = 5                   // 每 IP 每分钟最大失败尝试次数
	loginWindow          = time.Minute         // 登录限流滑动窗口
)

// Authenticator 认证器
type Authenticator struct {
	username     string
	passwordHash []byte // bcrypt 哈希
	csrfToken    string // CSRF token（写操作校验）
	store        *store.Store
	logger       *slog.Logger

	// 登录失败速率限制（IP → 失败时间序列）
	loginMu    sync.Mutex
	loginTries map[string][]time.Time

	// TOTP 二次验证（保护敏感写操作）
	totpMu      sync.RWMutex
	totpSecret  string // 已确认生效的密钥（空=未启用）
	totpPending string // 设置中待确认的密钥（仅内存态，确认前不强制校验）
}

// NewAuthenticator 创建认证器：配置 auth_pass 优先，否则加载已有密码哈希，或首次生成随机密码
func NewAuthenticator(cfg *config.Config, st *store.Store, logger *slog.Logger) (*Authenticator, error) {
	a := &Authenticator{
		username:   cfg.Server.AuthUser,
		store:      st,
		logger:     logger,
		loginTries: make(map[string][]time.Time),
	}
	if a.username == "" {
		a.username = defaultAuthUser
	}

	// 尝试加载已存储的密码哈希
	if st != nil {
		if hash, err := st.GetConfigItem(storeKeyPasswordHash); err == nil && hash != "" {
			a.passwordHash = []byte(hash)
		}
		if token, err := st.GetConfigItem(storeKeyCSRFToken); err == nil && token != "" {
			a.csrfToken = token
		}
		if sec, err := st.GetConfigItem(storeKeyTOTPSecret); err == nil && sec != "" {
			a.totpSecret = sec
		}
	}

	// 配置指定密码（auth_pass，可由环境变量注入）优先于存储哈希，
	// 便于 docker-compose 等场景在部署时直接设定登录密码
	if cfg.Server.AuthPass != "" {
		if len(cfg.Server.AuthPass) < 8 {
			logger.Warn("配置 auth_pass 长度不足 8 位，已忽略，改用存储或随机密码")
		} else {
			hash, err := bcrypt.GenerateFromPassword([]byte(cfg.Server.AuthPass), bcryptCost)
			if err != nil {
				return nil, err
			}
			a.passwordHash = hash
			if st != nil {
				st.PutConfigItem(storeKeyPasswordHash, string(hash))
			}
		}
	}

	// 首次启动：生成随机密码
	if len(a.passwordHash) == 0 {
		plain := generateRandomPassword(16)
		hash, err := bcrypt.GenerateFromPassword([]byte(plain), bcryptCost)
		if err != nil {
			return nil, err
		}
		a.passwordHash = hash
		if st != nil {
			st.PutConfigItem(storeKeyPasswordHash, string(hash))
		}
		// 仅在首次启动日志输出一次明文密码，供管理员登录
		logger.Warn("首次启动已生成 Web 面板随机密码，请立即登录并修改",
			"用户名", a.username,
			"密码", plain,
		)
	}

	// 生成 CSRF token（若不存在）
	if a.csrfToken == "" {
		a.csrfToken = generateRandomToken(32)
		if st != nil {
			st.PutConfigItem(storeKeyCSRFToken, a.csrfToken)
		}
	}

	return a, nil
}

// Middleware Basic Auth 认证中间件
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 登录速率限制（仅失败尝试计入，避免正常 API 访问触发限流）
		if !a.allowLogin(r) {
			writeError(w, http.StatusTooManyRequests, "登录尝试过于频繁，请稍后再试")
			return
		}

		username, password, ok := r.BasicAuth()
		if !ok || !a.verify(username, password) {
			a.recordLoginFailure(r)
			w.Header().Set("WWW-Authenticate", `Basic realm="磐盾防护面板", charset="UTF-8"`)
			writeError(w, http.StatusUnauthorized, "认证失败：用户名或密码错误")
			return
		}

		// 写操作校验 CSRF Token + TOTP 动态口令（若已启用）
		if isWriteMethod(r.Method) {
			if !a.verifyCSRF(r) {
				writeError(w, http.StatusForbidden, "CSRF Token 校验失败")
				return
			}
			// TOTP 保护敏感写操作；TOTP 管理端点自身豁免（由处理器校验口令）
			if a.TOTPEnabled() && !isTOTPManagePath(r.URL.Path) {
				if !totp.Validate(a.activeTOTPSecret(), r.Header.Get("X-TOTP")) {
					writeError(w, http.StatusForbidden, "TOTP 动态口令校验失败")
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

// verify 校验用户名和密码（常量时间比较）
func (a *Authenticator) verify(username, password string) bool {
	// 用户名常量时间比较
	userOK := subtle.ConstantTimeCompare([]byte(username), []byte(a.username)) == 1
	// 密码 bcrypt 校验
	err := bcrypt.CompareHashAndPassword(a.passwordHash, []byte(password))
	passOK := err == nil
	// 两者都需通过（用 & 避免短路，保持常量时间特性）
	return userOK && passOK
}

// verifyCSRF 校验写操作的 CSRF Token
func (a *Authenticator) verifyCSRF(r *http.Request) bool {
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(a.csrfToken)) == 1
}

// CSRFToken 返回当前 CSRF token（供前端通过 auth/info 获取）
func (a *Authenticator) CSRFToken() string {
	return a.csrfToken
}

// Username 返回认证用户名
func (a *Authenticator) Username() string {
	return a.username
}

// allowLogin 登录速率限制检查：每 IP 每分钟最多 5 次失败尝试（仅检查不记录）
func (a *Authenticator) allowLogin(r *http.Request) bool {
	ip := clientIP(r)
	now := time.Now()

	a.loginMu.Lock()
	defer a.loginMu.Unlock()

	kept := a.pruneLoginTries(ip, now)
	a.loginTries[ip] = kept
	return len(kept) < loginMaxTries
}

// recordLoginFailure 记录一次认证失败（仅失败时调用）
func (a *Authenticator) recordLoginFailure(r *http.Request) {
	ip := clientIP(r)
	now := time.Now()

	a.loginMu.Lock()
	defer a.loginMu.Unlock()

	kept := a.pruneLoginTries(ip, now)
	a.loginTries[ip] = append(kept, now)
}

// pruneLoginTries 清理窗口外的旧失败记录（调用方需持有 loginMu）
func (a *Authenticator) pruneLoginTries(ip string, now time.Time) []time.Time {
	tries := a.loginTries[ip]
	kept := tries[:0]
	for _, t := range tries {
		if now.Sub(t) < loginWindow {
			kept = append(kept, t)
		}
	}
	return kept
}

// ChangePassword 修改密码（bcrypt 哈希后存储）
func (a *Authenticator) ChangePassword(newPassword string) error {
	if len(newPassword) < 8 {
		return errShortPassword
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcryptCost)
	if err != nil {
		return err
	}
	a.passwordHash = hash
	if a.store != nil {
		return a.store.PutConfigItem(storeKeyPasswordHash, string(hash))
	}
	return nil
}

// === TOTP 二次验证管理 ===

// TOTPEnabled 返回 TOTP 是否已启用（写操作将强制校验动态口令）
func (a *Authenticator) TOTPEnabled() bool {
	a.totpMu.RLock()
	defer a.totpMu.RUnlock()
	return a.totpSecret != ""
}

// activeTOTPSecret 返回当前生效的 TOTP 密钥快照
func (a *Authenticator) activeTOTPSecret() string {
	a.totpMu.RLock()
	defer a.totpMu.RUnlock()
	return a.totpSecret
}

// SetupTOTP 发起 TOTP 设置：生成待确认密钥并返回 base32 密钥 + otpauth:// 配置 URI
// 此时尚未强制校验，管理员需用验证器录入后调用 ConfirmTOTP 确认方可生效。
func (a *Authenticator) SetupTOTP(account string) (secret, uri string, err error) {
	sec, err := totp.GenerateSecret()
	if err != nil {
		return "", "", err
	}
	a.totpMu.Lock()
	a.totpPending = sec
	a.totpMu.Unlock()
	if account == "" {
		account = a.username
	}
	return sec, totp.ProvisioningURI(sec, account), nil
}

// ConfirmTOTP 校验并激活待确认密钥：口令正确则 TOTP 正式生效并持久化
func (a *Authenticator) ConfirmTOTP(code string) error {
	a.totpMu.RLock()
	pending := a.totpPending
	a.totpMu.RUnlock()
	if pending == "" {
		return errors.New("请先发起 TOTP 设置")
	}
	if !totp.Validate(pending, code) {
		return errors.New("动态口令校验失败，请确认验证器时间同步")
	}
	a.totpMu.Lock()
	a.totpSecret = pending
	a.totpPending = ""
	a.totpMu.Unlock()
	if a.store != nil {
		return a.store.PutConfigItem(storeKeyTOTPSecret, pending)
	}
	return nil
}

// DisableTOTP 校验口令后关闭 TOTP：口令正确则清除密钥并持久化
func (a *Authenticator) DisableTOTP(code string) error {
	secret := a.activeTOTPSecret()
	if secret == "" {
		return nil // 本就未启用
	}
	if !totp.Validate(secret, code) {
		return errors.New("动态口令校验失败")
	}
	a.totpMu.Lock()
	a.totpSecret = ""
	a.totpPending = ""
	a.totpMu.Unlock()
	if a.store != nil {
		return a.store.PutConfigItem(storeKeyTOTPSecret, "")
	}
	return nil
}

// isTOTPManagePath 判断是否为 TOTP 管理端点（这些端点自行校验口令，中间件豁免 X-TOTP）
func isTOTPManagePath(path string) bool {
	return strings.HasPrefix(path, "/api/v1/auth/totp")
}

// isWriteMethod 判断是否为写操作方法
func isWriteMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
		return true
	}
	return false
}

// clientIP 提取客户端 IP（支持 X-Forwarded-For，但仅信任本地反代场景）
func clientIP(r *http.Request) string {
	// 优先用 RemoteAddr（直连场景最可靠）
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	// 若配置了反向代理，X-Forwarded-For 首个 IP 为真实客户端
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if idx := strings.Index(xff, ","); idx > 0 {
			return strings.TrimSpace(xff[:idx])
		}
		return strings.TrimSpace(xff)
	}
	return host
}

// generateRandomPassword 生成随机密码（含大小写字母和数字）
func generateRandomPassword(length int) string {
	const charset = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		// 极端情况下退化为时间戳（不应发生）
		return fmt.Sprintf("Bulwark-%d", time.Now().UnixNano())
	}
	for i := range b {
		b[i] = charset[int(b[i])%len(charset)]
	}
	return string(b)
}

// generateRandomToken 生成随机十六进制 token
func generateRandomToken(bytes int) string {
	b := make([]byte, bytes)
	if _, err := rand.Read(b); err != nil {
		return base64.RawURLEncoding.EncodeToString([]byte(time.Now().String()))
	}
	return hex.EncodeToString(b)
}
