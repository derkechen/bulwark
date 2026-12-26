// TOTP 二次验证（RFC 6238 / RFC 4226）：标准库自包含实现，零外部依赖
// 用途：对敏感写操作施加动态口令保护，与 Google Authenticator / Authy / 1Password 等互通。
// 算法：HMAC-SHA1 + 动态截断（RFC 4226），30 秒步长，6 位数字口令。
// 说明：此处 SHA-1 用于 HMAC 结构（非裸哈希），不受 SHA-1 碰撞弱点影响，是 TOTP 互操作默认算法；
//
//	密钥由 crypto/rand 生成，非常量时间比较使用 crypto/subtle，均为安全实践。
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	digits      = 6        // 验证码位数
	period      = 30       // 时间步长（秒）
	drift       = 1        // 允许的时钟漂移步数（±1，即前后各 30 秒容错）
	secretBytes = 20       // 密钥字节数（HMAC-SHA1 推荐 20 字节）
	issuer      = "磐盾防护" // 签发方（显示在验证器应用中）
	codeModulus = 1000000  // 10^digits，用于截断取模
)

// GenerateSecret 生成 base32 编码的随机密钥（无填充，兼容标准验证器录入）
func GenerateSecret() (string, error) {
	b := make([]byte, secretBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成 TOTP 密钥失败: %w", err)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// decodeSecret 解码 base32 密钥（容错：自动大写、去空格、补齐 padding）
func decodeSecret(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.TrimSpace(secret))
	s = strings.ReplaceAll(s, " ", "")
	// 标准验证器给出的密钥通常无填充，Go 解码需要补齐 '='
	if m := len(s) % 8; m != 0 {
		s += strings.Repeat("=", 8-m)
	}
	return base32.StdEncoding.DecodeString(s)
}

// compute 计算指定计数器下的动态口令（HOTP：HMAC-SHA1 + 动态截断，RFC 4226）
func compute(secret []byte, counter uint64) string {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, counter)

	mac := hmac.New(sha1.New, secret)
	mac.Write(buf)
	sum := mac.Sum(nil)

	// 动态截断：取末字节低 4 位作为偏移，截取 4 字节并屏蔽最高位
	offset := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	code %= codeModulus

	return fmt.Sprintf("%0*d", digits, code)
}

// Validate 校验用户输入的动态口令（允许 ±drift 步时钟漂移）
// 遍历所有容错窗口且不提前返回，以保持常量时间特性、防时序侧信道。
func Validate(secret, code string) bool {
	if len(code) != digits {
		return false
	}
	key, err := decodeSecret(secret)
	if err != nil || len(key) == 0 {
		return false
	}

	step := time.Now().Unix() / period
	valid := false
	for i := -drift; i <= drift; i++ {
		expected := compute(key, uint64(step+int64(i)))
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			valid = true
		}
	}
	return valid
}

// Current 返回当前时间步的动态口令（仅用于自检/调试）
func Current(secret string) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	return compute(key, uint64(time.Now().Unix()/period)), nil
}

// ProvisioningURI 生成 otpauth:// 配置 URI（供验证器应用扫码或手动录入）
func ProvisioningURI(secret, account string) string {
	if account == "" {
		account = "admin"
	}
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprintf("%d", digits))
	q.Set("period", fmt.Sprintf("%d", period))
	return "otpauth://totp/" + label + "?" + q.Encode()
}
