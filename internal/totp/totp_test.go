package totp

import (
	"strings"
	"testing"
)

// TestHOTP_RFC4226Vectors 用 RFC 4226 附录 D 官方测试向量验证核心 HOTP/动态截断算法。
// 密钥为 ASCII "12345678901234567890"，计数器 0..9 对应 6 位口令。
func TestHOTP_RFC4226Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	expected := []string{
		"755224", "287082", "359152", "969429", "338314",
		"254676", "287922", "162583", "399871", "520489",
	}
	for i, want := range expected {
		if got := compute(secret, uint64(i)); got != want {
			t.Errorf("counter %d: got %s, want %s", i, got, want)
		}
	}
}

// TestValidate_SelfConsistency 验证 Current 生成的口令能被 Validate 接受，错误口令被拒绝。
func TestValidate_SelfConsistency(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret 失败: %v", err)
	}
	code, err := Current(secret)
	if err != nil {
		t.Fatalf("Current 失败: %v", err)
	}
	if len(code) != 6 {
		t.Errorf("口令长度 = %d, 期望 6", len(code))
	}
	if !Validate(secret, code) {
		t.Errorf("当前口令 %s 应校验通过", code)
	}
	// 长度不符直接拒绝
	if Validate(secret, "12345") {
		t.Error("5 位口令应被拒绝")
	}
	if Validate(secret, "1234567") {
		t.Error("7 位口令应被拒绝")
	}
	// 构造一个必然错误的口令（与当前口令不同）
	wrong := "000000"
	if code == wrong {
		wrong = "000001"
	}
	if Validate(secret, wrong) {
		t.Errorf("错误口令 %s 不应校验通过", wrong)
	}
}

// TestValidate_InvalidSecret 无效/空密钥应安全返回 false 而非 panic。
func TestValidate_InvalidSecret(t *testing.T) {
	if Validate("", "123456") {
		t.Error("空密钥不应校验通过")
	}
	if Validate("!!!not-base32!!!", "123456") {
		t.Error("非法 base32 密钥不应校验通过")
	}
}

// TestGenerateSecret_Unique 连续生成的密钥应互不相同且长度正确（20 字节 → 32 个 base32 字符）。
func TestGenerateSecret_Unique(t *testing.T) {
	a, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Error("两次生成的密钥不应相同")
	}
	if len(a) != 32 {
		t.Errorf("密钥长度 = %d, 期望 32", len(a))
	}
}

// TestDecodeSecret_Tolerance 解码应容忍小写与空格，并还原原始字节。
func TestDecodeSecret_Tolerance(t *testing.T) {
	key, err := decodeSecret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq")
	if err != nil {
		t.Fatalf("解码失败: %v", err)
	}
	if string(key) != "12345678901234567890" {
		t.Errorf("解码结果 = %q, 期望 %q", string(key), "12345678901234567890")
	}
}

// TestProvisioningURI 配置 URI 应符合 otpauth:// 规范并含关键参数。
func TestProvisioningURI(t *testing.T) {
	uri := ProvisioningURI("JBSWY3DPEHPK3PXP", "admin")
	if !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Errorf("URI 前缀错误: %s", uri)
	}
	for _, want := range []string{"secret=JBSWY3DPEHPK3PXP", "issuer=", "algorithm=SHA1", "digits=6", "period=30"} {
		if !strings.Contains(uri, want) {
			t.Errorf("URI 缺少参数 %q: %s", want, uri)
		}
	}
	// 空账户应回退为 admin
	if !strings.Contains(ProvisioningURI("SECRET", ""), "admin") {
		t.Error("空账户应回退为 admin")
	}
}
