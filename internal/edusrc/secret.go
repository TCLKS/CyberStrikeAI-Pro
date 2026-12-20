package edusrc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Encryptor 使用 AES-256-GCM 加密本地保存的 eduSRC 密码与会话 cookies。
// 密钥优先读取环境变量 EDUSRC_ENCRYPTION_KEY，否则使用 <baseDir>/secret.key（0600）。
type Encryptor struct {
	aead cipher.AEAD
}

const encryptPrefix = "v1:"

func NewEncryptor(baseDir string) (*Encryptor, error) {
	key, err := loadOrCreateKey(baseDir)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("初始化加密器失败: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("初始化加密器失败: %w", err)
	}
	return &Encryptor{aead: aead}, nil
}

func loadOrCreateKey(baseDir string) ([]byte, error) {
	if raw := strings.TrimSpace(os.Getenv("EDUSRC_ENCRYPTION_KEY")); raw != "" {
		if key := decodeKeyMaterial(raw); key != nil {
			return key, nil
		}
		sum := sha256.Sum256([]byte(raw))
		return sum[:], nil
	}
	if strings.TrimSpace(baseDir) == "" {
		baseDir = filepath.Join("data", "edusrc")
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建 edusrc 数据目录失败: %w", err)
	}
	keyPath := filepath.Join(baseDir, "secret.key")
	if data, err := os.ReadFile(keyPath); err == nil {
		if key := decodeKeyMaterial(strings.TrimSpace(string(data))); key != nil {
			return key, nil
		}
		// 旧/损坏的密钥文件重新生成会令已存密文不可解，直接报错更安全。
		return nil, fmt.Errorf("edusrc 密钥文件格式无效: %s", keyPath)
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("生成 edusrc 密钥失败: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(key)
	tmp := keyPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("写入 edusrc 密钥失败: %w", err)
	}
	if err := os.Rename(tmp, keyPath); err != nil {
		// Windows 上目标不存在时 rename 正常；若失败再尝试直接写入。
		if werr := os.WriteFile(keyPath, []byte(encoded), 0o600); werr != nil {
			_ = os.Remove(tmp)
			return nil, fmt.Errorf("保存 edusrc 密钥失败: %w", err)
		}
		_ = os.Remove(tmp)
	}
	return key, nil
}

func decodeKeyMaterial(raw string) []byte {
	if raw == "" {
		return nil
	}
	for _, dec := range []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		hex.DecodeString,
	} {
		if b, err := dec(raw); err == nil && len(b) == 32 {
			return b
		}
	}
	if len(raw) == 32 {
		return []byte(raw)
	}
	return nil
}

// Encrypt 返回带版本前缀的 base64 密文；空输入返回空串。
func (e *Encryptor) Encrypt(plain string) (string, error) {
	if e == nil {
		return "", fmt.Errorf("加密器不可用")
	}
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, e.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := e.aead.Seal(nonce, nonce, []byte(plain), nil)
	return encryptPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt 解密 Encrypt 生成的密文。
func (e *Encryptor) Decrypt(encoded string) (string, error) {
	if e == nil {
		return "", fmt.Errorf("加密器不可用")
	}
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return "", nil
	}
	if !strings.HasPrefix(encoded, encryptPrefix) {
		return "", fmt.Errorf("密文格式无效")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, encryptPrefix))
	if err != nil {
		return "", fmt.Errorf("密文解码失败: %w", err)
	}
	ns := e.aead.NonceSize()
	if len(raw) < ns+1 {
		return "", fmt.Errorf("密文长度无效")
	}
	plain, err := e.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("解密失败: %w", err)
	}
	return string(plain), nil
}
