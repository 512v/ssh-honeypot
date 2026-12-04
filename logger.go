package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// AuthEvent 表示一次明确的 SSH 认证尝试（用于写入 attacker-ssh.log）
type AuthEvent struct {
	Timestamp time.Time
	RemoteIP  string // 含端口或纯 IP，例如 185.220.101.42:54812
	AuthType  string // "password" 或 "publickey"
	Username  string
	Password  string // 仅 AuthType == "password" 时使用
	KeyInfo   string // 仅 AuthType == "publickey" 时使用（内部会截取后 10 位）
}

// Logger 负责线程安全地将 SSH 认证攻击事件写入 attacker-ssh.log
type Logger struct {
	mu       sync.Mutex
	filePath string
	file     *os.File
}

// NewLogger 创建日志目录并打开 <logDir>/attacker-ssh.log（追加模式）
func NewLogger(logDir, fileName string) (*Logger, error) {
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		return nil, fmt.Errorf("create log dir %q failed: %w", logDir, err)
	}

	fullPath := filepath.Join(logDir, fileName)
	f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open log file %q failed: %w", fullPath, err)
	}

	return &Logger{
		filePath: fullPath,
		file:     f,
	}, nil
}

// Close 关闭日志文件句柄
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// LogAuthAttempt 格式化并写入一条攻击日志
// 格式示例：
// [2026-12-04 13:05:12] [IP=185.220.101.42:54812] [AUTH=password] [USER="root"] [PASS="123456"]
// [2026-12-04 13:12:03] [IP=103.21.244.11:61004] [AUTH=publickey] [USER="ubuntu"] [KEY="9a8b7c6d5e"]
func (l *Logger) LogAuthAttempt(ev AuthEvent) error {
	ts := ev.Timestamp.Format("2006-01-02 15:04:05")
	safeIP := sanitizeField(ev.RemoteIP)
	safeAuth := sanitizeField(ev.AuthType)
	safeUser := escapeQuoted(ev.Username)

	var credPart string
	if ev.AuthType == "publickey" {
		tail := lastNRunes(ev.KeyInfo, 10)
		credPart = fmt.Sprintf(`[KEY=%s]`, escapeQuoted(tail))
	} else {
		credPart = fmt.Sprintf(`[PASS=%s]`, escapeQuoted(ev.Password))
	}

	line := fmt.Sprintf(
		"[%s] [IP=%s] [AUTH=%s] [USER=%s] %s\n",
		ts,
		safeIP,
		safeAuth,
		safeUser,
		credPart,
	)

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file == nil {
		return fmt.Errorf("log file %q is closed", l.filePath)
	}
	if _, err := l.file.WriteString(line); err != nil {
		return fmt.Errorf("write log failed: %w", err)
	}
	return nil
}

// lastNRunes 截取字符串末尾最多 n 个字符（按 Unicode rune 计算，避免截断多字节字符）
func lastNRunes(s string, n int) string {
	if n <= 0 || s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[len(runes)-n:])
}

// sanitizeField 清理非打印字符与空白换行，防止破坏 [] 字段结构
func sanitizeField(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\x00' || r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// escapeQuoted 将字符串转义为双引号包裹的安全单行字面量，防止换行注入与控制字符污染
func escapeQuoted(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\x00':
			b.WriteString(`\x00`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}
