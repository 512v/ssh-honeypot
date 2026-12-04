package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Honeypot 封装 SSH 协议监听、认证拦截、日志记录与封禁联动
type Honeypot struct {
	cfg      Config
	logger   *Logger
	firewall *Firewall
	db       *DB
	signer   ssh.Signer
}

// NewHoneypot 创建蜜罐实例并准备 SSH 宿主机密钥
func NewHoneypot(cfg Config, logger *Logger, firewall *Firewall, db *DB) (*Honeypot, error) {
	signer, err := loadOrGenerateHostKey(cfg.HostKeyPath)
	if err != nil {
		return nil, err
	}

	return &Honeypot{
		cfg:      cfg,
		logger:   logger,
		firewall: firewall,
		db:       db,
		signer:   signer,
	}, nil
}

// Run 启动 TCP 监听循环，直到 ctx 取消或监听器关闭
func (h *Honeypot) Run(ctx context.Context) error {
	addr := net.JoinHostPort("0.0.0.0", strconv.Itoa(h.cfg.ListenPort))
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s failed: %w", addr, err)
	}
	defer listener.Close()

	// 监听 ctx 取消以关闭 listener，唤醒阻塞中的 Accept
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	log.Printf("[INFO] SSH honeypot listening on %s", addr)

	var wg sync.WaitGroup
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				break
			}
			log.Printf("[WARN] accept error: %v", err)
			continue
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			h.handleConn(ctx, c)
		}(conn)
	}

	wg.Wait()
	return nil
}

// handleConn 处理单条入站连接：过滤端口扫描/非 SSH 噪音，仅在明确认证尝试时记录与封禁
func (h *Honeypot) handleConn(parentCtx context.Context, conn net.Conn) {
	defer conn.Close()

	remoteAddr := conn.RemoteAddr().String()
	ip, _, err := net.SplitHostPort(remoteAddr)
	if err != nil || ip == "" {
		ip = strings.Trim(remoteAddr, "[]")
	}

	// 设置单条连接截止时间，防止空连接、端口扫描或半开会话长期占用资源
	_ = conn.SetDeadline(time.Now().Add(h.cfg.ConnTimeout))

	var (
		recordedMu sync.Mutex
		recorded   bool
		banOnce    sync.Once
	)

	triggerBan := func(username, authMethod string) {
		banOnce.Do(func() {
			banCtx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
			defer cancel()

			// 关键顺序：1. 先执行 iptables 封禁；2. 成功后写入 MariaDB
			if err := h.firewall.BanIP(ip); err != nil {
				log.Printf("[ERROR] iptables ban failed for %s: %v", ip, err)
				return
			}

			if err := h.db.UpsertBannedIP(banCtx, ip, time.Now(), username, authMethod); err != nil {
				log.Printf("[ERROR] db upsert failed for %s (iptables already banned): %v", ip, err)
			}
		})
	}

	recordAndReject := func(authType, username, password, keyInfo string) error {
		recordedMu.Lock()
		if recorded {
			recordedMu.Unlock()
			return errors.New("authentication rejected")
		}
		recorded = true
		recordedMu.Unlock()

		ev := AuthEvent{
			Timestamp: time.Now(),
			RemoteIP:  remoteAddr,
			AuthType:  authType,
			Username:  username,
			Password:  password,
			KeyInfo:   keyInfo,
		}
		if err := h.logger.LogAuthAttempt(ev); err != nil {
			log.Printf("[ERROR] write attacker-ssh.log failed: %v", err)
		}

		// 触发 24 小时封禁（先墙后库）
		triggerBan(username, authType)

		// 始终返回认证失败，蜜罐没有任何有效凭证
		return errors.New("permission denied")
	}

	srvCfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_9.9p1 Ubuntu-3ubuntu1",
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			return nil, recordAndReject("password", c.User(), string(pass), "")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			keySummary := formatPublicKeyTail(key)
			return nil, recordAndReject("publickey", c.User(), "", keySummary)
		},
	}
	srvCfg.AddHostKey(h.signer)

	// NewServerConn 会完成 SSH banner 交换、密钥交换与认证阶段
	// 若是纯 TCP 端口扫描或非 SSH 协议探测，握手会直接失败且不会进入上述认证回调，从而过滤噪音
	_, chans, reqs, err := ssh.NewServerConn(conn, srvCfg)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			// 非认证阶段的噪音连接（如扫描器连上就断、HTTP/TLS 探针等）静默丢弃，不写 attacker-ssh.log
			var netErr net.Error
			if !errors.As(err, &netErr) || !netErr.Timeout() {
				return
			}
		}
		return
	}

	// 正常情况下认证回调已拒绝并断开；若意外走到这里，清理通道并关闭连接
	go ssh.DiscardRequests(reqs)
	for newChan := range chans {
		_ = newChan.Reject(ssh.Prohibited, "authentication required")
	}
}

// formatPublicKeyTail 提取公钥摘要/编码末尾字符串，供 logger 截取后 10 位使用
func formatPublicKeyTail(key ssh.PublicKey) string {
	if key == nil {
		return ""
	}
	// 使用 Marshal() 后的 Base64 编码，确保长度充足且包含完整密钥尾部特征
	encoded := base64.StdEncoding.EncodeToString(key.Marshal())
	return encoded
}

// loadOrGenerateHostKey 从指定路径加载 Ed25519 私钥；若不存在则自动生成并保存
func loadOrGenerateHostKey(path string) (ssh.Signer, error) {
	if data, err := os.ReadFile(path); err == nil {
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("parse host key %q failed: %w", path, err)
		}
		return signer, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read host key %q failed: %w", path, err)
	}

	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create host key dir %q failed: %w", dir, err)
		}
	}

	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key failed: %w", err)
	}

	pemBlock, err := ssh.MarshalPrivateKey(privKey, "")
	if err != nil {
		return nil, fmt.Errorf("marshal private key failed: %w", err)
	}

	pemBytes := pem.EncodeToMemory(pemBlock)
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write host key %q failed: %w", path, err)
	}

	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse generated host key failed: %w", err)
	}
	return signer, nil
}
