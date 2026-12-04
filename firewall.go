package main

import (
	"bytes"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// Firewall 封装基于 iptables 独立链的 IP 封禁与解封操作
type Firewall struct {
	mu    sync.Mutex
	chain string
	port  int
}

// NewFirewall 创建防火墙管理器实例
func NewFirewall(chain string, port int) *Firewall {
	return &Firewall{
		chain: chain,
		port:  port,
	}
}

// EnsureChain 初始化独立链（如 SSH_HONEYPOT），并在 INPUT 链挂载对应端口的跳转规则
func (f *Firewall) EnsureChain() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	// 1. 检查独立链是否存在，不存在则创建（-N）
	if err := f.runIPTablesLocked("-L", f.chain, "-n"); err != nil {
		if err := f.runIPTablesLocked("-N", f.chain); err != nil {
			return fmt.Errorf("create iptables chain %q failed: %w", f.chain, err)
		}
	}

	// 2. 检查 INPUT 链中是否已存在发往目标端口并跳入独立链的规则
	portStr := strconv.Itoa(f.port)
	checkArgs := []string{"-C", "INPUT", "-p", "tcp", "--dport", portStr, "-j", f.chain}
	if err := f.runIPTablesLocked(checkArgs...); err != nil {
		insertArgs := []string{"-I", "INPUT", "1", "-p", "tcp", "--dport", portStr, "-j", f.chain}
		if err := f.runIPTablesLocked(insertArgs...); err != nil {
			return fmt.Errorf("attach INPUT jump rule for port %d to chain %q failed: %w", f.port, f.chain, err)
		}
	}

	return nil
}

// BanIP 在独立链中添加针对指定 IP 的 DROP 规则（若已存在则不重复添加）
func (f *Firewall) BanIP(rawIP string) error {
	ip, err := normalizeIP(rawIP)
	if err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	// 避免因并发或重启同步导致重复追加同一条 DROP 规则
	if err := f.runIPTablesLocked("-C", f.chain, "-s", ip, "-j", "DROP"); err == nil {
		return nil
	}

	if err := f.runIPTablesLocked("-A", f.chain, "-s", ip, "-j", "DROP"); err != nil {
		return fmt.Errorf("ban ip %s in chain %s failed: %w", ip, f.chain, err)
	}

	return nil
}

// UnbanIP 从独立链中删除指定 IP 的 DROP 规则（若规则不存在则视为已解封）
func (f *Firewall) UnbanIP(rawIP string) error {
	ip, err := normalizeIP(rawIP)
	if err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	// 若规则不存在，不视为致命错误，便于与数据库清理保持幂等
	if err := f.runIPTablesLocked("-C", f.chain, "-s", ip, "-j", "DROP"); err != nil {
		return nil
	}

	// 循环删除以防历史残留多条相同规则
	for {
		if err := f.runIPTablesLocked("-C", f.chain, "-s", ip, "-j", "DROP"); err != nil {
			break
		}
		if err := f.runIPTablesLocked("-D", f.chain, "-s", ip, "-j", "DROP"); err != nil {
			return fmt.Errorf("unban ip %s from chain %s failed: %w", ip, f.chain, err)
		}
	}

	return nil
}

// ListChainRules 返回当前独立链的原始规则输出（便于排查或调试）
func (f *Firewall) ListChainRules() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	cmd := exec.Command("iptables", "-L", f.chain, "-n", "--line-numbers")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("list iptables chain %s failed: %w (%s)", f.chain, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func (f *Firewall) runIPTablesLocked(args ...string) error {
	// -w 让 iptables 在内核 xtables 锁被占用时等待，减少瞬时锁冲突
	fullArgs := append([]string{"-w"}, args...)
	cmd := exec.Command("iptables", fullArgs...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// normalizeIP 校验并规范化 IP 字符串（支持去除 host:port 中的端口）
func normalizeIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	parsed := net.ParseIP(s)
	if parsed == nil {
		return "", fmt.Errorf("invalid IP address: %q", raw)
	}
	return parsed.String(), nil
}
