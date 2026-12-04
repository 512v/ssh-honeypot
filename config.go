package main

import (
	"fmt"
	"time"
)

// ==========================================
// 顶部核心配置（按需修改）
// ==========================================
const (
	ListenPort      = 22                 // SSH 蜜罐监听端口（默认 22）
	LogDir          = "./logs"           // 日志文件存放目录（内部固定写 attacker-ssh.log）
	LogFileName     = "attacker-ssh.log" // 攻击日志文件名
	HostKeyPath     = "./host_ed25519"   // SSH 服务端私钥文件路径（不存在会自动生成）
	IPTablesChain   = "SSH_HONEYPOT"     // 蜜罐专用 iptables 独立链名称
	BanDuration     = 24 * time.Hour     // 单次封禁时长：24 小时
	CleanupInterval = 1 * time.Hour      // 后台协程扫描清理过期封禁的周期：每 1 小时
	ConnTimeout     = 15 * time.Second   // 单条 SSH 连接协议/认证超时时间（过滤卡死/噪音连接）

	// MariaDB 连接配置
	DBHost = "127.0.0.1"
	DBPort = 3306
	DBUser = "honeypot"
	DBPass = "ChangeMe_StrongPass123!"
	DBName = "ssh_honeypot"
)

// Config 聚合运行时配置
type Config struct {
	ListenPort      int
	LogDir          string
	LogFileName     string
	HostKeyPath     string
	IPTablesChain   string
	BanDuration     time.Duration
	CleanupInterval time.Duration
	ConnTimeout     time.Duration
	DSN             string
}

// DefaultConfig 返回默认配置
func DefaultConfig() Config {
	dsn := fmt.Sprintf(
		"%s:%s@tcp(%s:%d)/%s?parseTime=true&loc=Local&charset=utf8mb4",
		DBUser, DBPass, DBHost, DBPort, DBName,
	)

	return Config{
		ListenPort:      ListenPort,
		LogDir:          LogDir,
		LogFileName:     LogFileName,
		HostKeyPath:     HostKeyPath,
		IPTablesChain:   IPTablesChain,
		BanDuration:     BanDuration,
		CleanupInterval: CleanupInterval,
		ConnTimeout:     ConnTimeout,
		DSN:             dsn,
	}
}
