package main

import (
	"fmt"
	"path/filepath"
	"time"
)

// Config 保存 SSH 蜜罐运行所需的全部配置项
type Config struct {
	ListenPort          int
	ConnTimeout         time.Duration
	BanDuration         time.Duration
	InitialCleanupDelay time.Duration
	CleanupInterval     time.Duration

	IPTablesChain string
	HostKeyPath   string

	LogDir           string
	LogFileName      string
	CleanerStateFile string

	DBHost string
	DBPort int
	DBUser string
	DBPass string
	DBName string
	DSN    string
}

// DefaultConfig 返回默认配置；部署时请修改 DBPass 等敏感或环境相关字段
func DefaultConfig() Config {
	cfg := Config{
		ListenPort:          22,
		ConnTimeout:         15 * time.Second,
		BanDuration:         24 * time.Hour,
		InitialCleanupDelay: 30 * time.Minute,
		CleanupInterval:     1 * time.Hour,

		IPTablesChain: "SSH_HONEYPOT",
		HostKeyPath:   "./host_ed25519",

		LogDir:      "./logs",
		LogFileName: "attacker-ssh.log",

		DBHost: "127.0.0.1",
		DBPort: 3306,
		DBUser: "honeypot",
		DBPass: "ChangeMe_StrongPass123!",
		DBName: "ssh_honeypot",
	}

	cfg.CleanerStateFile = filepath.Join(cfg.LogDir, "cleaner.state")
	cfg.DSN = fmt.Sprintf(
		"%s:%s@tcp(%s:%d)/%s?charset=utf8mb4&parseTime=true&loc=Local",
		cfg.DBUser,
		cfg.DBPass,
		cfg.DBHost,
		cfg.DBPort,
		cfg.DBName,
	)
	return cfg
}
