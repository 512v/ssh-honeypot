package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func main() {
	listBanned := flag.Bool("list", false, "list all currently banned IPs from MariaDB with index numbers")
	unbanArg := flag.String("unban", "", "unban by list index (e.g. 1) or IP address from iptables and MariaDB")
	flag.Parse()

	cfg := DefaultConfig()

	db, err := NewDB(cfg.DSN, cfg.BanDuration)
	if err != nil {
		log.Fatalf("[FATAL] %v", err)
	}
	defer db.Close()

	fw := NewFirewall(cfg.IPTablesChain, cfg.ListenPort)

	// 1. --list 模式：查询并打印带序号的已封禁 IP 列表
	if *listBanned {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		records, err := db.ListBannedIPs(ctx)
		if err != nil {
			log.Fatalf("[FATAL] %v", err)
		}

		if len(records) == 0 {
			fmt.Println("No banned IPs found in database.")
			return
		}

		fmt.Printf("%-6s %-40s %-22s %-22s %-12s %-18s\n", "NO.", "IP", "BANNED_AT", "EXPIRES_AT", "AUTH", "LAST_USER")
		for i, rec := range records {
			expiresAt := rec.BannedAt.Add(cfg.BanDuration)
			fmt.Printf(
				"%-6d %-40s %-22s %-22s %-12s %-18s\n",
				i+1,
				rec.IP,
				rec.BannedAt.Format("2006-01-02 15:04:05"),
				expiresAt.Format("2006-01-02 15:04:05"),
				rec.AuthMethod,
				rec.LastUsername,
			)
		}
		return
	}

	// 2. --unban <序号或IP> 模式：支持按 --list 序号解封，也兼容直接输入 IP
	if *unbanArg != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		targetIP := *unbanArg
		if idx, err := strconv.Atoi(*unbanArg); err == nil {
			records, err := db.ListBannedIPs(ctx)
			if err != nil {
				log.Fatalf("[FATAL] %v", err)
			}
			if idx < 1 || idx > len(records) {
				log.Fatalf("[FATAL] invalid index %d (valid range: 1..%d)", idx, len(records))
			}
			targetIP = records[idx-1].IP
		}

		if err := fw.EnsureChain(); err != nil {
			log.Fatalf("[FATAL] %v", err)
		}
		if err := fw.UnbanIP(targetIP); err != nil {
			log.Fatalf("[FATAL] %v", err)
		}

		deleted, err := db.DeleteBannedIP(ctx, targetIP)
		if err != nil {
			log.Fatalf("[FATAL] %v", err)
		}

		fmt.Printf("Unbanned %s (iptables rule removed, DB rows deleted: %d).\n", targetIP, deleted)
		return
	}

	// 3. 守护进程模式：初始化日志、防火墙独立链、后台 1h 过期清理协程与 SSH 监听
	logger, err := NewLogger(cfg.LogDir, cfg.LogFileName)
	if err != nil {
		log.Fatalf("[FATAL] %v", err)
	}
	defer logger.Close()

	if err := fw.EnsureChain(); err != nil {
		log.Fatalf("[FATAL] %v", err)
	}

	hp, err := NewHoneypot(cfg, logger, fw, db)
	if err != nil {
		log.Fatalf("[FATAL] %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 启动每 1 小时扫描清理超过 24 小时封禁的后台协程
	go runCleanupLoop(ctx, cfg.CleanupInterval, cfg.BanDuration, fw, db)

	if err := hp.Run(ctx); err != nil {
		log.Fatalf("[FATAL] honeypot stopped with error: %v", err)
	}

	log.Println("[INFO] SSH honeypot exited cleanly")
}

// runCleanupLoop 每隔 interval（默认 1 小时）扫描一次 MariaDB，清理超过 banDuration（默认 24 小时）的封禁记录
func runCleanupLoop(ctx context.Context, interval, banDuration time.Duration, fw *Firewall, db *DB) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cleanupExpiredBans(ctx, banDuration, fw, db)
		}
	}
}

func cleanupExpiredBans(parentCtx context.Context, banDuration time.Duration, fw *Firewall, db *DB) {
	ctx, cancel := context.WithTimeout(parentCtx, 30*time.Second)
	defer cancel()

	now := time.Now()
	expiredIPs, err := db.GetExpiredIPs(ctx, now)
	if err != nil {
		log.Printf("[ERROR] cleanup query expired IPs failed: %v", err)
		return
	}
	if len(expiredIPs) == 0 {
		return
	}

	var unbannedCount int
	for _, ip := range expiredIPs {
		if err := fw.UnbanIP(ip); err != nil {
			log.Printf("[ERROR] cleanup unban iptables failed for %s: %v", ip, err)
			continue
		}
		unbannedCount++
	}

	if unbannedCount == 0 {
		return
	}

	cutoff := now.Add(-banDuration)
	deletedRows, err := db.DeleteExpiredIPs(ctx, cutoff)
	if err != nil {
		log.Printf("[ERROR] cleanup delete expired DB rows failed: %v", err)
		return
	}

	log.Printf("[INFO] cleanup completed: unbanned %d expired IP(s), deleted %d DB row(s)", unbannedCount, deletedRows)
}
