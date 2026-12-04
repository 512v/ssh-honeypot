package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const timeFormat = "2006-01-02 15:04:05"

// cleanerState 用于持久化清理协程的时间调度信息，供 --status 读取
type cleanerState struct {
	LastCleanup *time.Time `json:"last_cleanup,omitempty"`
	NextCleanup *time.Time `json:"next_cleanup,omitempty"`
}

func main() {
	listBanned := flag.Bool("list", false, "list banned IPs with index, IP, and banned time")
	unbanArg := flag.String("unban", "", "unban by list index or IP address")
	showStatus := flag.Bool("status", false, "show cleaner schedule status")
	flag.Parse()

	cfg := DefaultConfig()

	// --status 模式：读取清理协程状态并按指定格式输出
	if *showStatus {
		printCleanerStatus(cfg.CleanerStateFile)
		return
	}

	db, err := NewDB(cfg.DSN, cfg.BanDuration)
	if err != nil {
		log.Fatalf("[FATAL] %v", err)
	}
	defer db.Close()

	fw := NewFirewall(cfg.IPTablesChain, cfg.ListenPort)

	// 1. --list 模式：仅显示序号、IP、Ban 的时间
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

		fmt.Printf("%-6s %-40s %-20s\n", "NO.", "IP", "BANNED_AT")
		for i, rec := range records {
			fmt.Printf(
				"%-6d %-40s %-20s\n",
				i+1,
				rec.IP,
				rec.BannedAt.Format(timeFormat),
			)
		}
		return
	}

	// 2. --unban <序号或IP> 模式：支持按序号解封，也兼容直接输入 IP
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

		if _, err := db.DeleteBannedIP(ctx, targetIP); err != nil {
			log.Fatalf("[FATAL] %v", err)
		}

		fmt.Printf("Successfully unbanned %s (iptables rule removed and MariaDB record deleted)\n", targetIP)
		return
	}

	// 3. 守护进程模式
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

	// 启动清理协程：首次延迟 InitialCleanupDelay（默认 30 分钟），之后每次在上次清理时间上加 CleanupInterval（默认 1 小时）
	go runCleanupLoop(ctx, cfg.InitialCleanupDelay, cfg.CleanupInterval, cfg.BanDuration, cfg.CleanerStateFile, fw, db)

	if err := hp.Run(ctx); err != nil {
		log.Fatalf("[FATAL] honeypot stopped with error: %v", err)
	}

	log.Println("[INFO] SSH honeypot exited cleanly")
}

// printCleanerStatus 打印清理协程的上一次与下一次清理时间
func printCleanerStatus(statePath string) {
	lastStr := "N/A"
	nextStr := "N/A"

	if st, err := loadCleanerState(statePath); err == nil {
		if st.LastCleanup != nil {
			lastStr = st.LastCleanup.Format(timeFormat)
		}
		if st.NextCleanup != nil {
			nextStr = st.NextCleanup.Format(timeFormat)
		}
	}

	fmt.Println("Cleaner Status")
	fmt.Printf("Last Cleanup : %s\n", lastStr)
	fmt.Printf("Next Cleanup : %s\n", nextStr)
}

func loadCleanerState(statePath string) (cleanerState, error) {
	var st cleanerState
	data, err := os.ReadFile(statePath)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, err
	}
	return st, nil
}

func saveCleanerState(statePath string, st cleanerState) error {
	if dir := filepath.Dir(statePath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := statePath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o640); err != nil {
		return err
	}
	return os.Rename(tmpPath, statePath)
}

// runCleanupLoop 首次等待 initialDelay（默认 30 分钟）执行扫描；
// 之后每次在本次实际清理时间的基础上加 interval（默认 1 小时）推算下一次清理时间。
func runCleanupLoop(
	ctx context.Context,
	initialDelay, interval, banDuration time.Duration,
	statePath string,
	fw *Firewall,
	db *DB,
) {
	startTime := time.Now()
	firstRunAt := startTime.Add(initialDelay)

	// 记录初始预计首次清理时间（此时尚未执行过清理，LastCleanup 为 nil）
	if err := saveCleanerState(statePath, cleanerState{
		NextCleanup: &firstRunAt,
	}); err != nil {
		log.Printf("[WARN] save initial cleaner state failed: %v", err)
	}

	waitDuration := time.Until(firstRunAt)
	if waitDuration > 0 {
		timer := time.NewTimer(waitDuration)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}

	for {
		if ctx.Err() != nil {
			return
		}

		execTime := time.Now()
		cleanupExpiredBans(ctx, execTime, banDuration, fw, db)

		nextTime := execTime.Add(interval)
		lastCopy := execTime
		nextCopy := nextTime
		if err := saveCleanerState(statePath, cleanerState{
			LastCleanup: &lastCopy,
			NextCleanup: &nextCopy,
		}); err != nil {
			log.Printf("[WARN] save cleaner state failed: %v", err)
		}

		sleepDur := time.Until(nextTime)
		if sleepDur <= 0 {
			continue
		}

		timer := time.NewTimer(sleepDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func cleanupExpiredBans(parentCtx context.Context, now time.Time, banDuration time.Duration, fw *Firewall, db *DB) {
	ctx, cancel := context.WithTimeout(parentCtx, 30*time.Second)
	defer cancel()

	expiredIPs, err := db.GetExpiredIPs(ctx, now)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			log.Printf("[ERROR] cleanup query expired IPs failed: %v", err)
		}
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
