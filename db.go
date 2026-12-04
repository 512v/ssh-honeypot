package main

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

// BannedRecord 对应 MariaDB 中 banned_ips 表的一条封禁记录
type BannedRecord struct {
	IP           string
	BannedAt     time.Time
	LastUsername string
	AuthMethod   string
}

// DB 封装 MariaDB 连接池与 banned_ips 数据操作
type DB struct {
	conn        *sql.DB
	banDuration time.Duration
}

// NewDB 初始化 MariaDB 连接池并验证连通性
func NewDB(dsn string, banDuration time.Duration) (*DB, error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("open mariadb connection failed: %w", err)
	}

	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(8)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping mariadb failed: %w", err)
	}

	return &DB{
		conn:        db,
		banDuration: banDuration,
	}, nil
}

// Close 关闭数据库连接池
func (d *DB) Close() error {
	if d.conn == nil {
		return nil
	}
	return d.conn.Close()
}

// UpsertBannedIP 写入或更新封禁记录
// 若 IP 已存在（例如 24 小时到期后再次触发封禁），刷新 banned_at、last_username 与 auth_method
func (d *DB) UpsertBannedIP(ctx context.Context, ip string, bannedAt time.Time, username, authMethod string) error {
	normIP, err := normalizeIP(ip)
	if err != nil {
		return err
	}

	const query = `
INSERT INTO banned_ips (ip, banned_at, last_username, auth_method)
VALUES (?, ?, ?, ?)
ON DUPLICATE KEY UPDATE
	banned_at = VALUES(banned_at),
	last_username = VALUES(last_username),
	auth_method = VALUES(auth_method)
`

	if _, err := d.conn.ExecContext(ctx, query, normIP, bannedAt, username, authMethod); err != nil {
		return fmt.Errorf("upsert banned_ip %s failed: %w", normIP, err)
	}
	return nil
}

// ListBannedIPs 查询当前 banned_ips 表中的所有记录（按封禁时间倒序）
func (d *DB) ListBannedIPs(ctx context.Context) ([]BannedRecord, error) {
	const query = `
SELECT ip, banned_at, last_username, auth_method
FROM banned_ips
ORDER BY banned_at DESC
`

	rows, err := d.conn.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("query banned_ips failed: %w", err)
	}
	defer rows.Close()

	var list []BannedRecord
	for rows.Next() {
		var rec BannedRecord
		if err := rows.Scan(&rec.IP, &rec.BannedAt, &rec.LastUsername, &rec.AuthMethod); err != nil {
			return nil, fmt.Errorf("scan banned_ip row failed: %w", err)
		}
		list = append(list, rec)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate banned_ips rows failed: %w", err)
	}

	return list, nil
}

// DeleteBannedIP 删除指定 IP 的封禁记录（供 --unban 调用）
func (d *DB) DeleteBannedIP(ctx context.Context, rawIP string) (int64, error) {
	normIP, err := normalizeIP(rawIP)
	if err != nil {
		return 0, err
	}

	const query = `DELETE FROM banned_ips WHERE ip = ?`
	res, err := d.conn.ExecContext(ctx, query, normIP)
	if err != nil {
		return 0, fmt.Errorf("delete banned_ip %s failed: %w", normIP, err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("rows affected for delete %s failed: %w", normIP, err)
	}
	return affected, nil
}

// GetExpiredIPs 查询已超过封禁时长（默认 24 小时）的 IP 列表
func (d *DB) GetExpiredIPs(ctx context.Context, now time.Time) ([]string, error) {
	cutoff := now.Add(-d.banDuration)

	const query = `
SELECT ip
FROM banned_ips
WHERE banned_at <= ?
`

	rows, err := d.conn.QueryContext(ctx, query, cutoff)
	if err != nil {
		return nil, fmt.Errorf("query expired banned_ips failed: %w", err)
	}
	defer rows.Close()

	var expired []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, fmt.Errorf("scan expired ip failed: %w", err)
		}
		expired = append(expired, ip)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate expired banned_ips failed: %w", err)
	}

	return expired, nil
}

// DeleteExpiredIPs 删除早于指定截止时间（通常为 now - banDuration）的过期记录
func (d *DB) DeleteExpiredIPs(ctx context.Context, cutoff time.Time) (int64, error) {
	const query = `DELETE FROM banned_ips WHERE banned_at <= ?`
	res, err := d.conn.ExecContext(ctx, query, cutoff)
	if err != nil {
		return 0, fmt.Errorf("delete expired banned_ips failed: %w", err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("rows affected for expired delete failed: %w", err)
	}
	return affected, nil
}
