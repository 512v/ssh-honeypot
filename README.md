# 一、 完整需求

## 1. 基础配置与环境

* 在 Arch Linux 环境下使用 VS Code 开发，采用 **Go 语言** 实现。
* 监听端口（默认 `22`）和日志存储目录直接以配置变量/常量的形式写在程序头部，方便后续修改。

## 2. 伪装交互与统一认证拒绝策略

* 当新 IP 连接时，提供正常的 SSH 协议交互。
* 无论是**密码认证**还是**密钥认证**，均视为无效（蜜罐无任何有效凭证）。
* 攻击者提交一次认证（如输入一次密码或尝试一次公钥）后，正常返回“认证失败 / 密码错误”提示，并立即中断会话。

## 3. 基于 `iptables` 与 MariaDB 的 24 小时封禁机制

* 认证失败一次后，立即调用系统防火墙（`iptables`）将该攻击者 IP 的后续所有流量设为 `DROP`（静默丢弃，使其在接下来 24 小时内无法再次建立 TCP 连接），实现“每个 IP 每天最多连接一次”的效果。
* **持久化存储**：使用 **MariaDB** 存储当前处于封禁状态的 IP 及封禁时间，避免数据驻留内存导致占用过高或重启丢失。
* **定时后台清理（自动解封）**：在 Go 中开启一个极轻量的后台协程（`time.Ticker`，每 1 小时扫描一次 MariaDB），查询所有封禁时间超过 24 小时的记录，执行 `iptables` 解封并从数据库中清理。
* **无重入累加**：不延长已封禁 IP 的惩罚时间；24 小时解封后若再次连接，按新连接重新封禁 24 小时。由于底层 `iptables` 已阻断流量，写入前无需先查重判断该 IP 是否已在库中。

## 4. 互联网噪音过滤与详细日志

* 过滤掉端口扫描器、非 SSH 协议探测等互联网背景噪音，仅在检测到明确的 SSH 协议握手/认证尝试时才记录日志并触发封禁。
* 将攻击详情（来源 IP、尝试的用户名、密码长度、认证方式/尝试的操作、时间戳等）写入指定目录下的日志文件中。

## 5. CLI 命令行管理功能

* 程序直接运行为服务端守护模式；同时支持命令行参数：
* `--list`：查看当前 MariaDB 中记录的所有已封禁 IP 列表。
* `--unban <IP>`：手动解除指定 IP 的 `iptables` 封禁，并同步从 MariaDB 中删除该记录，防止后续自动解封时产生冲突或报错。

## 6.日志功能需求复述

* **存储文件与路径**：日志保存在指定日志目录下的 `attacker-ssh.log` 文件中，日志目录在程序头部配置，方便后续修改。
* **触发条件**：过滤端口扫描与非 SSH 噪音，仅在明确的 SSH 认证尝试时记录，并与 24 小时封禁联动。
* **格式规范**：每个字段使用 `[]` 包裹，字段之间不使用 `|` 分隔。
* **记录内容**：
* 时间精确到秒（如 `2026-12-04 13:05:12`）。
* 来源 IP 与端口（如 `IP=185.220.101.42:54812`）。
* 认证方式（如 `AUTH=password` 或 `AUTH=publickey`）。
* 尝试的用户名（如 `USER="root"`）。
* 按认证方式区分凭证字段，不混用：
* 密码认证（`password`）：显示 `PASS="..."`，不显示 `KEY=`。
* 密钥认证（`publickey`）：显示 `KEY="..."`（仅保留密钥内容/指纹的后 10 位），不显示 `PASS=`。

## `attacker-ssh.log` 样式预览

```text
[2026-12-04 13:05:12] [IP=185.220.101.42:54812] [AUTH=password] [USER="root"] [PASS="123456"]
[2026-12-04 13:08:47] [IP=45.155.205.99:39201] [AUTH=password] [USER="admin"] [PASS="P@ssw0rd!"]
[2026-12-04 13:12:03] [IP=103.21.244.11:61004] [AUTH=publickey] [USER="ubuntu"] [KEY="9a8b7c6d5e"]
```

---

# 二、 完整优化项复述

1. **每 1 小时后台协程定时清理**：完全由 Go 后台定时协程（`time.Ticker`，每 1 小时一次）扫描数据库并清理超过 24 小时的封禁记录，内存占用极低，且与主连接响应逻辑彻底解耦。
2. **`iptables` 使用独立链**：不直接向系统默认链混杂规则，而是为蜜罐创建独立链管理封禁与解封规则，隔离性更好、清理更安全。
3. **数据库 `ip` 字段设为主键（`PRIMARY KEY`）或唯一索引（`UNIQUE`）**：防止几毫秒内同一 IP 的并发请求导致数据库出现重复记录或写入错误。
4. **处理数据库与 `iptables` 写入顺序的短暂不一致**：在封禁动作中对 `iptables` 调用加互斥锁，并采用“先执行 `iptables` 添加规则、成功后再写入数据库（若 `iptables` 失败则不写库）”的顺序，杜绝并发竞态导致的“库里有但防火墙没封”或“防火墙封了但库里没记录”的状态不一致。

---
# 准备工作
## 1. MariaDB 数据库与表结构创建
```mysql
-- 1. 创建数据库与专用账号（请按需修改密码和主机限制）
CREATE DATABASE IF NOT EXISTS ssh_honeypot
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;
```

```mysql
CREATE USER IF NOT EXISTS 'honeypot'@'127.0.0.1' IDENTIFIED BY 'ChangeMe_StrongPass123!';
```
```mysql
GRANT ALL PRIVILEGES ON ssh_honeypot.* TO 'honeypot'@'127.0.0.1';
FLUSH PRIVILEGES;
```
```mysql
USE ssh_honeypot;
```
```mysql
-- 2. 创建已封禁 IP 表
-- ip 设为主键防并发重复；banned_at 用 DATETIME(6) 记录精确时间，便于计算是否超过 24 小时
CREATE TABLE IF NOT EXISTS banned_ips (
    ip VARCHAR(45) NOT NULL COMMENT '攻击者 IPv4/IPv6 地址',
    banned_at DATETIME(6) NOT NULL COMMENT '封禁起始时间',
    last_username VARCHAR(255) NOT NULL DEFAULT '' COMMENT '触发封禁时的尝试用户名',
    auth_method VARCHAR(32) NOT NULL DEFAULT '' COMMENT '触发封禁的认证方式（password/publickey）',
    PRIMARY KEY (ip),
    INDEX idx_banned_at (banned_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='当前处于 24 小时封禁期的攻击者 IP';
```

## 2. o 项目目录结构（VS Code / Arch Linux）
```shell
mkdir -p scripts && touch go.mod go.sum main.go config.go db.go firewall.go honeypot.go logger.go scripts/init_iptables.sh
```
```shell
ssh-honeypot/
├── go.mod                  # Go 模块定义（如 module ssh-honeypot）
├── go.sum                  # 依赖校验文件
├── main.go                 # 入口：头部配置常量、CLI 参数解析（--list / --unban）、启动守护进程与 1h 清理协程
├── config.go               # 集中放置监听端口、日志目录、DB 连接串、封禁时长（24h）等配置变量/常量
├── db.go                   # MariaDB 连接池、插入封禁记录、查询已封禁列表、删除过期/解封记录
├── firewall.go             # iptables 独立链初始化、封禁/解封封装、iptables 操作互斥锁
├── honeypot.go             # SSH 服务端监听、连接超时控制、协议握手/认证回调、噪音过滤
├── logger.go               # 日志目录初始化、安全转义格式化、写入详细攻击日志
└── scripts/
    └── init_iptables.sh    # 可选：手动初始化或检查 iptables 独立链的辅助脚本
```
初始化模块与依赖
```shell
go mod init ssh-honeypot
go get golang.org/x/crypto/ssh
go get github.com/go-sql-driver/mysql
```
## 3. iptables 独立链创建与规则设计
```shell
# 1. 创建独立链（若已存在会报错，可先判断或忽略）
iptables -N SSH_HONEYPOT

# 2. 在 INPUT 链中将发往端口 22 的 TCP 新连接/入站流量跳入 SSH_HONEYPOT
# 注意：使用 -C 检查是否已存在，避免重复插入
iptables -C INPUT -p tcp --dport 22 -j SSH_HONEYPOT 2>/dev/null || \
    iptables -I INPUT -p tcp --dport 22 -j SSH_HONEYPOT
```

## 4.建议编写顺序（按依赖层级从底层到上层）

1. **`go.mod` & `go.sum**`
* 先声明模块名（如 `ssh-honeypot`）和依赖（`golang.org/x/crypto`、`[github.com/go-sql-driver/mysql](https://github.com/go-sql-driver/mysql)`），让 VS Code 和 `gopls` 正常解析类型与包。


2. **`config.go`**
* 放置程序头部的核心配置项（监听端口默认 `22`、日志目录路径、MariaDB 连接参数、封禁时长 `24h`、后台清理周期 `1h`、独立链名等），供其他模块引用。


3. **`logger.go`**
* 实现 `attacker-ssh.log` 的写入逻辑（精确到秒的时间、`[]` 包裹、无 `|`、密码/密钥互斥、密钥取后 10 位、控制字符转义），属于无外部强依赖的基础组件。


4. **`firewall.go`**
* 封装 `SSH_HONEYPOT` 独立链初始化、加锁执行 `iptables` 封禁/解封命令（配合“先墙后库”顺序），独立于业务与数据库。


5. **`db.go`**
* 封装 MariaDB 连接池、插入/更新封禁记录（含到期重连刷新时间）、查询已封禁列表（供 `--list` 使用）、删除指定 IP（供 `--unban` 使用）以及查询/清理超 24 小时记录。


6. **`honeypot.go`**
* 组合 `config`、`logger`、`firewall`、`db`，实现 SSH 监听、连接超时控制、过滤扫描/非 SSH 噪音、密码与密钥统一拒绝、触发日志与“先墙后库”封禁。


7. **`main.go`**
* 组装 CLI 参数解析（默认守护运行、`--list`、`--unban <IP>`）、启动 1 小时 `time.Ticker` 过期清理协程、优雅退出信号处理。


8. **`scripts/init_iptables.sh` & `README.md**`
* `init_iptables.sh` 放独立链初始化与状态检查辅助脚本；`README.md` 补充建表 SQL 与运行说明。



按这个顺序写，每写完一个文件都能清晰看到它被谁调用，不容易卡类型或循环依赖。确定后就可以从第 1 步开始写起。