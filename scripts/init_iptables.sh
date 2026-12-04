#!/usr/bin/env bash
set -euo pipefail

# 与 config.go 中的默认值保持一致，可通过环境变量覆盖
CHAIN="${HONEYPOT_CHAIN:-SSH_HONEYPOT}"
PORT="${HONEYPOT_PORT:-22}"

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        echo "[ERROR] Please run this script as root (e.g., sudo $0 $*)" >&2
        exit 1
    fi
}

chain_exists() {
    iptables -w -L "$CHAIN" -n >/dev/null 2>&1
}

init_chain() {
    require_root

    if chain_exists; then
        echo "[INFO] Chain '$CHAIN' already exists."
    else
        iptables -w -N "$CHAIN"
        echo "[INFO] Created chain '$CHAIN'."
    fi

    if iptables -w -C INPUT -p tcp --dport "$PORT" -j "$CHAIN" >/dev/null 2>&1; then
        echo "[INFO] INPUT jump rule for tcp/$PORT -> '$CHAIN' already exists."
    else
        iptables -w -I INPUT 1 -p tcp --dport "$PORT" -j "$CHAIN"
        echo "[INFO] Inserted INPUT jump rule for tcp/$PORT -> '$CHAIN'."
    fi
}

show_status() {
    echo "=== INPUT jump rules for tcp/$PORT ==="
    iptables -w -L INPUT -n --line-numbers | grep -E "Chain|$CHAIN" || true

    echo ""
    echo "=== Chain '$CHAIN' rules ==="
    if chain_exists; then
        iptables -w -L "$CHAIN" -n --line-numbers
    else
        echo "[WARN] Chain '$CHAIN' does not exist."
    fi
}

flush_chain() {
    require_root

    while iptables -w -C INPUT -p tcp --dport "$PORT" -j "$CHAIN" >/dev/null 2>&1; do
        iptables -w -D INPUT -p tcp --dport "$PORT" -j "$CHAIN"
    done

    if chain_exists; then
        iptables -w -F "$CHAIN"
        iptables -w -X "$CHAIN"
        echo "[INFO] Removed jump rules and deleted chain '$CHAIN'."
    else
        echo "[INFO] Chain '$CHAIN' does not exist; nothing to clean."
    fi
}

usage() {
    cat <<EOF
Usage: $0 [--init | --status | --flush]

Options:
  --init     Create $CHAIN chain and attach INPUT jump rule for tcp/$PORT (default)
  --status   Show INPUT jump rule and current rules in $CHAIN
  --flush    Remove INPUT jump rules, flush and delete $CHAIN chain
EOF
}

case "${1:---init}" in
    --init)
        init_chain
        ;;
    --status)
        show_status
        ;;
    --flush)
        flush_chain
        ;;
    -h|--help)
        usage
        ;;
    *)
        echo "[ERROR] Unknown option: $1" >&2
        usage >&2
        exit 1
        ;;
esac