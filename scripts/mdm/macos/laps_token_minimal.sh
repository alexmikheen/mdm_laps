#!/bin/bash
# Copyright 2026 Aleksandr Mikheenko
# SPDX-License-Identifier: MIT

# Minimal macOS trigger script that passes the vault token to golaps over stdin.
set -uo pipefail
export PATH="/usr/bin:/bin:/usr/sbin:/sbin"

# Scrub inherited secret and TLS override variables before reading the vault token.
unset LAPS_VAULT_TOKEN LEGACY_ADMIN_PASS OP_SERVICE_ACCOUNT_TOKEN VAULT_TOKEN BWS_ACCESS_TOKEN BW_API_KEY AZURE_CLIENT_SECRET AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN VAULT_SKIP_VERIFY

GOLAPS_SECRET_TOKEN=$(cat <<'__GOLAPS_TOKEN_EOF__'
__VAULT_SERVICE_TOKEN__
__GOLAPS_TOKEN_EOF__
)
GOLAPS_SECRET_LEGACY=""
LAPS_BINARY="/Library/golaps/golaps"

cleanup() {
    unset GOLAPS_SECRET_TOKEN GOLAPS_SECRET_LEGACY
    unset LAPS_VAULT_TOKEN LEGACY_ADMIN_PASS OP_SERVICE_ACCOUNT_TOKEN VAULT_TOKEN BWS_ACCESS_TOKEN BW_API_KEY AZURE_CLIENT_SECRET AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN VAULT_SKIP_VERIFY
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

verify_trusted_binary() {
    local target="$1"
    if [ -L "$target" ] || [ ! -f "$target" ]; then
        echo "[ERROR] $target is missing or a symbolic link."
        return 1
    fi
    local p="$target"
    while :; do
        if [ -L "$p" ]; then
            echo "[ERROR] Untrusted path: $p is a symbolic link."
            return 1
        fi
        local uid mode
        uid=$(stat -f '%u' "$p" 2>/dev/null) || return 1
        mode=$(stat -f '%Lp' "$p" 2>/dev/null) || return 1
        if [ "$uid" != "0" ]; then
            echo "[ERROR] Untrusted path: $p is owned by uid $uid, not root."
            return 1
        fi
        if (( (8#$mode & 022) != 0 )); then
            echo "[ERROR] Untrusted path: $p is writable by group or other (mode $mode)."
            return 1
        fi
        [ "$p" = "/" ] && break
        p=$(dirname "$p")
    done
    return 0
}

if [ "$GOLAPS_SECRET_TOKEN" == "__VAULT_SERVICE_TOKEN__" ] || [ -z "$GOLAPS_SECRET_TOKEN" ]; then
    echo "[ERROR] Vault service token is not configured."
    exit 1
fi

if [[ "$GOLAPS_SECRET_TOKEN" == *$'\n'* ]] || [[ "$GOLAPS_SECRET_TOKEN" == *$'\r'* ]] || [[ "$GOLAPS_SECRET_LEGACY" == *$'\n'* ]] || [[ "$GOLAPS_SECRET_LEGACY" == *$'\r'* ]]; then
    echo "[ERROR] Secrets must not contain line breaks."
    exit 1
fi

if ! verify_trusted_binary "$LAPS_BINARY"; then
    exit 1
fi

echo "[INFO] Starting GoLAPS rotation process..."
printf '%s\n%s\n' "$GOLAPS_SECRET_TOKEN" "$GOLAPS_SECRET_LEGACY" | "$LAPS_BINARY" --secrets-from-stdin
EXIT_CODE=$?
unset GOLAPS_SECRET_TOKEN GOLAPS_SECRET_LEGACY

if [ "$EXIT_CODE" -eq 75 ]; then
    echo "[INFO] GoLAPS skipped rotation (exit 75)."
    exit 0
fi

if [ "$EXIT_CODE" -eq 0 ]; then
    echo "[SUCCESS] GoLAPS rotation completed successfully."
    exit 0
else
    echo "[ERROR] GoLAPS binary failed with exit code $EXIT_CODE."
    exit 1
fi
