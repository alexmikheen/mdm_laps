#!/bin/bash
# Copyright 2026 Aleksandr Mikheenko
# SPDX-License-Identifier: MIT

# Fleet MDM trigger script for GoLAPS on macOS (runs as root).
# Fleet substitutes FLEET_SECRET_* values on the server before execution.
# Set FLEET_SECRET_GOLAPS_LEGACY_PASS to an empty string when not migrating a legacy admin.
set -uo pipefail
export PATH="/usr/bin:/bin:/usr/sbin:/sbin"

LAPS_BINARY="/Library/golaps/golaps"

# Scrub inherited secret and TLS override variables before reading Fleet secrets.
unset LAPS_VAULT_TOKEN LEGACY_ADMIN_PASS OP_SERVICE_ACCOUNT_TOKEN VAULT_TOKEN BWS_ACCESS_TOKEN BW_API_KEY AZURE_CLIENT_SECRET AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN VAULT_SKIP_VERIFY

# Read Fleet-substituted secrets into private unexported variables with single-quoted heredocs.
GOLAPS_SECRET_TOKEN=$(cat <<'__GOLAPS_TOKEN_EOF__'
$FLEET_SECRET_GOLAPS_VAULT_TOKEN
__GOLAPS_TOKEN_EOF__
)

GOLAPS_SECRET_LEGACY=$(cat <<'__GOLAPS_LEGACY_EOF__'
$FLEET_SECRET_GOLAPS_LEGACY_PASS
__GOLAPS_LEGACY_EOF__
)

CHILD_PID=""
CAFFEINATE_PID=""

forward_signal() {
    local sig="$1"
    trap '' INT TERM
    if [ -n "$CHILD_PID" ]; then
        kill "-$sig" "$CHILD_PID" 2>/dev/null || true
        wait "$CHILD_PID" 2>/dev/null || true
    fi
}

cleanup() {
    unset GOLAPS_SECRET_TOKEN GOLAPS_SECRET_LEGACY
    unset LAPS_VAULT_TOKEN LEGACY_ADMIN_PASS OP_SERVICE_ACCOUNT_TOKEN VAULT_TOKEN BWS_ACCESS_TOKEN BW_API_KEY AZURE_CLIENT_SECRET AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN VAULT_SKIP_VERIFY
    if [ -n "$CAFFEINATE_PID" ]; then
        kill "$CAFFEINATE_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'forward_signal INT; exit 130' INT
trap 'forward_signal TERM; exit 143' TERM

# Check that the binary and every parent directory are root-owned and not group/other writable.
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

# Abort if the Fleet secret was not substituted or is empty.
# Split the literal marker so Fleet does not substitute inside the check.
if [ -z "$GOLAPS_SECRET_TOKEN" ] || [ "$GOLAPS_SECRET_TOKEN" = '$''FLEET_SECRET_GOLAPS_VAULT_TOKEN' ]; then
    echo "[ERROR] FLEET_SECRET_GOLAPS_VAULT_TOKEN is empty or not configured."
    exit 1
fi

if [ "$GOLAPS_SECRET_LEGACY" = '$''FLEET_SECRET_GOLAPS_LEGACY_PASS' ]; then
    GOLAPS_SECRET_LEGACY=""
fi

if [[ "$GOLAPS_SECRET_TOKEN" == *$'\n'* ]] || [[ "$GOLAPS_SECRET_TOKEN" == *$'\r'* ]] || [[ "$GOLAPS_SECRET_LEGACY" == *$'\n'* ]] || [[ "$GOLAPS_SECRET_LEGACY" == *$'\r'* ]]; then
    echo "[ERROR] Secrets must not contain line breaks."
    exit 1
fi

# Skip rotation on very low battery to avoid state desync during sudden shutdown.
BATT_INFO=$(pmset -g batt 2>/dev/null || true)
if grep -qi "Battery Power" <<< "$BATT_INFO" || grep -qi "Discharging" <<< "$BATT_INFO"; then
    BATT_PCT=$(echo "$BATT_INFO" | grep -oE '[0-9]+%' | tr -d '%' | head -n 1)
    if [[ -n "$BATT_PCT" && "$BATT_PCT" -lt 10 ]]; then
        echo "[WARNING] Battery is below 10% ($BATT_PCT%). Skipping rotation."
        exit 0
    fi
fi

# Check binary integrity before running GoLAPS as root.
if ! verify_trusted_binary "$LAPS_BINARY"; then
    echo "[ERROR] Refusing to run untrusted binary $LAPS_BINARY."
    exit 1
fi

echo "[INFO] Starting GoLAPS rotation..."

# Stay below Fleet Orbit's default 300s script timeout so GoLAPS can save prompt state and commit to the vault.
export LAPS_RUN_BUDGET_SECONDS="${LAPS_RUN_BUDGET_SECONDS:-260}"
export LAPS_DIALOG_WAIT_SECONDS="${LAPS_DIALOG_WAIT_SECONDS:-200}"
export LAPS_WRONG_PASSWORD_PAUSE_SECONDS="${LAPS_WRONG_PASSWORD_PAUSE_SECONDS:-120}"

# Keep the system awake during vault calls without wrapping the GoLAPS child PID.
/usr/bin/caffeinate -i -w "$$" >/dev/null 2>&1 &
CAFFEINATE_PID=$!

# Pass secrets over stdin and wait on the background child so SIGTERM forwards immediately to GoLAPS.
printf '%s\n%s\n' "$GOLAPS_SECRET_TOKEN" "$GOLAPS_SECRET_LEGACY" | "$LAPS_BINARY" --secrets-from-stdin &
CHILD_PID=$!
unset GOLAPS_SECRET_TOKEN GOLAPS_SECRET_LEGACY

EXIT_CODE=0
wait "$CHILD_PID" || EXIT_CODE=$?
CHILD_PID=""

if [ "$EXIT_CODE" -eq 75 ]; then
    echo "[INFO] GoLAPS skipped rotation (exit 75)."
    exit 0
fi

if [ "$EXIT_CODE" -ne 0 ]; then
    echo "[ERROR] GoLAPS failed with exit code $EXIT_CODE."
    exit "$EXIT_CODE"
fi

echo "[SUCCESS] GoLAPS rotation completed."
exit 0
