#!/bin/bash
# Copyright 2026 Aleksandr Mikheenko
# SPDX-License-Identifier: MIT

# MDM trigger script for GoLAPS on macOS (run as root).
# Use -u and pipefail, not -e, because preflight checks exit 0 on skip conditions.
set -uo pipefail
export PATH="/usr/bin:/bin:/usr/sbin:/sbin"

# Scrub generic secret and TLS override variables before reading MDM secrets.
unset LAPS_VAULT_TOKEN LEGACY_ADMIN_PASS VAULT_SKIP_VERIFY

# Replace placeholders with real secrets in your MDM only. Never commit secrets to Git.
export LAPS_VAULT_TYPE="__VAULT_TYPE__"
GOLAPS_SECRET_TOKEN=$(cat <<'__GOLAPS_TOKEN_EOF__'
__VAULT_SERVICE_TOKEN_OPTIONAL__
__GOLAPS_TOKEN_EOF__
)
GOLAPS_SECRET_LEGACY=$(cat <<'__GOLAPS_LEGACY_EOF__'
__LEGACY_ADMIN_PASSWORD_OPTIONAL__
__GOLAPS_LEGACY_EOF__
)
LAPS_BINARY="/Library/golaps/golaps"
CHILD_PID=""
SLEEP_PID=""
CAFFEINATE_PID=""

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1"; }

forward_signal() {
    local sig="$1"
    trap '' INT TERM
    if [ -n "$SLEEP_PID" ]; then
        /usr/bin/pkill "-$sig" -P "$SLEEP_PID" 2>/dev/null || true
        kill "-$sig" "$SLEEP_PID" 2>/dev/null || true
        wait "$SLEEP_PID" 2>/dev/null || true
    fi
    [ -n "$CHILD_PID" ] && { kill "-$sig" "$CHILD_PID" 2>/dev/null || true; wait "$CHILD_PID" 2>/dev/null || true; }
}

cleanup() {
    unset GOLAPS_SECRET_TOKEN GOLAPS_SECRET_LEGACY
    unset LAPS_VAULT_TOKEN LEGACY_ADMIN_PASS OP_SERVICE_ACCOUNT_TOKEN VAULT_TOKEN BWS_ACCESS_TOKEN BW_API_KEY AZURE_CLIENT_SECRET AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN VAULT_SKIP_VERIFY
    [ -n "$CAFFEINATE_PID" ] && kill "$CAFFEINATE_PID" 2>/dev/null || true
}
trap cleanup EXIT
trap 'forward_signal INT; exit 130' INT
trap 'forward_signal TERM; exit 143' TERM

# Keep this check in the trigger because the binary cannot check its own path before it runs.
trusted_path() {
    local p="$1" target="$1" info
    while :; do
        [ -L "$p" ] && { log "[ERROR] $p is a symbolic link."; return 1; }
        info=$(/usr/bin/stat -f '%u %Lp' "$p" 2>/dev/null) || { log "[ERROR] $p cannot be checked."; return 1; }
        [ "${info%% *}" == "0" ] || { log "[ERROR] $p is owned by uid ${info%% *}, not by root."; return 1; }
        (( (8#${info##* } & 8#022) == 0 )) || { log "[ERROR] $p is writable by group or other (mode ${info##* })."; return 1; }
        [ "$p" == "/" ] && break
        p=$(/usr/bin/dirname "$p")
    done
    [ -f "$target" ] || { log "[ERROR] $target is not a regular file."; return 1; }
    return 0
}

if [ "$LAPS_VAULT_TYPE" == "__VAULT_TYPE__" ] || [ -z "$LAPS_VAULT_TYPE" ]; then log "[ERROR] Vault type is not configured. Replace __VAULT_TYPE__ with onepassword, hashicorp, bitwarden, aws, or azure."; exit 1; fi
[ "$GOLAPS_SECRET_TOKEN" == "__VAULT_SERVICE_TOKEN_OPTIONAL__" ] && GOLAPS_SECRET_TOKEN=""
[ "$GOLAPS_SECRET_LEGACY" == "__LEGACY_ADMIN_PASSWORD_OPTIONAL__" ] && GOLAPS_SECRET_LEGACY=""
if [[ "$GOLAPS_SECRET_TOKEN" == *$'\n'* ]] || [[ "$GOLAPS_SECRET_TOKEN" == *$'\r'* ]] || [[ "$GOLAPS_SECRET_LEGACY" == *$'\n'* ]] || [[ "$GOLAPS_SECRET_LEGACY" == *$'\r'* ]]; then
    log "[ERROR] Secrets must not contain line breaks."
    exit 1
fi
if [ ! -f "$LAPS_BINARY" ] || [ ! -x "$LAPS_BINARY" ]; then log "[INFO] LAPS binary not found at $LAPS_BINARY. Waiting for PKG install."; exit 0; fi
if ! trusted_path "$LAPS_BINARY"; then
    log "[ERROR] [UNTRUSTED BINARY] $LAPS_BINARY is not safe to run as root. Correct the owner and mode."
    exit 1
fi
CAPABILITIES=$("$LAPS_BINARY" --capabilities 2>/dev/null) || CAPABILITIES=""
if [[ " $CAPABILITIES " != *" preflight "* ]] || [[ " $CAPABILITIES " != *" secrets-stdin "* ]]; then
    log "[INFO] Binary lacks preflight and secrets-stdin capabilities. Waiting for PKG update."
    exit 0
fi

# Spread daily runs so the vault server does not rate-limit a fleet burst.
JITTER_MAX="${LAPS_JITTER_MAX_SECONDS:-900}"
if [[ "$JITTER_MAX" =~ ^[0-9]+$ ]] && [ "$JITTER_MAX" -gt 0 ]; then
    DELAY=$((RANDOM % JITTER_MAX))
    log "[INFO] Waiting ${DELAY}s before the run to spread the fleet load on the vault."
    # Keep env -i and run in background so SIGTERM stops both caffeinate and sleep immediately.
    /usr/bin/env -i /usr/bin/caffeinate -i /bin/sleep "$DELAY" &
    SLEEP_PID=$!
    wait "$SLEEP_PID" || true
    SLEEP_PID=""
    export LAPS_STARTUP_DELAY_SECONDS="$DELAY"
fi
if ! trusted_path "$LAPS_BINARY"; then
    log "[ERROR] [UNTRUSTED BINARY] $LAPS_BINARY is not safe to run as root. Correct the owner and mode."
    exit 1
fi

log "[INFO] Starting LAPS rotation process..."
/usr/bin/caffeinate -i -w "$$" >/dev/null 2>&1 &
CAFFEINATE_PID=$!
# Scrub provider env vars when sending a stdin token, and forward SIGTERM directly to GoLAPS.
if [ -n "$GOLAPS_SECRET_TOKEN" ]; then
    unset OP_SERVICE_ACCOUNT_TOKEN VAULT_TOKEN BWS_ACCESS_TOKEN BW_API_KEY AZURE_CLIENT_SECRET AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
fi
if [ -n "$GOLAPS_SECRET_TOKEN" ] || [ -n "$GOLAPS_SECRET_LEGACY" ]; then
    printf '%s\n%s\n' "$GOLAPS_SECRET_TOKEN" "$GOLAPS_SECRET_LEGACY" | "$LAPS_BINARY" --secrets-from-stdin &
else
    "$LAPS_BINARY" &
fi
CHILD_PID=$!
unset GOLAPS_SECRET_TOKEN GOLAPS_SECRET_LEGACY
EXIT_CODE=0
wait "$CHILD_PID" || EXIT_CODE=$?
CHILD_PID=""
[ "$EXIT_CODE" -eq 75 ] && { log "[INFO] GoLAPS skipped rotation (exit 75)."; exit 0; }
exit "$EXIT_CODE"
