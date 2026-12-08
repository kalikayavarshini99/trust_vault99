#!/bin/sh
set -eu

TAB=$(printf '\t')

trim_ws() {
  s="$1"
  while :; do
    case "$s" in
      ' '*|"$TAB"*) s="${s#?}" ;;
      *) break ;;
    esac
  done
  while :; do
    case "$s" in
      *' '|*"$TAB") s="${s%?}" ;;
      *) break ;;
    esac
  done
  printf '%s' "$s"
}

LOADED_FILES=""

load_env_file() {
  env_file="$1"
  [ -f "$env_file" ] || return 0
  [ -r "$env_file" ] || return 0

  case " $LOADED_FILES " in
    *" $env_file "*) return 0 ;;
  esac
  LOADED_FILES="${LOADED_FILES:+$LOADED_FILES,}$env_file"

  while IFS= read -r raw_line || [ -n "$raw_line" ]; do
    line=$(printf '%s' "$raw_line" | tr -d '\r')
    line=$(trim_ws "$line")

    case "$line" in
      ''|'#'*) continue ;;
      export' '*|export"$TAB"*)
        line=$(trim_ws "${line#export}")
        ;;
    esac

    case "$line" in
      *=*) ;;
      *) continue ;;
    esac

    key=$(trim_ws "${line%%=*}")
    val=$(trim_ws "${line#*=}")

    case "$key" in
      ''|*[!A-Za-z0-9_]*|[0-9]*) continue ;;
    esac

    case "$val" in
      \"*\")
        val="${val#\"}"
        val="${val%\"}"
        ;;
      \'*\')
        val="${val#\'}"
        val="${val%\'}"
        ;;
    esac

    eval "current=\${$key:-}"
    if [ -z "$current" ]; then
      export "$key=$val"
    fi
  done < "$env_file"
}

load_env_file "/etc/secrets/.env"
load_env_file "/app/.env"
load_env_file "/.env"

if [ -d "/etc/secrets" ]; then
  for extra_env in /etc/secrets/.env* /etc/secrets/*.env; do
    [ -f "$extra_env" ] || continue
    load_env_file "$extra_env"
  done
fi

# Ensure MongoDB URI includes an explicit database path when supplied without one
case "${MONGODB_URI:-}" in
  mongodb://*|mongodb+srv://*)
    scheme="${MONGODB_URI%%://*}"
    rest="${MONGODB_URI#*://}"
    case "$rest" in
      *\?*)
        base="${rest%%\?*}"
        query="?${rest#*\?}"
        ;;
      *)
        base="$rest"
        query=""
        ;;
    esac
    case "$base" in
      */)
        export MONGODB_URI="${scheme}://${base}trustvault_prod${query}"
        ;;
      */*) ;;
      *)
        export MONGODB_URI="${scheme}://${base}/trustvault_prod${query}"
        ;;
    esac
    ;;
esac

# Safe non-secret startup diagnostics (names/lengths only, never values)
uri_state="unset"
[ -n "${MONGODB_URI:-}" ] && uri_state="set"
email_state="unset"
[ -n "${TV_ADMIN_EMAIL:-}" ] && email_state="set"
pass_state="unset"
[ -n "${TV_ADMIN_PASSWORD:-}" ] && pass_state="set(len=${#TV_ADMIN_PASSWORD})"

key_state="unset"
if [ -n "${TV_LEDGER_KEY:-}" ]; then
  key_bytes=$(printf '%s' "$TV_LEDGER_KEY" | base64 -d 2>/dev/null | wc -c | tr -d '[:space:]' || printf 'invalid')
  if [ "$key_bytes" = "0" ] && ! printf '%s' "$TV_LEDGER_KEY" | base64 -d >/dev/null 2>&1; then
    key_state="invalid-base64(len=${#TV_LEDGER_KEY})"
  else
    key_state="set(bytes=${key_bytes})"
  fi
fi

echo "[entrypoint] profile=${SPRING_PROFILES_ACTIVE:-unset} secret_files=${LOADED_FILES:-none} MONGODB_URI=${uri_state} TV_LEDGER_KEY=${key_state} TV_ADMIN_EMAIL=${email_state} TV_ADMIN_PASSWORD=${pass_state}"

exec java -XX:MaxRAMPercentage=75 -jar /app/app.jar
