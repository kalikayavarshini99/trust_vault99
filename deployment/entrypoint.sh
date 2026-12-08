#!/bin/sh
set -eu

load_env_file() {
  env_file="$1"
  [ -f "$env_file" ] || return 0
  [ -r "$env_file" ] || return 0

  while IFS= read -r raw_line || [ -n "$raw_line" ]; do
    line=$(printf '%s' "$raw_line" | tr -d '\r')
    # Trim leading whitespace
    line="${line#"${line%%[![:space:]]*}"}"

    case "$line" in
      ''|'#'*) continue ;;
      export[[:space:]]*)
        line="${line#export}"
        line="${line#"${line%%[![:space:]]*}"}"
        ;;
    esac

    case "$line" in
      *=*) ;;
      *) continue ;;
    esac

    key="${line%%=*}"
    val="${line#*=}"

    # Trim trailing whitespace on key
    key="${key%"${key##*[![:space:]]}"}"
    case "$key" in
      ''|*[!A-Za-z0-9_]*|[0-9]*) continue ;;
    esac

    # Strip matching surrounding single or double quotes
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

    # Preserve non-empty environment variables already provided by the platform (including SPRING_PROFILES_ACTIVE=prod)
    eval "current=\${$key:-}"
    if [ -z "$current" ]; then
      export "$key=$val"
    fi
  done < "$env_file"
}

load_env_file "/etc/secrets/.env"
load_env_file "/app/.env"

if [ -z "${MONGODB_URI:-}" ] && [ -d "/etc/secrets" ]; then
  for extra_env in /etc/secrets/*.env; do
    [ -e "$extra_env" ] || continue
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

exec java -XX:MaxRAMPercentage=75 -jar /app/app.jar
