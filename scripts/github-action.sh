#!/usr/bin/env bash
# ai-proxy-doctor GitHub Action step (see action.yml).
#
# Every input arrives through the environment (the composite step
# maps inputs.* into env:), never through ${{ }} interpolation
# inside run:, so caller-controlled text cannot splice itself into
# this script.  Enum inputs are allowlist-validated below and
# config paths are passed as single argv entries.
#
# The doctor runs from the action's own checkout
# (PYTHONPATH=$ACTION_PATH/src): the audited version is exactly
# the ref the caller pinned, with no pip install and no network.
set -u

fail_input() {
  echo "::error title=ai-proxy-doctor action::$1"
  exit 2
}

ACTION_PATH="${ACTION_PATH:-$(cd "$(dirname "$0")/.." && pwd)}"
# Windows: the composite step hands us backslash paths; bash and
# PYTHONPATH both accept forward slashes there, backslashes do not
# survive bash word parsing.
ACTION_PATH="${ACTION_PATH//\\//}"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  GITHUB_OUTPUT="${GITHUB_OUTPUT//\\//}"
fi
FORMAT="${INPUT_FORMAT:-github}"
FAIL_ON="${INPUT_FAIL_ON:-error}"
SARIF_FILE="${INPUT_SARIF_FILE:-ai-proxy-doctor.sarif}"
CORE="${INPUT_CORE:-}"
PLATFORM="${INPUT_PLATFORM:-}"
LANG_INPUT="${INPUT_LANG:-}"
IGNORE="${INPUT_IGNORE:-}"
MIN_SEVERITY="${INPUT_MIN_SEVERITY:-}"

case "$FORMAT" in
  github|sarif|text|agent) ;;
  *) fail_input "format must be github, sarif, text or agent (got: $FORMAT)" ;;
esac
case "$FAIL_ON" in
  error|warn|never) ;;
  *) fail_input "fail-on must be error, warn or never (got: $FAIL_ON)" ;;
esac
case "$CORE" in
  ""|auto|sing-box|mihomo|xray|hysteria2|tuic|wireguard|shadowsocks|v2ray|quantumultx|surge|loon|shadowrocket|stash|egern) ;;
  *) fail_input "core is not a supported core name (got: $CORE)" ;;
esac
case "$PLATFORM" in
  ""|ios|android|windows|macos|linux|router|desktop) ;;
  *) fail_input "platform must be ios, android, windows, macos, linux, router or desktop (got: $PLATFORM)" ;;
esac
case "$LANG_INPUT" in
  ""|en|zh|auto) ;;
  *) fail_input "lang must be en, zh or auto (got: $LANG_INPUT)" ;;
esac
case "$MIN_SEVERITY" in
  ""|error|warn|info) ;;
  *) fail_input "min-severity must be error, warn or info (got: $MIN_SEVERITY)" ;;
esac

# Windows runners may provide `python` without a `python3` alias,
# and a `python3` on PATH may be a store stub that cannot run
# code at all.  Probe each candidate; existence is not enough.
PYTHON_BIN=""
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1 \
      && "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
    PYTHON_BIN="$candidate"
    break
  fi
done
[ -n "$PYTHON_BIN" ] \
  || fail_input "no working Python 3.10+ (python3/python) on this runner; ai-proxy-doctor needs Python 3.10+"

# paths: newline-separated, whitespace/CR trimmed, blanks skipped.
PATHS=()
while IFS= read -r line || [ -n "$line" ]; do
  line="${line%$'\r'}"
  line="${line#"${line%%[![:space:]]*}"}"
  line="${line%"${line##*[![:space:]]}"}"
  [ -n "$line" ] && PATHS+=("$line")
done <<EOF_PATHS
${INPUT_PATHS:-}
EOF_PATHS
[ "${#PATHS[@]}" -gt 0 ] \
  || fail_input "paths input is empty; list at least one config path (one per line)"

ARGS=(--format "$FORMAT" --no-color)
[ "$FAIL_ON" = "warn" ] && ARGS+=(--strict)
[ -n "$CORE" ] && ARGS+=(--core "$CORE")
[ -n "$PLATFORM" ] && ARGS+=(--platform "$PLATFORM")
[ -n "$LANG_INPUT" ] && ARGS+=(--lang "$LANG_INPUT")
[ -n "$IGNORE" ] && ARGS+=(--ignore "$IGNORE")
[ -n "$MIN_SEVERITY" ] && ARGS+=(--min-severity "$MIN_SEVERITY")

worst=0
sarif_files=()
index=0
for path in "${PATHS[@]}"; do
  index=$((index + 1))
  echo "ai-proxy-doctor: auditing $path"
  if [ "$FORMAT" = "sarif" ]; then
    if [ "${#PATHS[@]}" -eq 1 ]; then
      out="$SARIF_FILE"
    else
      case "$SARIF_FILE" in
        *.*) out="${SARIF_FILE%.*}-$index.${SARIF_FILE##*.}" ;;
        *) out="$SARIF_FILE-$index" ;;
      esac
    fi
    PYTHONPATH="$ACTION_PATH/src" "$PYTHON_BIN" -m ai_proxy_doctor \
      "${ARGS[@]}" -- "$path" > "$out"
    code=$?
    sarif_files+=("$out")
  else
    PYTHONPATH="$ACTION_PATH/src" "$PYTHON_BIN" -m ai_proxy_doctor \
      "${ARGS[@]}" -- "$path"
    code=$?
  fi
  # Aggregate the worst doctor exit code: 2 (unreadable) beats
  # 1 (findings) beats 0 (clean).
  if [ "$code" -gt "$worst" ]; then worst="$code"; fi
done

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "exit-code=$worst"
    echo "sarif-files<<AI_PROXY_DOCTOR_EOF"
    for f in "${sarif_files[@]:-}"; do
      [ -n "$f" ] && echo "$f"
    done
    echo "AI_PROXY_DOCTOR_EOF"
  } >> "$GITHUB_OUTPUT"
fi

# fail-on=never suppresses the findings failure (exit 1) only;
# an unreadable config (exit 2) always fails the step, otherwise
# a typo'd path would silently pass CI.
if [ "$worst" -eq 1 ] && [ "$FAIL_ON" = "never" ]; then
  exit 0
fi
exit "$worst"
