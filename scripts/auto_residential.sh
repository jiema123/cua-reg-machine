#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -P "${SCRIPT_DIR}/.." && pwd)"
CLI="${REPO_ROOT}/bin/urnet-residential"

COUNTRY="${URNET_COUNTRY:-US}"
MIN_SPEED="${URNET_MIN_SPEED_KBPS:-1500}"
OUT_DIR="${URNET_OUT_DIR:-${REPO_ROOT}/out}"
RETEST_INTERVAL="${URNET_RETEST_INTERVAL:-180}"
CLIENT="${URNET_CLASH_CLIENT:-flclash}"
EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --country)
      COUNTRY="$2"
      shift 2
      ;;
    --min-speed|--min-speed-kbps)
      MIN_SPEED="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --retest-interval)
      RETEST_INTERVAL="$2"
      shift 2
      ;;
    --client)
      CLIENT="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Usage: auto_residential.sh [options] [-- <extra urnet-residential auto flags>]

Options:
  --country <CC>             2-letter country code (default: US or $URNET_COUNTRY)
  --min-speed <KB/s>         Minimum estimated speed KB/s (default: 1500 or $URNET_MIN_SPEED_KBPS)
  --out-dir <DIR>            Output directory (default: ./out or $URNET_OUT_DIR)
  --retest-interval <SEC>    Delayed retest wait seconds (default: 180 or $URNET_RETEST_INTERVAL)
  --client <flclash|clash|mihomo>  Clash template header (default: flclash)
EOF
      exit 0
      ;;
    --)
      shift
      EXTRA_ARGS+=("$@")
      break
      ;;
    *)
      EXTRA_ARGS+=("$1")
      shift
      ;;
  esac
done

exec "${CLI}" auto \
  --country "${COUNTRY}" \
  --min-speed-kbps "${MIN_SPEED}" \
  --retest-interval "${RETEST_INTERVAL}" \
  --client "${CLIENT}" \
  --out-dir "${OUT_DIR}" \
  --json \
  "${EXTRA_ARGS[@]}"
