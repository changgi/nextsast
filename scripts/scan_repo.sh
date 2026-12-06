#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════════════════
# NextSAST v5.0 — 외부 저장소 자동 스캔 스크립트
# 사용: bash scripts/scan_repo.sh <repo_url> [severity]
# 예시: bash scripts/scan_repo.sh https://github.com/org/repo HIGH
# ══════════════════════════════════════════════════════════════════════════════
set -euo pipefail

PYTHON=${PYTHON:-python3}
REPO_URL="${1:-}"
SEVERITY="${2:-HIGH}"
WORK_DIR="/tmp/nextsast-scan-$$"
OUTPUT_DIR="./nextsast-results/$(date +%Y%m%d_%H%M%S)"

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
RESET='\033[0m'

cleanup() { rm -rf "$WORK_DIR"; }
trap cleanup EXIT

log()  { echo -e "${CYAN}▶ $*${RESET}"; }
ok()   { echo -e "${GREEN}✓ $*${RESET}"; }
warn() { echo -e "${YELLOW}⚠ $*${RESET}"; }
err()  { echo -e "${RED}✗ $*${RESET}"; exit 1; }

[ -z "$REPO_URL" ] && err "사용법: $0 <repo_url> [severity]"
command -v git &>/dev/null || err "git이 설치되어 있지 않습니다"

echo ""
echo -e "${CYAN}══════════════════════════════════════════${RESET}"
echo -e "${CYAN}  NextSAST v5.0 저장소 스캔${RESET}"
echo -e "${CYAN}  대상: $REPO_URL${RESET}"
echo -e "${CYAN}  심각도: $SEVERITY 이상${RESET}"
echo -e "${CYAN}══════════════════════════════════════════${RESET}"
echo ""

# ── 클론 ──────────────────────────────────────────────────────────────────────
log "저장소 클론"
git clone --depth=1 "$REPO_URL" "$WORK_DIR" -q
ok "클론 완료: $WORK_DIR"

# ── 출력 디렉토리 생성 ─────────────────────────────────────────────────────────
mkdir -p "$OUTPUT_DIR"

# ── SAST 스캔 ──────────────────────────────────────────────────────────────────
log "SAST 스캔 시작"
SAST_EXIT=0
$PYTHON main.py \
    --path "$WORK_DIR" \
    --severity "$SEVERITY" \
    --report html,json,sarif \
    --enable-agents \
    --output-dir "$OUTPUT_DIR/sast" \
    --no-color \
|| SAST_EXIT=$?

# ── IaC 스캔 ───────────────────────────────────────────────────────────────────
log "IaC 스캔"
$PYTHON main.py iac \
    --path "$WORK_DIR" \
    --severity MEDIUM \
    --json \
    --output-dir "$OUTPUT_DIR/iac" \
    --no-color \
|| true

# ── Reliability ─────────────────────────────────────────────────────────────────
log "신뢰성 분석"
$PYTHON main.py reliability \
    --path "$WORK_DIR" \
    --json \
    --output-dir "$OUTPUT_DIR/reliability" \
    --no-color \
|| true

# ── AIBOM ─────────────────────────────────────────────────────────────────────
log "AIBOM 생성"
REPO_NAME=$(basename "$REPO_URL" .git)
$PYTHON main.py aibom \
    --path "$WORK_DIR" \
    --project "$REPO_NAME" \
    --output-dir "$OUTPUT_DIR/aibom" \
    --no-color \
|| true

# ── 결과 요약 ─────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}══════════════════════════════════════════${RESET}"
echo -e "${GREEN}  스캔 완료${RESET}"
echo -e "${GREEN}  결과 위치: $OUTPUT_DIR${RESET}"
echo -e "${GREEN}══════════════════════════════════════════${RESET}"
ls -la "$OUTPUT_DIR"

# SAST 종료 코드 전파
exit $SAST_EXIT
