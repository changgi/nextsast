#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════════════════
# NextSAST v5.0 — 개발 환경 초기 설정 스크립트
# 사용: bash scripts/setup_dev.sh
# ══════════════════════════════════════════════════════════════════════════════
set -euo pipefail

PYTHON=${PYTHON:-python3}
VENV_DIR=".venv"

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
RESET='\033[0m'

log()  { echo -e "${CYAN}▶ $*${RESET}"; }
ok()   { echo -e "${GREEN}✓ $*${RESET}"; }
warn() { echo -e "${YELLOW}⚠ $*${RESET}"; }
err()  { echo -e "${RED}✗ $*${RESET}"; exit 1; }

echo ""
echo -e "${CYAN}══════════════════════════════════════════${RESET}"
echo -e "${CYAN}  NextSAST v5.0 개발 환경 설정${RESET}"
echo -e "${CYAN}══════════════════════════════════════════${RESET}"
echo ""

# ── Python 버전 확인 ──────────────────────────────────────────────────────────
log "Python 버전 확인"
PY_VER=$($PYTHON -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
PY_MAJOR=$(echo "$PY_VER" | cut -d. -f1)
PY_MINOR=$(echo "$PY_VER" | cut -d. -f2)

if [ "$PY_MAJOR" -lt 3 ] || { [ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -lt 10 ]; }; then
    err "Python 3.10 이상이 필요합니다. (현재: $PY_VER)"
fi
ok "Python $PY_VER"

# ── 가상환경 생성 ──────────────────────────────────────────────────────────────
if [ ! -d "$VENV_DIR" ]; then
    log "가상환경 생성 ($VENV_DIR)"
    $PYTHON -m venv "$VENV_DIR"
    ok "가상환경 생성 완료"
else
    warn "가상환경이 이미 존재합니다 ($VENV_DIR)"
fi

# 가상환경 활성화
# shellcheck disable=SC1091
source "$VENV_DIR/bin/activate"

# ── pip 업그레이드 ────────────────────────────────────────────────────────────
log "pip 업그레이드"
pip install --upgrade pip -q
ok "pip 최신화"

# ── 의존성 설치 ───────────────────────────────────────────────────────────────
log "핵심 의존성 설치"
pip install -r requirements.txt -q
ok "requirements.txt 설치 완료"

log "개발 의존성 설치"
pip install \
    pytest>=8.0.0 \
    pytest-asyncio>=0.23.0 \
    pytest-cov>=4.0.0 \
    httpx>=0.27.0 \
    pyflakes>=3.2.0 \
    -q
ok "개발 의존성 설치 완료"

# ── API 서버 의존성 (선택) ─────────────────────────────────────────────────────
if pip show fastapi &>/dev/null; then
    ok "FastAPI 이미 설치됨"
else
    log "FastAPI 설치 (API 테스트용)"
    pip install fastapi uvicorn httpx -q && ok "FastAPI 설치 완료" || warn "FastAPI 설치 실패 (선택 사항)"
fi

# ── 데이터 디렉토리 생성 ───────────────────────────────────────────────────────
log "디렉토리 초기화"
mkdir -p data nextsast-results
ok "data/, nextsast-results/ 생성"

# ── .env 파일 생성 ─────────────────────────────────────────────────────────────
if [ ! -f ".env" ]; then
    log ".env 파일 생성"
    cat > .env << 'EOF'
# NextSAST 환경 변수 (개발용)
# 운영 환경에서는 실제 값으로 교체하십시오.
NEXTSAST_API_KEY=dev-api-key-change-in-production
NVD_API_KEY=
NEXTSAST_DB_PATH=./data/nextsast.db
NEXTSAST_OUTPUT_DIR=./nextsast-results
EOF
    ok ".env 생성 완료 (운영 환경에서 값을 교체하십시오)"
else
    warn ".env가 이미 존재합니다"
fi

# ── 코드 품질 검사 ─────────────────────────────────────────────────────────────
log "코드 품질 검사"
ERRORS=0
for f in $(find . -name "*.py" | grep -v __pycache__ | grep -v ".venv" | sort); do
    $PYTHON -m py_compile "$f" 2>&1 || ERRORS=$((ERRORS+1))
done
[ "$ERRORS" -eq 0 ] && ok "ZERO SYNTAX ERROR" || warn "$ERRORS개 문법 오류 발견"

# ── 테스트 실행 ───────────────────────────────────────────────────────────────
log "테스트 실행"
$PYTHON -m pytest tests/ -q --tb=short 2>&1 | tail -3
ok "테스트 완료"

# ── 완료 ─────────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}══════════════════════════════════════════${RESET}"
echo -e "${GREEN}  개발 환경 설정 완료!${RESET}"
echo -e "${GREEN}══════════════════════════════════════════${RESET}"
echo ""
echo -e "가상환경 활성화:  ${CYAN}source $VENV_DIR/bin/activate${RESET}"
echo -e "테스트 실행:      ${CYAN}make test${RESET}"
echo -e "SAST 스캔:        ${CYAN}make scan SCAN_PATH=./samples${RESET}"
echo -e "API 서버 시작:    ${CYAN}make api${RESET}"
echo ""
