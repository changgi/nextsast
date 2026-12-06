#!/usr/bin/env bash
# =============================================================================
#  NextSAST v6.0 macOS 설치 스크립트
#  macOS 12 Monterey 이상 (Intel / Apple Silicon M1/M2/M3)
#
#  실행 방법:
#    chmod +x install_macos.sh && ./install_macos.sh
#    옵션: --minimal (핵심만), --full (전체)
# =============================================================================

set -euo pipefail
export LANG=ko_KR.UTF-8 2>/dev/null || export LANG=en_US.UTF-8

# ── 색상 ─────────────────────────────────────────────────────────────────────
R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'
C='\033[0;36m'; W='\033[1;37m'; N='\033[0m'; BOLD='\033[1m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NEXTSAST_HOME="$(cd "$SCRIPT_DIR/../.." && pwd)"
LOG_DIR="$NEXTSAST_HOME/logs"
LOG_FILE="$LOG_DIR/install_$(date +%Y%m%d_%H%M%S)_macos.log"
INSTALL_MODE="${1:-full}"
PASS=0; FAIL=0

mkdir -p "$LOG_DIR"
log() { echo -e "$(date '+%Y-%m-%d %H:%M:%S') [$1] $2" | tee -a "$LOG_FILE"; }
info()    { echo -e "${C}  ▶ [정보] $*${N}"; log "INFO" "$*"; }
success() { echo -e "${G}  ✅ [완료] $*${N}"; log "OK" "$*"; ((PASS++)) || true; }
warn()    { echo -e "${Y}  ⚠️  [경고] $*${N}"; log "WARN" "$*"; }
error()   { echo -e "${R}  ❌ [오류] $*${N}" >&2; log "ERR" "$*"; ((FAIL++)) || true; }
step()    { echo -e "\n${W}${BOLD}══ $* ══${N}\n"; log "STEP" "$*"; }

# ── 헤더 ─────────────────────────────────────────────────────────────────────
clear 2>/dev/null || true
echo -e "${C}${BOLD}"
echo "  ╔══════════════════════════════════════════════════════════╗"
echo "  ║         NextSAST v6.0  macOS 설치 프로그램              ║"
echo "  ║         국가기록원 기록관리교육센터                       ║"
echo "  ╚══════════════════════════════════════════════════════════╝"
echo -e "${N}"
echo -e "  ${C}설치 경로:${N} $NEXTSAST_HOME"
ARCH=$(uname -m)
echo -e "  ${C}아키텍처:${N} $ARCH $([ "$ARCH" = "arm64" ] && echo '(Apple Silicon M1/M2/M3)' || echo '(Intel)')"
echo

log "INFO" "NextSAST v6.0 macOS 설치 시작 | 모드: $INSTALL_MODE"

# ─────────────────────────────────────────────────────────────────────────────
step "단계 1/8: Homebrew 확인"
# ─────────────────────────────────────────────────────────────────────────────
if ! command -v brew &>/dev/null; then
    info "Homebrew 설치 중..."
    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)" 2>>"$LOG_FILE"
    if [ "$ARCH" = "arm64" ]; then
        eval "$(/opt/homebrew/bin/brew shellenv)" 2>/dev/null || true
    fi
    success "Homebrew 설치 완료"
else
    success "Homebrew 확인: $(brew --version | head -1)"
fi
info "Homebrew 업데이트..."
brew update --quiet 2>>"$LOG_FILE" || warn "brew update 실패"

# ─────────────────────────────────────────────────────────────────────────────
step "단계 2/8: Python 3.10+ 확인"
# ─────────────────────────────────────────────────────────────────────────────
if ! command -v python3 &>/dev/null; then
    info "Python3 설치 중..."
    brew install python@3.12 2>>"$LOG_FILE" && success "Python 3.12 설치" || { error "Python 설치 실패"; exit 1; }
fi

PY_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
success "Python $PY_VER 확인"

# ─────────────────────────────────────────────────────────────────────────────
step "단계 3/8: Python 가상환경 설정"
# ─────────────────────────────────────────────────────────────────────────────
PYTHON_CMD="python3"
PIP_CMD="pip3"

if [ ! -d "$NEXTSAST_HOME/.venv" ]; then
    python3 -m venv "$NEXTSAST_HOME/.venv" 2>>"$LOG_FILE" && success "가상환경 생성" || warn "가상환경 생성 실패"
fi

if [ -f "$NEXTSAST_HOME/.venv/bin/python3" ]; then
    PYTHON_CMD="$NEXTSAST_HOME/.venv/bin/python3"
    PIP_CMD="$NEXTSAST_HOME/.venv/bin/pip"
    success "가상환경 사용: $PYTHON_CMD"
fi

# ─────────────────────────────────────────────────────────────────────────────
step "단계 4/8: Python 패키지 설치"
# ─────────────────────────────────────────────────────────────────────────────
"$PYTHON_CMD" -m pip install --upgrade pip --quiet 2>>"$LOG_FILE"
"$PIP_CMD" install bandit semgrep safety fastapi uvicorn requests pydantic rich --quiet 2>>"$LOG_FILE" \
    && success "핵심 패키지 설치 완료" || error "패키지 설치 실패"

if [ -f "$NEXTSAST_HOME/requirements.txt" ]; then
    "$PIP_CMD" install -r "$NEXTSAST_HOME/requirements.txt" --quiet 2>>"$LOG_FILE" \
        && success "requirements.txt 완료" || warn "일부 패키지 실패"
fi

# ─────────────────────────────────────────────────────────────────────────────
step "단계 5/8: 보안 도구 설치 (Homebrew)"
# ─────────────────────────────────────────────────────────────────────────────
if [ "$INSTALL_MODE" != "minimal" ]; then
    brew_install() {
        local pkg="$1"
        if ! command -v "$pkg" &>/dev/null; then
            info "$pkg 설치 중..."
            brew install "$pkg" --quiet 2>>"$LOG_FILE" && success "$pkg 설치" || warn "$pkg 설치 실패"
        else
            success "$pkg 이미 설치됨: $(command -v "$pkg")"
        fi
    }

    brew_install nmap
    brew_install nikto
    brew_install lynis
    brew_install sqlmap

    # Wireshark/tshark
    if ! command -v tshark &>/dev/null; then
        info "Wireshark 설치 중..."
        brew install --cask wireshark --quiet 2>>"$LOG_FILE" && success "Wireshark/tshark 설치" || warn "Wireshark 설치 실패"
    else
        success "tshark 이미 설치됨"
    fi
fi

# ─────────────────────────────────────────────────────────────────────────────
step "단계 6/8: 컨테이너 도구 (full 모드)"
# ─────────────────────────────────────────────────────────────────────────────
if [ "$INSTALL_MODE" = "full" ]; then
    brew install aquasecurity/trivy/trivy --quiet 2>>"$LOG_FILE" && success "Trivy 설치" || warn "Trivy 설치 실패"
    # Grype
    if ! command -v grype &>/dev/null; then
        curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh 2>/dev/null | sh -s -- -b /usr/local/bin 2>>"$LOG_FILE" \
            && success "Grype 설치" || warn "Grype 설치 실패"
    fi
fi

# ─────────────────────────────────────────────────────────────────────────────
step "단계 7/8: 환경 설정 및 실행 파일"
# ─────────────────────────────────────────────────────────────────────────────
if [ ! -f "$NEXTSAST_HOME/.env" ]; then
    cat > "$NEXTSAST_HOME/.env" << 'EOF'
# NextSAST v6.0 환경 설정
NVD_API_KEY=
KISA_API_KEY=
SNYK_TOKEN=
ZAP_API_KEY=
NEXTSAST_LOG_DIR=./logs
NEXTSAST_TIMEOUT=300
NEXTSAST_OUTPUT_DIR=./output
EOF
    success ".env 파일 생성"
fi

mkdir -p "$NEXTSAST_HOME"/{output,logs,data}

# nextsast 실행 스크립트
cat > "$NEXTSAST_HOME/nextsast" << SCRIPT
#!/usr/bin/env bash
export LANG=ko_KR.UTF-8 2>/dev/null || true
cd "$NEXTSAST_HOME"
"$PYTHON_CMD" main.py "\$@"
SCRIPT
chmod +x "$NEXTSAST_HOME/nextsast"
success "nextsast 실행 파일 생성"

# zshrc / bashrc에 PATH 추가
for rc in ~/.zshrc ~/.bashrc; do
    if [ -f "$rc" ] && ! grep -q "NEXTSAST_HOME" "$rc"; then
        echo "export PATH=\"\$PATH:$NEXTSAST_HOME\"  # NextSAST" >> "$rc"
        info "PATH 추가: $rc"
    fi
done

# ─────────────────────────────────────────────────────────────────────────────
step "단계 8/8: 설치 검증"
# ─────────────────────────────────────────────────────────────────────────────
for pkg in bandit semgrep safety fastapi requests rich; do
    "$PYTHON_CMD" -c "import $pkg" 2>/dev/null && success "$pkg OK" || error "$pkg 실패"
done
command -v nmap &>/dev/null && success "nmap OK" || warn "nmap 없음"
command -v trivy &>/dev/null && success "trivy OK" || warn "trivy 없음"

# ── 완료 ──────────────────────────────────────────────────────────────────────
echo
echo -e "${G}${BOLD}"
echo "  ✅ NextSAST v6.0 macOS 설치 완료!"
echo -e "${N}"
echo -e "  ${C}사용 방법:${N}"
echo -e "    ${C}./nextsast scan ./src${N}      SAST 스캔"
echo -e "    ${C}./nextsast sca ./    ${N}      SCA 스캔"
echo -e "    ${C}./nextsast api       ${N}      REST API 서버"
echo -e "    ${C}make tool-status     ${N}      도구 현황"
echo
log "INFO" "macOS 설치 완료. PASS=$PASS FAIL=$FAIL"
