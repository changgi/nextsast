#!/usr/bin/env bash
# =============================================================================
#  NextSAST v6.0 Linux 설치 스크립트
#  Ubuntu 20.04+ / Debian 11+ / CentOS/RHEL 8+ / Fedora 35+
#
#  실행 방법:
#    chmod +x install_linux.sh && ./install_linux.sh
#    또는: bash install_linux.sh
#    옵션: --minimal (핵심만), --full (전체), --tools-only (도구만)
# =============================================================================

set -euo pipefail
export LANG=ko_KR.UTF-8 2>/dev/null || export LANG=en_US.UTF-8

# ── 색상 코드 ─────────────────────────────────────────────────────────────────
R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'
C='\033[0;36m'; B='\033[0;34m'; W='\033[1;37m'; N='\033[0m'
BOLD='\033[1m'

# ── 변수 ─────────────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NEXTSAST_HOME="$(cd "$SCRIPT_DIR/../.." && pwd)"
LOG_DIR="$NEXTSAST_HOME/logs"
LOG_FILE="$LOG_DIR/install_$(date +%Y%m%d_%H%M%S)_linux.log"
INSTALL_MODE="${1:-full}"
PASS=0; FAIL=0; SKIP=0
PYTHON_CMD="python3"
PIP_CMD="pip3"

# ── 함수 ─────────────────────────────────────────────────────────────────────
log() {
    local level="$1"; shift
    local msg="$*"
    local ts="$(date '+%Y-%m-%d %H:%M:%S')"
    echo -e "${ts} [${level}] ${msg}" | tee -a "$LOG_FILE"
}

info()    { echo -e "${C}  ▶ [정보] ${*}${N}";    log "INFO" "$*"; }
success() { echo -e "${G}  ✅ [완료] ${*}${N}";   log "OK"   "$*"; ((PASS++)) || true; }
warn()    { echo -e "${Y}  ⚠️  [경고] ${*}${N}";   log "WARN" "$*"; }
error()   { echo -e "${R}  ❌ [오류] ${*}${N}" >&2; log "ERR"  "$*"; ((FAIL++)) || true; }
step()    { echo -e "\n${W}${BOLD}══ ${*} ══${N}\n"; log "STEP" "$*"; }

check_cmd() {
    if command -v "$1" &>/dev/null; then
        success "$1 설치 확인: $(command -v "$1")"
        return 0
    else
        return 1
    fi
}

# ── 헤더 출력 ─────────────────────────────────────────────────────────────────
clear 2>/dev/null || true
echo
echo -e "${C}${BOLD}"
echo "  ╔══════════════════════════════════════════════════════════╗"
echo "  ║         NextSAST v6.0  Linux 설치 프로그램              ║"
echo "  ║         국가기록원 기록관리교육센터                       ║"
echo "  ╚══════════════════════════════════════════════════════════╝"
echo -e "${N}"
echo -e "  ${C}설치 모드:${N} ${INSTALL_MODE}"
echo -e "  ${C}설치 경로:${N} ${NEXTSAST_HOME}"
echo -e "  ${C}시작 시각:${N} $(date '+%Y-%m-%d %H:%M:%S')"
echo

# ── 로그 디렉토리 생성 ────────────────────────────────────────────────────────
mkdir -p "$LOG_DIR"
log "INFO" "NextSAST v6.0 Linux 설치 시작"
log "INFO" "설치 모드: $INSTALL_MODE | 경로: $NEXTSAST_HOME"

# ─────────────────────────────────────────────────────────────────────────────
# 단계 1: OS 감지 및 패키지 매니저 확인
# ─────────────────────────────────────────────────────────────────────────────
step "단계 1/9: OS 감지"

if command -v apt-get &>/dev/null; then
    PKG_MGR="apt"; PKG_INSTALL="sudo apt-get install -y"
    PKG_UPDATE="sudo apt-get update -qq"
    info "Debian/Ubuntu 계열 감지 (apt)"
elif command -v dnf &>/dev/null; then
    PKG_MGR="dnf"; PKG_INSTALL="sudo dnf install -y"
    PKG_UPDATE="sudo dnf check-update -q || true"
    info "Fedora/RHEL 계열 감지 (dnf)"
elif command -v yum &>/dev/null; then
    PKG_MGR="yum"; PKG_INSTALL="sudo yum install -y"
    PKG_UPDATE="sudo yum check-update -q || true"
    info "CentOS/RHEL 계열 감지 (yum)"
elif command -v pacman &>/dev/null; then
    PKG_MGR="pacman"; PKG_INSTALL="sudo pacman -S --noconfirm"
    PKG_UPDATE="sudo pacman -Sy"
    info "Arch Linux 감지 (pacman)"
else
    warn "알 수 없는 패키지 매니저 - 직접 설치 필요"
    PKG_MGR="none"; PKG_INSTALL="echo 직접설치필요:"; PKG_UPDATE="true"
fi

# ─────────────────────────────────────────────────────────────────────────────
# 단계 2: Python 3.10+ 확인
# ─────────────────────────────────────────────────────────────────────────────
step "단계 2/9: Python 확인"

if ! command -v python3 &>/dev/null; then
    error "Python3 미설치"
    info "설치 시도: $PKG_INSTALL python3 python3-pip python3-venv"
    $PKG_INSTALL python3 python3-pip python3-venv 2>>"$LOG_FILE" || {
        error "Python3 설치 실패. 수동 설치 필요: https://python.org"
        exit 1
    }
fi

PY_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
PY_MAJOR=$(echo "$PY_VER" | cut -d. -f1)
PY_MINOR=$(echo "$PY_VER" | cut -d. -f2)

if [ "$PY_MAJOR" -lt 3 ] || ([ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -lt 10 ]); then
    warn "Python 3.10+ 권장. 현재: $PY_VER"
else
    success "Python $PY_VER 확인"
fi

# ─────────────────────────────────────────────────────────────────────────────
# 단계 3: 가상환경 설정
# ─────────────────────────────────────────────────────────────────────────────
step "단계 3/9: Python 가상환경 설정"

if [ ! -d "$NEXTSAST_HOME/.venv" ]; then
    info "가상환경 생성: $NEXTSAST_HOME/.venv"
    python3 -m venv "$NEXTSAST_HOME/.venv" 2>>"$LOG_FILE" && success "가상환경 생성 완료" || warn "가상환경 생성 실패 - 시스템 Python 사용"
fi

if [ -f "$NEXTSAST_HOME/.venv/bin/python3" ]; then
    PYTHON_CMD="$NEXTSAST_HOME/.venv/bin/python3"
    PIP_CMD="$NEXTSAST_HOME/.venv/bin/pip"
    success "가상환경 활성화: $PYTHON_CMD"
fi

# ─────────────────────────────────────────────────────────────────────────────
# 단계 4: pip 업그레이드 + 핵심 패키지
# ─────────────────────────────────────────────────────────────────────────────
step "단계 4/9: 핵심 Python 패키지 설치"

info "pip 업그레이드..."
"$PYTHON_CMD" -m pip install --upgrade pip --quiet 2>>"$LOG_FILE" && success "pip 업그레이드" || warn "pip 업그레이드 실패"

CORE_PACKAGES="bandit semgrep safety fastapi uvicorn requests pydantic rich"
info "핵심 패키지 설치: $CORE_PACKAGES"
"$PIP_CMD" install $CORE_PACKAGES --quiet 2>>"$LOG_FILE" && success "핵심 패키지 설치 완료" || error "일부 핵심 패키지 설치 실패"

if [ -f "$NEXTSAST_HOME/requirements.txt" ]; then
    info "requirements.txt 설치..."
    "$PIP_CMD" install -r "$NEXTSAST_HOME/requirements.txt" --quiet 2>>"$LOG_FILE" && success "requirements.txt 완료" || warn "일부 패키지 실패 (로그 확인)"
fi

# ─────────────────────────────────────────────────────────────────────────────
# 단계 5: 시스템 보안 도구 설치
# ─────────────────────────────────────────────────────────────────────────────
step "단계 5/9: 시스템 보안 도구 설치"

if [ "$INSTALL_MODE" = "minimal" ]; then
    info "최소 모드 - 시스템 도구 건너뜀"
else
    # Nmap
    if ! check_cmd nmap; then
        info "Nmap 설치 중..."
        $PKG_INSTALL nmap 2>>"$LOG_FILE" && success "Nmap 설치" || warn "Nmap 설치 실패"
    fi

    # Nikto
    if ! check_cmd nikto; then
        info "Nikto 설치 중..."
        $PKG_INSTALL nikto 2>>"$LOG_FILE" && success "Nikto 설치" || {
            warn "Nikto 패키지 설치 실패 - Git 설치 시도..."
            if check_cmd git; then
                git clone https://github.com/sullo/nikto.git /tmp/nikto 2>>"$LOG_FILE" && \
                sudo ln -sf /tmp/nikto/program/nikto.pl /usr/local/bin/nikto && \
                success "Nikto Git 설치" || warn "Nikto 설치 실패"
            fi
        }
    fi

    # tshark (Wireshark)
    if ! check_cmd tshark; then
        info "tshark 설치 중..."
        if [ "$PKG_MGR" = "apt" ]; then
            echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections 2>/dev/null || true
            DEBIAN_FRONTEND=noninteractive $PKG_INSTALL tshark 2>>"$LOG_FILE" && success "tshark 설치" || warn "tshark 설치 실패"
            sudo usermod -aG wireshark "$USER" 2>/dev/null && info "wireshark 그룹 추가" || true
        else
            $PKG_INSTALL wireshark-cli 2>>"$LOG_FILE" && success "tshark 설치" || warn "tshark 설치 실패"
        fi
    fi

    # Lynis
    if ! check_cmd lynis; then
        info "Lynis 설치 중..."
        $PKG_INSTALL lynis 2>>"$LOG_FILE" && success "Lynis 설치" || warn "Lynis 설치 실패"
    fi

    # ClamAV
    if ! check_cmd clamscan; then
        info "ClamAV 설치 중..."
        $PKG_INSTALL clamav 2>>"$LOG_FILE" && {
            success "ClamAV 설치"
            info "ClamAV DB 업데이트 중..."
            sudo freshclam --quiet 2>>"$LOG_FILE" || warn "ClamAV DB 업데이트 실패 (나중에 실행: sudo freshclam)"
        } || warn "ClamAV 설치 실패"
    fi

    # SQLMap
    if ! check_cmd sqlmap; then
        info "SQLMap 설치 중..."
        "$PIP_CMD" install sqlmap --quiet 2>>"$LOG_FILE" && success "SQLMap 설치" || warn "SQLMap 설치 실패"
    fi
fi

# ─────────────────────────────────────────────────────────────────────────────
# 단계 6: 컨테이너 보안 도구 설치 (full 모드)
# ─────────────────────────────────────────────────────────────────────────────
step "단계 6/9: 컨테이너 보안 도구"

if [ "$INSTALL_MODE" = "full" ]; then
    # Trivy
    if ! check_cmd trivy; then
        info "Trivy 설치 중..."
        if [ "$PKG_MGR" = "apt" ]; then
            wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key 2>/dev/null | \
                gpg --dearmor 2>/dev/null | sudo tee /usr/share/keyrings/trivy.gpg >/dev/null
            echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | \
                sudo tee /etc/apt/sources.list.d/trivy.list >/dev/null
            sudo apt-get update -qq 2>>"$LOG_FILE"
            $PKG_INSTALL trivy 2>>"$LOG_FILE" && success "Trivy 설치" || warn "Trivy 설치 실패"
        else
            curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh 2>/dev/null | \
                sudo sh -s -- -b /usr/local/bin 2>>"$LOG_FILE" && success "Trivy 설치" || warn "Trivy 설치 실패"
        fi
    fi

    # Grype
    if ! check_cmd grype; then
        info "Grype 설치 중..."
        curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh 2>/dev/null | \
            sudo sh -s -- -b /usr/local/bin 2>>"$LOG_FILE" && success "Grype 설치" || warn "Grype 설치 실패"
    fi

    # Syft
    if ! check_cmd syft; then
        info "Syft 설치 중..."
        curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh 2>/dev/null | \
            sudo sh -s -- -b /usr/local/bin 2>>"$LOG_FILE" && success "Syft 설치" || warn "Syft 설치 실패"
    fi
else
    info "컨테이너 도구 건너뜀 (--full 옵션으로 재실행)"
fi

# ─────────────────────────────────────────────────────────────────────────────
# 단계 7: 환경 설정 파일 생성
# ─────────────────────────────────────────────────────────────────────────────
step "단계 7/9: 환경 설정 파일 생성"

if [ ! -f "$NEXTSAST_HOME/.env" ]; then
    cat > "$NEXTSAST_HOME/.env" << 'EOF'
# NextSAST v6.0 환경 설정

# NVD API 키 (https://nvd.nist.gov/developers/request-an-api-key)
NVD_API_KEY=

# KISA API 키 (선택)
KISA_API_KEY=

# Snyk 토큰 (선택, https://snyk.io)
SNYK_TOKEN=

# ZAP API 키 (선택)
ZAP_API_KEY=

# 로그 디렉토리
NEXTSAST_LOG_DIR=./logs

# 기본 타임아웃 (초)
NEXTSAST_TIMEOUT=300

# 스캔 결과 저장 경로
NEXTSAST_OUTPUT_DIR=./output
EOF
    success ".env 파일 생성 (API 키를 직접 입력하세요)"
else
    info "기존 .env 파일 유지"
fi

# 결과 디렉토리 생성
mkdir -p "$NEXTSAST_HOME"/{output,logs,data}
success "결과 디렉토리 생성: output, logs, data"

# ─────────────────────────────────────────────────────────────────────────────
# 단계 8: nextsast 심볼릭 링크 생성
# ─────────────────────────────────────────────────────────────────────────────
step "단계 8/9: nextsast 실행 파일 설정"

cat > "$NEXTSAST_HOME/nextsast" << NEXTSAST_SCRIPT
#!/usr/bin/env bash
export LANG=ko_KR.UTF-8 2>/dev/null || true
NEXTSAST_HOME="$NEXTSAST_HOME"
PYTHON_CMD="$PYTHON_CMD"
cd "\$NEXTSAST_HOME"
"\$PYTHON_CMD" main.py "\$@"
NEXTSAST_SCRIPT
chmod +x "$NEXTSAST_HOME/nextsast"
success "nextsast 실행 파일 생성: $NEXTSAST_HOME/nextsast"

# PATH 추가 안내
if [[ ":$PATH:" != *":$NEXTSAST_HOME:"* ]]; then
    warn "PATH에 추가 필요: export PATH=\"\$PATH:$NEXTSAST_HOME\""
    info "~/.bashrc에 추가: echo 'export PATH=\"\$PATH:$NEXTSAST_HOME\"' >> ~/.bashrc && source ~/.bashrc"
fi

# ─────────────────────────────────────────────────────────────────────────────
# 단계 9: 설치 검증
# ─────────────────────────────────────────────────────────────────────────────
step "단계 9/9: 설치 검증"

verify() {
    local name="$1"; local cmd="$2"
    if eval "$cmd" &>/dev/null; then
        success "$name 확인"
    else
        error "$name 확인 실패"
    fi
}

verify "bandit"   "$PYTHON_CMD -c 'import bandit'"
verify "semgrep"  "$PYTHON_CMD -c 'import semgrep'"
verify "safety"   "$PYTHON_CMD -c 'import safety'"
verify "fastapi"  "$PYTHON_CMD -c 'import fastapi'"
verify "requests" "$PYTHON_CMD -c 'import requests'"
verify "rich"     "$PYTHON_CMD -c 'import rich'"
check_cmd nmap  || ((SKIP++)) || true
check_cmd nikto || ((SKIP++)) || true
check_cmd trivy || ((SKIP++)) || true

# ── 최종 리포트 ───────────────────────────────────────────────────────────────
echo
echo -e "${C}${BOLD}"
echo "  ╔══════════════════════════════════════════════════════════╗"
if [ "$FAIL" -eq 0 ]; then
    echo "  ║  ✅ NextSAST v6.0 설치 완료!                            ║"
else
    echo "  ║  ⚠️  NextSAST v6.0 설치 완료 (일부 항목 실패)            ║"
fi
printf "  ║  통과: %-3d | 실패: %-3d | 건너뜀: %-3d                  ║\n" "$PASS" "$FAIL" "$SKIP"
echo "  ╚══════════════════════════════════════════════════════════╝"
echo -e "${N}"
echo -e "  ${G}사용 방법:${N}"
echo -e "    ${C}./nextsast scan ./src${N}            코드 SAST 스캔"
echo -e "    ${C}./nextsast sca ./             ${N}   의존성 SCA 스캔"
echo -e "    ${C}./nextsast api --port 8080${N}       REST API 서버"
echo -e "    ${C}./nextsast cve-sync${N}              CVE DB 동기화"
echo -e "    ${C}make tool-status${N}                 도구 현황"
echo -e "    ${C}make test${N}                        전체 테스트"
echo
echo -e "  ${C}로그 파일:${N} $LOG_FILE"
echo

log "INFO" "설치 완료. PASS=$PASS FAIL=$FAIL SKIP=$SKIP"
