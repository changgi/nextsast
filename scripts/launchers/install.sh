#!/usr/bin/env bash
# ==============================================================================
#  NextSAST v6.0 Linux/macOS 설치 스크립트
#  install.sh
#
#  사용법:
#    chmod +x install.sh && ./install.sh
#    sudo ./install.sh --full       # 시스템 도구 포함 전체 설치
#    ./install.sh --minimal         # Python 도구만 설치
#    ./install.sh --tools           # 외부 보안 도구만 설치
# ==============================================================================

set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NEXTSAST_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "$NEXTSAST_ROOT"

# ── 색상 정의 ────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

log_info()    { echo -e "${CYAN}[INFO]${RESET}  $*"; }
log_ok()      { echo -e "${GREEN}[✓]${RESET}    $*"; }
log_warn()    { echo -e "${YELLOW}[⚠]${RESET}    $*"; }
log_error()   { echo -e "${RED}[✗]${RESET}    $*"; }
log_step()    { echo -e "\n${BOLD}${BLUE}━━ $* ━━${RESET}"; }

MODE="default"
for arg in "$@"; do
    case $arg in
        --full)    MODE="full" ;;
        --minimal) MODE="minimal" ;;
        --tools)   MODE="tools" ;;
    esac
done

# ── 배너 ─────────────────────────────────────────────────────────────────────
echo ""
echo -e "${CYAN}${BOLD}"
echo "  ██████████████████████████████████████████████"
echo "  █                                            █"
echo "  █      NextSAST v6.0 설치 스크립트           █"
echo "  █  13개 AI 에이전트 · 17개 오픈소스 도구      █"
echo "  █                                            █"
echo "  ██████████████████████████████████████████████"
echo -e "${RESET}"

echo "  설치 모드: ${BOLD}${MODE}${RESET}"
echo "  설치 경로: ${NEXTSAST_ROOT}"
echo ""

# ── OS 감지 ──────────────────────────────────────────────────────────────────
OS="$(uname -s)"
ARCH="$(uname -m)"
log_info "OS: ${OS} / ARCH: ${ARCH}"

if [[ "$OS" == "Darwin" ]]; then
    PKG_MANAGER="brew"
    PKG_INSTALL="brew install"
elif command -v apt-get &>/dev/null; then
    PKG_MANAGER="apt"
    PKG_INSTALL="sudo apt-get install -y"
elif command -v dnf &>/dev/null; then
    PKG_MANAGER="dnf"
    PKG_INSTALL="sudo dnf install -y"
elif command -v yum &>/dev/null; then
    PKG_MANAGER="yum"
    PKG_INSTALL="sudo yum install -y"
else
    PKG_MANAGER="unknown"
    PKG_INSTALL="echo [수동설치 필요]"
fi
log_info "패키지 관리자: ${PKG_MANAGER}"

# ── Step 1: Python 확인 ───────────────────────────────────────────────────────
log_step "Step 1 / 8 : Python 환경 확인"
if command -v python3 &>/dev/null; then
    PY_VER=$(python3 --version 2>&1 | awk '{print $2}')
    PY_MAJOR=$(echo "$PY_VER" | cut -d. -f1)
    PY_MINOR=$(echo "$PY_VER" | cut -d. -f2)
    if [[ "$PY_MAJOR" -ge 3 && "$PY_MINOR" -ge 10 ]]; then
        log_ok "Python ${PY_VER}"
        PYTHON=python3
    else
        log_error "Python 3.10 이상 필요 (현재: ${PY_VER})"
        log_info "설치: ${PKG_INSTALL} python3.11"
        exit 1
    fi
else
    log_error "Python3 미설치"
    log_info "설치: ${PKG_INSTALL} python3"
    exit 1
fi

# ── Step 2: 가상환경 생성 ─────────────────────────────────────────────────────
log_step "Step 2 / 8 : Python 가상환경 생성"
if [[ -d ".venv" ]]; then
    log_warn "기존 가상환경 발견 (.venv) — 재사용"
else
    $PYTHON -m venv .venv
    log_ok "가상환경 생성 완료"
fi
# 활성화
source .venv/bin/activate
log_ok "가상환경 활성화: $(which python)"

# ── Step 3: pip 업그레이드 ────────────────────────────────────────────────────
log_step "Step 3 / 8 : pip 업그레이드"
pip install --upgrade pip setuptools wheel --quiet
log_ok "pip $(pip --version | awk '{print $2}')"

# ── Step 4: 핵심 Python SAST 도구 설치 ────────────────────────────────────────
log_step "Step 4 / 8 : Python 핵심 보안 도구 설치"
SAST_TOOLS=(
    "bandit>=1.7.0"
    "semgrep>=1.0.0"
    "safety>=3.0.0"
    "fastapi>=0.110.0"
    "uvicorn[standard]>=0.27.0"
    "requests>=2.31.0"
    "aiofiles>=23.0.0"
    "lxml>=5.0.0"
)
for pkg in "${SAST_TOOLS[@]}"; do
    name=$(echo "$pkg" | cut -d'>' -f1 | cut -d'=' -f1)
    pip install "$pkg" --quiet && log_ok "$name" || log_warn "$name 설치 실패 (계속)"
done

# ── Step 5: requirements.txt 전체 설치 ────────────────────────────────────────
log_step "Step 5 / 8 : NextSAST 전체 의존성 설치"
if [[ -f "requirements.txt" ]]; then
    pip install -r requirements.txt --quiet && log_ok "requirements.txt 완료" \
        || log_warn "일부 패키지 설치 실패 (기본 기능은 동작)"
else
    log_warn "requirements.txt 없음"
fi

# ── Step 6: 시스템 보안 도구 설치 (full/tools 모드) ───────────────────────────
if [[ "$MODE" == "full" || "$MODE" == "tools" ]]; then
    log_step "Step 6 / 8 : 시스템 보안 도구 설치"

    install_tool() {
        local name="$1"; local cmd="$2"; local pkg="$3"
        if command -v "$cmd" &>/dev/null; then
            log_ok "${name} (이미 설치됨: $(${cmd} --version 2>&1 | head -1))"
        else
            log_info "${name} 설치 중..."
            eval "${PKG_INSTALL} ${pkg}" 2>/dev/null \
                && log_ok "${name} 설치 완료" \
                || log_warn "${name} 설치 실패 — 수동 설치 필요: ${pkg}"
        fi
    }

    install_tool "Nmap"   "nmap"    "nmap"
    install_tool "Nikto"  "nikto"   "nikto"
    install_tool "tshark" "tshark"  "tshark"
    install_tool "Lynis"  "lynis"   "lynis"
    install_tool "ClamAV" "clamscan" "clamav"

    # Trivy (별도 설치)
    if ! command -v trivy &>/dev/null; then
        log_info "Trivy 설치 중..."
        if [[ "$OS" == "Darwin" ]]; then
            brew install aquasecurity/trivy/trivy 2>/dev/null \
                && log_ok "Trivy 설치 완료" || log_warn "Trivy 설치 실패"
        elif [[ "$PKG_MANAGER" == "apt" ]]; then
            curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
                | sudo sh -s -- -b /usr/local/bin 2>/dev/null \
                && log_ok "Trivy 설치 완료" || log_warn "Trivy 설치 실패"
        fi
    else
        log_ok "Trivy (이미 설치됨)"
    fi

    # Grype
    if ! command -v grype &>/dev/null; then
        log_info "Grype 설치 중..."
        curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \
            | sudo sh -s -- -b /usr/local/bin 2>/dev/null \
            && log_ok "Grype 설치 완료" || log_warn "Grype 설치 실패"
    else
        log_ok "Grype (이미 설치됨)"
    fi
else
    log_step "Step 6 / 8 : 시스템 도구 설치 (건너뜀)"
    log_info "전체 도구 설치: ./install.sh --full"
fi

# ── Step 7: 디렉토리 구조 생성 ────────────────────────────────────────────────
log_step "Step 7 / 8 : 디렉토리 구조 생성"
dirs=(logs data output reports nextsast-results data/kisa data/global_threat)
for d in "${dirs[@]}"; do
    mkdir -p "$d"
done
log_ok "디렉토리 생성 완료: ${dirs[*]}"

# ── Step 8: 설치 검증 ────────────────────────────────────────────────────────
log_step "Step 8 / 8 : 설치 검증"
FAIL_COUNT=0

check() {
    local label="$1"; local code="$2"
    if python -c "$code" 2>/dev/null; then
        log_ok "$label"
    else
        log_error "$label 로드 실패"
        ((FAIL_COUNT++))
    fi
}

check "Bandit 어댑터"   "from sast_external.bandit_adapter import BanditAdapter; print('  OK')"
check "Semgrep 어댑터" "from sast_external.semgrep_adapter import SemgrepAdapter; print('  OK')"
check "Safety 어댑터"  "from sast_external.safety_adapter import SafetyAdapter; print('  OK')"
check "도구 레지스트리" "from tools.tool_registry import ToolRegistry; r=ToolRegistry(); s=r.summary(); print(f'  감지 도구: {s[\"available\"]}개')"
check "로깅 시스템"    "from logging_system import NexTSASTLogger; print('  OK')"
check "글로벌 위협 수집기" "from threat_intel.global_collector import GlobalThreatIntelCollector; print('  OK')"
check "KISA v2 수집기" "from kisa.kisa_collector_v2 import KISACollectorV2; print('  OK')"

echo ""
if [[ $FAIL_COUNT -eq 0 ]]; then
    echo -e "${GREEN}${BOLD}  ✅ 설치 완료! NextSAST v6.0이 준비되었습니다.${RESET}"
else
    echo -e "${YELLOW}  ⚠  ${FAIL_COUNT}개 구성요소 설치 실패. 기본 기능은 동작합니다.${RESET}"
fi

# ── 사용 안내 ─────────────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
echo -e "사용 방법:"
echo ""
echo -e "  1. 가상환경 활성화     ${CYAN}source .venv/bin/activate${RESET}"
echo -e "  2. 코드 SAST 스캔      ${CYAN}./nextsast.sh scan ./src${RESET}"
echo -e "  3. 도구 현황           ${CYAN}./nextsast.sh status${RESET}"
echo -e "  4. 글로벌 위협 수집    ${CYAN}./nextsast.sh intel${RESET}"
echo -e "  5. API 서버 시작       ${CYAN}./nextsast.sh api${RESET}"
echo -e "  6. 전체 테스트         ${CYAN}./nextsast.sh test${RESET}"
echo ""
echo -e "  빠른 실행:             ${BOLD}./nextsast.sh${RESET}"
echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
