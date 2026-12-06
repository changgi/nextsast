#!/usr/bin/env bash
# ==============================================================================
#  NextSAST v6.0 macOS 전용 런처
#  nextsast_mac.sh
#  Homebrew 통합, macOS 보안 정책(SIP/Gatekeeper) 대응
# ==============================================================================

set -euo pipefail
NEXTSAST_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$NEXTSAST_ROOT"

# macOS 확인
if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "이 스크립트는 macOS 전용입니다. Linux는 ./nextsast.sh를 사용하세요."
    exit 1
fi

# ── Homebrew 확인 ─────────────────────────────────────────────────────────────
check_brew() {
    if ! command -v brew &>/dev/null; then
        echo "[설치] Homebrew 설치 중..."
        /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
    fi
}

# ── macOS 전용 도구 설치 ──────────────────────────────────────────────────────
install_mac_tools() {
    check_brew
    echo "macOS 보안 도구 설치 중..."
    local tools=("nmap" "nikto" "wireshark" "lynis" "clamav")
    for tool in "${tools[@]}"; do
        if brew list "$tool" &>/dev/null; then
            echo "  ✅ $tool (이미 설치됨)"
        else
            echo "  → $tool 설치 중..."
            brew install "$tool" 2>/dev/null && echo "  ✅ $tool" || echo "  ⚠ $tool 실패"
        fi
    done
    # Trivy
    brew install aquasecurity/trivy/trivy 2>/dev/null && echo "  ✅ trivy" || echo "  ⚠ trivy"
}

CMD="${1:-menu}"
shift 2>/dev/null || true

case "$CMD" in
    install-tools)
        install_mac_tools
        ;;
    *)
        # 가상환경 활성화 후 공통 런처 호출
        [[ -f ".venv/bin/activate" ]] && source .venv/bin/activate
        exec "$NEXTSAST_ROOT/nextsast.sh" "$CMD" "$@"
        ;;
esac
