#!/bin/bash
# NextSAST v7.1 — 크로스플랫폼 설치 스크립트
# Linux / macOS / Windows(Git Bash/WSL) 지원

set -e
C="\033[96m"; G="\033[92m"; Y="\033[93m"; R="\033[91m"; N="\033[0m"; B="\033[1m"

echo -e "${B}${C}╔══════════════════════════════════════════╗${N}"
echo -e "${B}${C}║  NextSAST v7.1 — 설치 시작              ║${N}"
echo -e "${B}${C}╚══════════════════════════════════════════╝${N}"

# OS 감지
OS="unknown"
case "$(uname -s 2>/dev/null || echo Windows)" in
    Linux*)  OS="linux"   ;;
    Darwin*) OS="macos"   ;;
    CYGWIN*|MINGW*|MSYS*) OS="windows" ;;
    Windows*) OS="windows" ;;
esac
echo -e "\n${G}✅ OS: ${OS}${N}"

# Python 명령 탐지 (python3 우선, 없으면 python)
PYTHON=""
for cmd in python3 python py; do
    if command -v "$cmd" &>/dev/null; then
        VER=$("$cmd" --version 2>&1)
        if echo "$VER" | grep -q "Python 3\.[89]\|Python 3\.1[0-9]"; then
            PYTHON="$cmd"
            echo -e "${G}✅ Python: $VER ($cmd)${N}"
            break
        fi
    fi
done

if [ -z "$PYTHON" ]; then
    echo -e "${R}❌ Python 3.9+ 필요 (https://python.org)${N}"; exit 1
fi

# pip 업그레이드
echo -e "\n${Y}→ pip 업그레이드...${N}"
"$PYTHON" -m pip install --upgrade pip -q 2>/dev/null || true

# 가상환경 (선택)
if [ ! -d ".venv" ] && [ "$1" != "--no-venv" ]; then
    echo -e "${Y}→ 가상환경 생성 (.venv)...${N}"
    "$PYTHON" -m venv .venv 2>/dev/null || true
fi

# 패키지 설치
if [ -f ".venv/bin/pip" ]; then
    PIP=".venv/bin/pip"
elif [ -f ".venv/Scripts/pip.exe" ]; then   # Windows
    PIP=".venv/Scripts/pip.exe"
else
    PIP="$PYTHON -m pip"
fi

echo -e "${Y}→ 의존성 설치 중...${N}"
$PIP install -r requirements.txt -q 2>/dev/null || \
"$PYTHON" -m pip install -r requirements.txt -q

# 디렉토리 생성
echo -e "${Y}→ 디렉토리 구조 생성...${N}"
mkdir -p forensic_data output logs .github/workflows

# .env 파일
if [ ! -f ".env" ]; then
    cp .env.example .env 2>/dev/null || cat > .env << 'ENVEOF'
# NextSAST v7.1 환경변수
VT_API_KEY=
ANTHROPIC_API_KEY=
SLACK_WEBHOOK=
GITHUB_TOKEN=
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
FROM_EMAIL=
TO_EMAIL=
ENVEOF
    echo -e "${G}✅ .env 파일 생성 완료${N}"
fi

# 동작 확인
echo -e "\n${Y}→ 시스템 점검...${N}"
"$PYTHON" -c "
import sys; sys.path.insert(0,'.')
modules = [
    ('rules.world_class','ALL_ULTRA_RULES'),
    ('forensic.forensic_engine','ForensicEngine'),
    ('cve_pipeline.omnicve_fusion','OmniCVEFusion'),
    ('agents.orchestrator','AgentOrchestrator'),
    ('compliance.isms_mapper','ISMS_P_2023_CONTROLS'),
    ('utils.compat','get_system_info'),
]
ok=0
for mod,attr in modules:
    try:
        m=__import__(mod,fromlist=[attr])
        getattr(m,attr)
        ok+=1; print(f'  ✅ {mod}')
    except Exception as e:
        print(f'  ❌ {mod}: {e}')
print(f'\n  {ok}/{len(modules)} 모듈 로드 성공')
try:
    from utils.compat import get_system_info
    info = get_system_info()
    print(f'  플랫폼: {info[\"platform\"]} / Python {info[\"python\"]}')
except: pass
"

echo -e "\n${B}${G}✅ NextSAST v7.1 설치 완료!${N}"
echo ""
echo -e "  ${C}$PYTHON main.py serve${N}      # API 서버 (http://localhost:8080)"
echo -e "  ${C}$PYTHON scripts/health_check.py${N}  # 헬스체크"
echo -e "  ${C}$PYTHON main.py help${N}         # 전체 명령 도움말"
echo ""
