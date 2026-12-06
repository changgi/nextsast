#!/usr/bin/env bash
# ==============================================================================
#  NextSAST v6.0 Linux/macOS 통합 실행 런처
#  nextsast.sh
#
#  사용법:
#    ./nextsast.sh                      대화형 메뉴
#    ./nextsast.sh scan ./src           코드 SAST 스캔
#    ./nextsast.sh scan ./src --json    JSON 결과 출력
#    ./nextsast.sh dast https://...     DAST 웹 스캔
#    ./nextsast.sh sca ./               SCA 의존성 스캔
#    ./nextsast.sh network 192.168.1.1  네트워크 스캔
#    ./nextsast.sh intel                글로벌 위협 수집
#    ./nextsast.sh intel --kisa         KISA만 수집
#    ./nextsast.sh intel --country US   특정 국가만
#    ./nextsast.sh api [--port N]       REST API 서버
#    ./nextsast.sh test                 전체 테스트
#    ./nextsast.sh test --fast          도구 통합 테스트만
#    ./nextsast.sh status               도구 현황
#    ./nextsast.sh report [결과파일]    HTML 리포트 생성
# ==============================================================================

set -euo pipefail
NEXTSAST_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$NEXTSAST_ROOT"

# ── 색상 ─────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'
DIM='\033[2m'

err()  { echo -e "${RED}[✗ ERROR]${RESET} $*" >&2; }
ok()   { echo -e "${GREEN}[✓]${RESET} $*"; }
info() { echo -e "${CYAN}[→]${RESET} $*"; }
warn() { echo -e "${YELLOW}[⚠]${RESET} $*"; }

# ── 가상환경 자동 활성화 ─────────────────────────────────────────────────────
if [[ -f ".venv/bin/activate" ]]; then
    source .venv/bin/activate
else
    warn "가상환경 없음 — ./scripts/launchers/install.sh 먼저 실행하세요"
fi

PYTHON="python"
command -v python &>/dev/null || PYTHON="python3"

# ── 로그 디렉토리 ─────────────────────────────────────────────────────────────
mkdir -p logs data output

CMD="${1:-menu}"
shift 2>/dev/null || true

# ==============================================================================
case "$CMD" in

# ── scan: SAST 코드 스캔 ───────────────────────────────────────────────────────
scan)
    TARGET="${1:-.}"
    LANG="${NEXTSAST_LANG:-python}"
    FMT="text"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --json)  FMT="json" ;;
            --lang)  shift; LANG="$1" ;;
            --out)   shift; OUT_FILE="$1" ;;
            *)       TARGET="$1" ;;
        esac
        shift
    done
    info "SAST 스캔: ${TARGET} [lang=${LANG}]"
    echo ""
    $PYTHON -c "
import sys; sys.path.insert(0,'.')
from agent_ext.agent11_sast_fusion import SASTFusionEngine
from logging_system import NexTSASTLogger, scan_log
with NexTSASTLogger(log_dir='./logs', console=True) as lg:
    with lg.phase('SAST','main','스캔 시작','스캔 완료'):
        e = SASTFusionEngine(enable_nextsast=False, timeout=300)
        result = e.scan('${TARGET}', lang='${LANG}')
        scan_log.findings_batch(lg, 'fusion', result['findings'])
        print(e.format_report(result))
        lg.save_summary()
"
    ;;

# ── dast: DAST 웹 앱 스캔 ─────────────────────────────────────────────────────
dast)
    URL="${1:-}"
    if [[ -z "$URL" ]]; then err "URL 필요: ./nextsast.sh dast https://target.example.com"; exit 1; fi
    warn "DAST 스캔은 대상 서버에 트래픽을 발생시킵니다. 테스트 환경에서만 실행하세요."
    read -rp "계속하시겠습니까? [y/N] " CONFIRM
    [[ "$CONFIRM" =~ ^[Yy]$ ]] || { info "취소됨"; exit 0; }
    info "DAST 스캔: ${URL}"
    $PYTHON -c "
import sys; sys.path.insert(0,'.')
from agent_ext.agent10_dast import DASTOrchestrator
from logging_system import NexTSASTLogger, scan_log
with NexTSASTLogger(log_dir='./logs', console=True) as lg:
    with lg.phase('DAST','main','DAST 시작'):
        o = DASTOrchestrator(timeout=300)
        r = o.run_all('${URL}')
        scan_log.findings_batch(lg, 'dast', r['findings'])
        s = r['summary']
        print(f\"총 발견: {s['total']}건  CRITICAL:{s['by_severity'].get('CRITICAL',0)}  HIGH:{s['by_severity'].get('HIGH',0)}\")
        for f in r['findings'][:20]:
            print(f\"  [{f['severity']:8s}] [{f['tool']:10s}] {f['message'][:70]}\")
"
    ;;

# ── sca: SCA 의존성 스캔 ──────────────────────────────────────────────────────
sca)
    TARGET="${1:-.}"
    info "SCA 의존성 스캔: ${TARGET}"
    $PYTHON -c "
import sys; sys.path.insert(0,'.')
from agent_ext.agent13_container_guard import ContainerSecurityGuard
from logging_system import NexTSASTLogger, scan_log
with NexTSASTLogger(log_dir='./logs', console=True) as lg:
    with lg.phase('SCA','main'):
        g = ContainerSecurityGuard()
        r = g.run_all(path='${TARGET}')
        scan_log.findings_batch(lg, 'sca', r['findings'])
        print(f\"SCA 결과: {r['summary']['total']}건\")
        for f in r['findings'][:20]: print(f\"  [{f['severity']:8s}] {f['message'][:80]}\")
"
    ;;

# ── network: 네트워크 스캔 ────────────────────────────────────────────────────
network)
    TARGET="${1:-}"
    PORTS="${2:-1-1024}"
    if [[ -z "$TARGET" ]]; then err "대상 필요: ./nextsast.sh network 192.168.1.1"; exit 1; fi
    info "네트워크 스캔: ${TARGET} 포트: ${PORTS}"
    $PYTHON -c "
import sys; sys.path.insert(0,'.')
from agent_ext.agent12_network_guard import NetworkSecurityGuard
from logging_system import NexTSASTLogger, scan_log
with NexTSASTLogger(log_dir='./logs', console=True) as lg:
    with lg.phase('NETWORK','main'):
        g = NetworkSecurityGuard()
        r = g.run_all(target='${TARGET}')
        scan_log.findings_batch(lg, 'network', r['findings'])
        print(f\"결과: {r['summary']['total']}건\")
        for f in r['findings']: print(f\"  [{f['severity']:8s}] {f['message']}\")
"
    ;;

# ── intel: 글로벌 위협 인텔리전스 수집 ─────────────────────────────────────────
intel)
    MODE="all"
    COUNTRY=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --kisa)    MODE="kisa" ;;
            --country) shift; COUNTRY="$1"; MODE="country" ;;
            --critical) MODE="critical" ;;
        esac
        shift
    done
    info "글로벌 위협 인텔리전스 수집 [모드: ${MODE}]"
    echo ""
    $PYTHON -c "
import sys; sys.path.insert(0,'.')
from threat_intel.global_collector import GlobalThreatIntelCollector
from kisa.kisa_collector_v2 import KISACollectorV2

mode = '${MODE}'
country = '${COUNTRY}'

print('=== KISA 보호나라 12채널 수집 ===')
kisa = KISACollectorV2()
kisa_r = kisa.collect_all()
for k, v in kisa_r.items():
    status = f'{v}건' if v >= 0 else '실패'
    print(f'  {k:25s}: {status}')
kisa_stat = kisa.statistics()
print(f'  총 누적: {kisa_stat[\"total\"]}건')

print()
print('=== 글로벌 보안기관 수집 ===')
gc = GlobalThreatIntelCollector()
if mode == 'critical':
    gl_r = gc.collect_critical_only()
elif mode == 'country' and country:
    gl_r = gc.collect_country(country)
else:
    gl_r = gc.collect_all()
for k, v in gl_r.items():
    status = f'{v}건' if v >= 0 else '실패'
    print(f'  {k:30s}: {status}')

print()
s = gc.statistics()
print(f'글로벌 누적: {s[\"total\"]}건')
print(f'  KEV(즉시패치): {s[\"kev_count\"]}건')
print(f'  CVE 고유: {s[\"cve_unique\"]}개')
print(f'  수집 국가: {len(s[\"by_country\"])}개국')
for country_code, cnt in sorted(s[\"by_country\"].items()):
    print(f'    [{country_code}] {cnt}건')
"
    ;;

# ── api: REST API 서버 ────────────────────────────────────────────────────────
api)
    PORT="${1:-8080}"
    while [[ $# -gt 0 ]]; do
        case "$1" in --port) shift; PORT="$1" ;; esac
        shift
    done
    info "REST API 서버 시작: http://0.0.0.0:${PORT}"
    info "종료: Ctrl+C"
    echo ""
    $PYTHON -c "
import sys; sys.path.insert(0,'.')
import uvicorn
from api.api_server import app
uvicorn.run(app, host='0.0.0.0', port=${PORT}, reload=False)
"
    ;;

# ── test: 테스트 실행 ─────────────────────────────────────────────────────────
test)
    FAST=0
    [[ "${1:-}" == "--fast" ]] && FAST=1
    if [[ $FAST -eq 1 ]]; then
        info "도구 통합 테스트 실행 (fast mode)"
        $PYTHON -m pytest tests/test_tools_integration.py tests/test_logging_system.py -v --tb=short
    else
        info "전체 테스트 실행 (467개)"
        $PYTHON -m pytest tests/ -q --tb=short
    fi
    ;;

# ── status: 도구 현황 ─────────────────────────────────────────────────────────
status)
    info "NextSAST v6.0 도구 현황"
    echo ""
    $PYTHON -c "
import sys; sys.path.insert(0,'.')
from tools.tool_registry import ToolRegistry
r = ToolRegistry()
r.detect_all()
s = r.summary()
print(f'  총 도구: {s[\"total_tools\"]}개')
print(f'  ✅ 설치됨: {s[\"available\"]}개')
print(f'  ❌ 미설치: {s[\"unavailable\"]}개')
print()
for cat, info in sorted(s[\"by_category\"].items()):
    stat = '✅' if info['available'] == info['total'] else ('⚠' if info['available'] > 0 else '❌')
    print(f'  {stat} [{cat:12s}] {info[\"available\"]}/{info[\"total\"]}개')
print()
print('  설치된 도구:')
for t in r.available():
    print(f'    ✅ {t.name:20s} {t.version or \"\"}')
print()
print('  미설치 도구:')
for t in r.unavailable():
    print(f'    ❌ {t.name:20s} → {t.install_hint[:55]}')
"
    ;;

# ── report: HTML 리포트 생성 ──────────────────────────────────────────────────
report)
    RESULT_FILE="${1:-}"
    OUT_FILE="${2:-output/nextsast_report.html}"
    info "HTML 리포트 생성: ${OUT_FILE}"
    $PYTHON -c "
import sys, json; sys.path.insert(0,'.')
from reports_output.html_report_generator import HTMLReportGenerator
import glob, os

# 최신 로그 요약 찾기
summaries = sorted(glob.glob('./logs/*/summary.json'), reverse=True)
log_sum = json.load(open(summaries[0])) if summaries else {}

scan_result = {'findings': [], 'summary': {'total':0,'by_severity':{},'by_tool':{}}}
result_file = '${RESULT_FILE}'
if result_file and os.path.exists(result_file):
    scan_result = json.load(open(result_file))

gen = HTMLReportGenerator()
out = gen.generate(scan_result, log_sum, '${OUT_FILE}', 'NextSAST v6.0 점검 결과')
print(f'리포트 저장: {out}')
print(f'크기: {os.path.getsize(out)//1024}KB')
"
    ;;

# ── menu: 대화형 메뉴 ─────────────────────────────────────────────────────────
menu|"")
    while true; do
        clear
        echo ""
        echo -e "${CYAN}${BOLD}  ╔══════════════════════════════════════════════════╗${RESET}"
        echo -e "${CYAN}${BOLD}  ║      NextSAST v6.0 통합 보안 스캐너             ║${RESET}"
        echo -e "${CYAN}${BOLD}  ║  13 AI Agents · 17 OSS Tools · Global Intel     ║${RESET}"
        echo -e "${CYAN}${BOLD}  ╚══════════════════════════════════════════════════╝${RESET}"
        echo ""
        echo -e "  ${GREEN}[1]${RESET} SAST 코드 스캔        Bandit + Semgrep + Safety"
        echo -e "  ${GREEN}[2]${RESET} DAST 웹 앱 스캔       OWASP ZAP + Nikto + SQLMap"
        echo -e "  ${GREEN}[3]${RESET} SCA 의존성 스캔       Trivy + Safety + Dep-Check"
        echo -e "  ${GREEN}[4]${RESET} 네트워크 스캔         Nmap 위험 포트 탐지"
        echo -e "  ${YELLOW}[5]${RESET} 글로벌 위협 수집      KISA(12채널) + 11개국 기관"
        echo -e "  ${CYAN}[6]${RESET} REST API 서버          포트 8080"
        echo -e "  ${BLUE}[7]${RESET} 전체 테스트            467개 pytest"
        echo -e "  ${BLUE}[8]${RESET} 도구 현황              설치/미설치 확인"
        echo -e "  ${BLUE}[9]${RESET} HTML 리포트 생성"
        echo -e "  ${RED}[0]${RESET} 종료"
        echo ""
        read -rp "  선택 (0-9): " CHOICE

        case "$CHOICE" in
            1)
                read -rp "  스캔 경로 [.]: " P; P="${P:-.}"
                read -rp "  언어 [python]: " L; L="${L:-python}"
                "$0" scan "$P" --lang "$L"
                ;;
            2)
                read -rp "  URL: " U
                [[ -n "$U" ]] && "$0" dast "$U" || warn "URL 없음"
                ;;
            3)
                read -rp "  경로 [.]: " P; P="${P:-.}"
                "$0" sca "$P"
                ;;
            4)
                read -rp "  대상 IP/호스트: " T
                [[ -n "$T" ]] && "$0" network "$T" || warn "대상 없음"
                ;;
            5)
                echo -e "  ${DIM}[a]${RESET} 전체  ${DIM}[k]${RESET} KISA만  ${DIM}[c]${RESET} CRITICAL만  ${DIM}[국가코드]${RESET} 특정국가"
                read -rp "  선택 [a]: " M; M="${M:-a}"
                case "$M" in
                    k) "$0" intel --kisa ;;
                    c) "$0" intel --critical ;;
                    a) "$0" intel ;;
                    *) "$0" intel --country "$M" ;;
                esac
                ;;
            6) "$0" api ;;
            7) "$0" test ;;
            8) "$0" status ;;
            9)
                read -rp "  출력 파일 [output/report.html]: " F
                F="${F:-output/report.html}"
                "$0" report "" "$F"
                ;;
            0) info "종료합니다."; exit 0 ;;
            *) warn "잘못된 선택" ;;
        esac
        echo ""
        read -rp "  계속하려면 Enter..."
    done
    ;;

# ── help ─────────────────────────────────────────────────────────────────────
help|--help|-h)
    echo ""
    echo -e "${BOLD}NextSAST v6.0 사용법${RESET}"
    echo ""
    echo "  ./nextsast.sh [명령] [옵션]"
    echo ""
    echo "  명령:"
    echo "    scan    [경로] [--lang python|js|java|go] [--json]"
    echo "    dast    [URL]"
    echo "    sca     [경로]"
    echo "    network [IP/호스트] [포트범위]"
    echo "    intel   [--kisa] [--country US|JP|UK|...] [--critical]"
    echo "    api     [--port N]"
    echo "    test    [--fast]"
    echo "    status"
    echo "    report  [결과파일] [출력파일]"
    echo ""
    ;;

*)
    err "알 수 없는 명령: $CMD"
    "$0" help
    exit 1
    ;;
esac
