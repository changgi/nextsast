@echo off
chcp 65001 >nul 2>&1
setlocal EnableDelayedExpansion

:: ============================================================================
::  NextSAST v6.0 Windows 통합 실행 런처
::  nextsast_run.bat
::
::  사용법:
::    nextsast_run.bat                    → 대화형 메뉴
::    nextsast_run.bat scan ./src         → 코드 SAST 스캔
::    nextsast_run.bat dast https://...   → DAST 웹 스캔
::    nextsast_run.bat sca ./             → 의존성 SCA 스캔
::    nextsast_run.bat network 192.168.x  → 네트워크 스캔
::    nextsast_run.bat intel              → 글로벌 위협 수집
::    nextsast_run.bat api                → REST API 서버 시작
::    nextsast_run.bat test               → 전체 테스트 실행
::    nextsast_run.bat status             → 도구 현황 확인
:: ============================================================================

:: ── 가상환경 자동 활성화 ────────────────────────────────────────────────────
if exist .venv\Scripts\activate.bat (
    call .venv\Scripts\activate.bat
) else (
    echo [경고] 가상환경 없음. install_windows.bat을 먼저 실행해주세요.
    echo         직접 Python을 사용합니다.
)

:: 인수 확인
if "%1"=="" goto :MENU
if "%1"=="scan"    goto :CMD_SCAN
if "%1"=="dast"    goto :CMD_DAST
if "%1"=="sca"     goto :CMD_SCA
if "%1"=="network" goto :CMD_NETWORK
if "%1"=="intel"   goto :CMD_INTEL
if "%1"=="api"     goto :CMD_API
if "%1"=="test"    goto :CMD_TEST
if "%1"=="status"  goto :CMD_STATUS
if "%1"=="help"    goto :CMD_HELP
echo [오류] 알 수 없는 명령: %1
goto :CMD_HELP

:: ── 대화형 메뉴 ─────────────────────────────────────────────────────────────
:MENU
cls
echo.
echo  ╔══════════════════════════════════════════════════════╗
echo  ║         NextSAST v6.0 통합 보안 스캐너              ║
echo  ║    13개 AI 에이전트 · 17개 오픈소스 도구 통합        ║
echo  ╚══════════════════════════════════════════════════════╝
echo.
echo  [1] 코드 SAST 스캔       (Bandit + Semgrep + Safety)
echo  [2] DAST 웹 스캔         (OWASP ZAP + Nikto + SQLMap)
echo  [3] SCA 의존성 스캔      (Trivy + Safety + Dep-Check)
echo  [4] 네트워크 스캔         (Nmap 위험 포트 탐지)
echo  [5] 글로벌 위협 수집      (KISA + CISA + JPCERT + 9개국)
echo  [6] REST API 서버 시작
echo  [7] 전체 테스트 실행     (467개 테스트)
echo  [8] 도구 현황 확인
echo  [9] 설치 안내
echo  [0] 종료
echo.
set /p CHOICE=선택 (0-9): 

if "!CHOICE!"=="1" goto :MENU_SCAN
if "!CHOICE!"=="2" goto :MENU_DAST
if "!CHOICE!"=="3" goto :MENU_SCA
if "!CHOICE!"=="4" goto :MENU_NETWORK
if "!CHOICE!"=="5" goto :CMD_INTEL
if "!CHOICE!"=="6" goto :CMD_API
if "!CHOICE!"=="7" goto :CMD_TEST
if "!CHOICE!"=="8" goto :CMD_STATUS
if "!CHOICE!"=="9" goto :CMD_HELP
if "!CHOICE!"=="0" goto :EXIT
echo 잘못된 선택입니다.
pause
goto :MENU

:MENU_SCAN
set /p SCAN_PATH=스캔할 코드 경로 (예: ./src 또는 C:\myproject): 
if "!SCAN_PATH!"=="" set SCAN_PATH=.
goto :DO_SCAN

:MENU_DAST
set /p DAST_URL=DAST 스캔 대상 URL (예: https://staging.example.com): 
if "!DAST_URL!"=="" (echo [오류] URL을 입력해주세요. & pause & goto :MENU)
python -c "
from agent_ext.agent10_dast import DASTOrchestrator
o = DASTOrchestrator()
r = o.run_all('!DAST_URL!')
s = r['summary']
print(f'DAST 결과: {s[\"total\"]}건 CRITICAL:{s[\"by_severity\"].get(\"CRITICAL\",0)} HIGH:{s[\"by_severity\"].get(\"HIGH\",0)}')
for f in r['findings'][:10]:
    print(f'  [{f[\"severity\"]:8s}] {f[\"message\"][:70]}')
" 2>&1
pause
goto :MENU

:MENU_SCA
set /p SCA_PATH=SCA 스캔 경로: 
if "!SCA_PATH!"=="" set SCA_PATH=.
python -c "
from agent_ext.agent13_container_guard import ContainerSecurityGuard
g = ContainerSecurityGuard()
r = g.run_all(path='!SCA_PATH!')
print(f'SCA 결과: {r[\"summary\"][\"total\"]}건')
for f in r['findings'][:10]: print(f'  [{f[\"severity\"]:8s}] {f[\"message\"][:70]}')
" 2>&1
pause
goto :MENU

:MENU_NETWORK
set /p NET_TARGET=네트워크 스캔 대상 (IP/호스트명): 
if "!NET_TARGET!"=="" (echo [오류] 대상을 입력해주세요. & pause & goto :MENU)
python -c "
from network.nmap_adapter import NmapAdapter
a = NmapAdapter()
if a.is_available():
    r = a.scan_quick('!NET_TARGET!')
    print(f'결과: {len(r)}건')
    for f in r: print(f'  [{f[\"severity\"]:8s}] {f[\"message\"][:70]}')
else:
    print('Nmap 미설치. https://nmap.org/download 에서 설치해주세요.')
" 2>&1
pause
goto :MENU

:: ── 직접 실행 명령 ──────────────────────────────────────────────────────────
:CMD_SCAN
if "%2"=="" (
    set /p SCAN_PATH=스캔 경로: 
) else (
    set SCAN_PATH=%2
)
:DO_SCAN
echo.
echo [SAST 스캔 시작] 경로: !SCAN_PATH!
echo ───────────────────────────────────────────────────────
python -c "
import sys
sys.path.insert(0,'.')
from agent_ext.agent11_sast_fusion import SASTFusionEngine
from logging_system import NexTSASTLogger, scan_log
with NexTSASTLogger(log_dir='./logs', console=True) as lg:
    with lg.phase('SAST','main','스캔 시작','스캔 완료'):
        e = SASTFusionEngine(enable_nextsast=False, timeout=300)
        result = e.scan(r'!SCAN_PATH!', lang='python')
        scan_log.findings_batch(lg, 'fusion', result['findings'])
        print(e.format_report(result))
        summary_path = lg.save_summary()
        print(f'로그 저장: {summary_path}')
" 2>&1
pause
goto :EOF

:CMD_DAST
if "%2"=="" (echo [오류] URL 인수 필요 & goto :CMD_HELP)
echo [DAST 스캔] %2
python main.py dast --url %2 2>&1
pause
goto :EOF

:CMD_SCA
set SCA_TARGET=%2
if "!SCA_TARGET!"=="" set SCA_TARGET=.
echo [SCA 스캔] !SCA_TARGET!
python main.py sca !SCA_TARGET! 2>&1
pause
goto :EOF

:CMD_NETWORK
if "%2"=="" (echo [오류] 대상 IP/호스트 필요 & goto :CMD_HELP)
echo [네트워크 스캔] %2
python -c "
from network.nmap_adapter import NmapAdapter
a = NmapAdapter()
if a.is_available():
    r = a.scan_quick('%2')
    print(f'발견: {len(r)}건')
    for f in r: print(f'  [{f[\"severity\"]:8s}] {f[\"message\"]}')
else: print('Nmap 미설치 — https://nmap.org/download')
" 2>&1
pause
goto :EOF

:CMD_INTEL
echo.
echo [글로벌 위협 인텔리전스 수집 시작]
echo KISA(12채널) + CISA KEV + JPCERT + NCSC-UK + BSI + ACSC...
echo.
python -c "
from threat_intel.global_collector import GlobalThreatIntelCollector
from kisa.kisa_collector_v2 import KISACollectorV2
print('=== KISA 보호나라 12채널 수집 ===')
kisa = KISACollectorV2()
kisa_r = kisa.collect_all()
for k, v in kisa_r.items():
    if v >= 0: print(f'  {k}: {v}건')
print()
print('=== 글로벌 보안기관 수집 ===')
gc = GlobalThreatIntelCollector()
gl_r = gc.collect_all()
for k, v in gl_r.items():
    if v >= 0: print(f'  {k}: {v}건')
print()
s = gc.statistics()
print(f'총 수집: {s[\"total\"]}건 / KEV: {s[\"kev_count\"]}건 / CVE: {s[\"cve_unique\"]}개')
" 2>&1
pause
goto :EOF

:CMD_API
echo [REST API 서버 시작] http://localhost:8080
echo Ctrl+C로 종료
python main.py api --host 0.0.0.0 --port 8080 2>&1
goto :EOF

:CMD_TEST
echo [전체 테스트 실행]
python -m pytest tests/ -v --tb=short 2>&1
pause
goto :EOF

:CMD_STATUS
echo.
echo [NextSAST v6.0 도구 현황]
echo ───────────────────────────────────────────────────────
python -c "
from tools.tool_registry import ToolRegistry
r = ToolRegistry()
r.detect_all()
s = r.summary()
print(f'총 도구: {s[\"total_tools\"]}개')
print(f'설치됨: {s[\"available\"]}개')
print(f'미설치: {s[\"unavailable\"]}개')
print()
for cat, info in sorted(s[\"by_category\"].items()):
    status = '✅' if info['available'] == info['total'] else ('⚠' if info['available'] > 0 else '❌')
    print(f'  {status} [{cat:12s}] {info[\"available\"]}/{info[\"total\"]}개')
print()
print('─ 설치된 도구 ─')
for t in r.available(): print(f'  ✅ {t.name} ({t.version or \"버전미확인\"})')
print()
print('─ 미설치 도구 ─')
for t in r.unavailable(): print(f'  ❌ {t.name}: {t.install_hint[:60]}')
" 2>&1
pause
goto :EOF

:CMD_HELP
echo.
echo  사용법: nextsast_run.bat [명령] [인수]
echo.
echo  명령:
echo    scan    [경로]   코드 SAST 스캔 (Bandit+Semgrep+Safety)
echo    dast    [URL]    DAST 웹 앱 스캔 (ZAP+Nikto)
echo    sca     [경로]   의존성 SCA 스캔
echo    network [IP]     네트워크 스캔 (Nmap)
echo    intel            글로벌 위협 인텔리전스 수집
echo    api              REST API 서버 시작 (포트 8080)
echo    test             전체 테스트 실행 (467개)
echo    status           도구 설치 현황 확인
echo.
echo  예시:
echo    nextsast_run.bat scan C:\myproject\src
echo    nextsast_run.bat dast https://staging.example.com
echo    nextsast_run.bat intel
echo.
pause
goto :EOF

:EXIT
echo 종료합니다.
exit /b 0
