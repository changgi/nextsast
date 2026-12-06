@echo off
chcp 65001 >nul 2>&1
setlocal enabledelayedexpansion
cd /d "%~dp0..\.."

REM ============================================================================
REM  NextSAST v6.0 Windows 실행 스크립트
REM  사용: nextsast_run.bat [명령] [옵션]
REM
REM  예시:
REM    nextsast_run.bat scan ./src
REM    nextsast_run.bat scan ./src --format json
REM    nextsast_run.bat sca ./
REM    nextsast_run.bat api --port 8080
REM    nextsast_run.bat tool-status
REM    nextsast_run.bat cve-sync
REM ============================================================================

title NextSAST v6.0

REM ── Python 경로 자동 감지 ───────────────────────────────────────────────────
set PYTHON_CMD=python
if exist "%~dp0..\..\\.venv\Scripts\python.exe" (
    set PYTHON_CMD=%~dp0..\..\\.venv\Scripts\python.exe
)

REM ── 인수 없으면 메뉴 표시 ──────────────────────────────────────────────────
if "%~1"=="" goto :menu

REM ── tool-status 명령 ────────────────────────────────────────────────────────
if /i "%~1"=="tool-status" (
    echo.
    echo  [NextSAST] 설치된 도구 현황 확인...
    echo.
    "%PYTHON_CMD%" -c "
import sys; sys.path.insert(0,'.')
try:
    from tools.tool_registry import ToolRegistry
    reg = ToolRegistry()
    s = reg.summary()
    print(f'총 도구: {s[\"total_tools\"]}개')
    print(f'설치됨: {s[\"available\"]}개  미설치: {s[\"unavailable\"]}개')
    print()
    for cat, info in sorted(s[\"by_category\"].items()):
        bar = '▓' * info['available'] + '░' * (info['total'] - info['available'])
        print(f'  [{cat:12s}] {bar} {info[\"available\"]}/{info[\"total\"]}')
    print()
    if s['available_names']:
        print('설치된 도구:', ', '.join(s['available_names']))
except Exception as e:
    print(f'오류: {e}')
"
    goto :end
)

REM ── test 명령 ───────────────────────────────────────────────────────────────
if /i "%~1"=="test" (
    echo.
    echo  [NextSAST] 전체 테스트 실행 (467개)...
    "%PYTHON_CMD%" -m pytest tests/ -q --tb=short
    goto :end
)

REM ── 일반 명령 실행 ──────────────────────────────────────────────────────────
echo.
echo  [NextSAST] 실행: %*
echo.
"%PYTHON_CMD%" main.py %*
goto :end

REM ── 대화형 메뉴 ────────────────────────────────────────────────────────────
:menu
cls
echo.
echo  ╔═════════════════════════════════════════════════════╗
echo  ║         NextSAST v6.0 실행 메뉴                    ║
echo  ╚═════════════════════════════════════════════════════╝
echo.
echo   1. SAST 코드 스캔 (Bandit + Semgrep + Safety)
echo   2. SCA 의존성 스캔
echo   3. CVE DB 동기화
echo   4. REST API 서버 시작 (포트 8080)
echo   5. 도구 현황 확인
echo   6. 전체 테스트 실행
echo   7. KISA 위협 정보 수집
echo   8. 글로벌 취약점 수집
echo   9. IaC 보안 스캔
echo   0. 종료
echo.
set /p CHOICE=  선택 (0-9): 

if "%CHOICE%"=="1" (
    set /p TARGET=  스캔 경로 입력 (예: .\src): 
    "%PYTHON_CMD%" main.py scan "!TARGET!"
    goto :end
)
if "%CHOICE%"=="2" (
    set /p TARGET=  스캔 경로 입력 (예: .\): 
    "%PYTHON_CMD%" main.py sca "!TARGET!"
    goto :end
)
if "%CHOICE%"=="3" (
    "%PYTHON_CMD%" main.py cve-sync
    goto :end
)
if "%CHOICE%"=="4" (
    echo  [정보] REST API 서버 시작: http://localhost:8080
    echo  [정보] 종료: Ctrl+C
    "%PYTHON_CMD%" main.py api --port 8080
    goto :end
)
if "%CHOICE%"=="5" (
    "%~dp0..\..\nextsast_run.bat" tool-status
    goto :end
)
if "%CHOICE%"=="6" (
    "%PYTHON_CMD%" -m pytest tests/ -q --tb=short
    goto :end
)
if "%CHOICE%"=="7" (
    echo  [정보] KISA 취약점 정보 수집 시작...
    "%PYTHON_CMD%" -c "
import sys; sys.path.insert(0,'.')
from global_intel.collectors.kisa_collector_v2 import KISACollectorV2
c = KISACollectorV2()
r = c.collect_all()
print(f'신규 수집: {r[\"total_new\"]}건')
print(r['channels'])
"
    goto :end
)
if "%CHOICE%"=="8" (
    echo  [정보] 글로벌 취약점 수집 시작 (33개 피드)...
    "%PYTHON_CMD%" -c "
import sys; sys.path.insert(0,'.')
from global_intel.collectors.global_vuln_collector import GlobalVulnCollector
c = GlobalVulnCollector()
r = c.collect_all(priority_max=2)
print(f'수집 완료: {r[\"total_new\"]}건 신규')
"
    goto :end
)
if "%CHOICE%"=="9" (
    set /p TARGET=  IaC 경로 입력 (예: .\terraform): 
    "%PYTHON_CMD%" main.py iac "!TARGET!"
    goto :end
)
if "%CHOICE%"=="0" goto :end

echo  [경고] 잘못된 선택입니다.
timeout /t 2 >nul
goto :menu

:end
echo.
echo  [정보] 완료
pause
