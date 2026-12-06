@echo off
chcp 65001 >nul 2>&1
setlocal EnableDelayedExpansion

:: ============================================================================
::  NextSAST v6.0 Windows 설치 스크립트
::  install_windows.bat
::  실행 방법: install_windows.bat
::  요구사항: Python 3.10+, pip, git (선택)
:: ============================================================================

echo.
echo  ████████████████████████████████████████████████████
echo  █                                                  █
echo  █       NextSAST v6.0 Windows 설치 마법사          █
echo  █       13개 AI 에이전트 · 17개 오픈소스 도구       █
echo  █                                                  █
echo  ████████████████████████████████████████████████████
echo.

:: ── 관리자 권한 확인 ────────────────────────────────────────────────────────
net session >nul 2>&1
if %errorlevel% NEQ 0 (
    echo [경고] 관리자 권한이 없습니다. 일부 기능이 제한될 수 있습니다.
    echo        네트워크 스캔 등은 관리자 권한이 필요합니다.
    echo.
)

:: ── Python 확인 ─────────────────────────────────────────────────────────────
echo [1/7] Python 환경 확인 중...
python --version >nul 2>&1
if %errorlevel% NEQ 0 (
    python3 --version >nul 2>&1
    if %errorlevel% NEQ 0 (
        echo [오류] Python이 설치되지 않았습니다.
        echo        https://www.python.org/downloads/ 에서 Python 3.10 이상을 설치해주세요.
        echo        설치 시 "Add Python to PATH" 옵션을 반드시 체크하세요.
        pause
        exit /b 1
    )
    set PYTHON=python3
) else (
    set PYTHON=python
)

for /f "tokens=2 delims= " %%v in ('!PYTHON! --version 2^>^&1') do set PY_VER=%%v
echo     Python 버전: !PY_VER! ✓

:: ── pip 확인 ─────────────────────────────────────────────────────────────────
!PYTHON! -m pip --version >nul 2>&1
if %errorlevel% NEQ 0 (
    echo [오류] pip이 없습니다. Python 재설치를 권장합니다.
    pause
    exit /b 1
)
echo     pip: 정상 ✓

:: ── 가상환경 생성 ──────────────────────────────────────────────────────────
echo.
echo [2/7] Python 가상환경 생성 중...
if exist .venv (
    echo     기존 가상환경 발견. 재사용합니다.
) else (
    !PYTHON! -m venv .venv
    if %errorlevel% NEQ 0 (
        echo [오류] 가상환경 생성 실패
        pause
        exit /b 1
    )
    echo     가상환경 생성 완료 ✓
)

:: ── 가상환경 활성화 ──────────────────────────────────────────────────────────
call .venv\Scripts\activate.bat
echo     가상환경 활성화 완료 ✓

:: ── pip 업그레이드 ──────────────────────────────────────────────────────────
echo.
echo [3/7] pip 업그레이드 중...
python -m pip install --upgrade pip --quiet
echo     pip 업그레이드 완료 ✓

:: ── 핵심 패키지 설치 ─────────────────────────────────────────────────────────
echo.
echo [4/7] 핵심 보안 도구 설치 중... (3~5분 소요)
echo     [bandit] Python AST 기반 SAST 설치...
pip install bandit --quiet
echo     [semgrep] 멀티언어 패턴 SAST 설치...
pip install semgrep --quiet
echo     [safety] Python 의존성 CVE 검사 설치...
pip install safety --quiet
echo     핵심 도구 설치 완료 ✓

:: ── 전체 requirements 설치 ──────────────────────────────────────────────────
echo.
echo [5/7] NextSAST 의존성 전체 설치 중...
if exist requirements.txt (
    pip install -r requirements.txt --quiet
    if %errorlevel% NEQ 0 (
        echo [경고] 일부 패키지 설치 실패. 진행을 계속합니다.
    )
    echo     requirements.txt 설치 완료 ✓
) else (
    echo [경고] requirements.txt 없음. 최소 패키지로 진행합니다.
    pip install fastapi uvicorn requests aiofiles --quiet
)

:: ── 데이터 디렉토리 생성 ────────────────────────────────────────────────────
echo.
echo [6/7] 디렉토리 구조 생성 중...
if not exist logs          mkdir logs
if not exist data          mkdir data
if not exist output        mkdir output
if not exist reports       mkdir reports
if not exist nextsast-results mkdir nextsast-results
echo     디렉토리 생성 완료 ✓

:: ── 설치 검증 ────────────────────────────────────────────────────────────────
echo.
echo [7/7] 설치 검증 중...

set VERIFY_OK=1

python -c "from sast_external.bandit_adapter import BanditAdapter; print('  [OK] Bandit 어댑터')" 2>nul
if %errorlevel% NEQ 0 (
    echo   [FAIL] Bandit 어댑터 로드 실패
    set VERIFY_OK=0
)

python -c "from sast_external.semgrep_adapter import SemgrepAdapter; print('  [OK] Semgrep 어댑터')" 2>nul
if %errorlevel% NEQ 0 (
    echo   [FAIL] Semgrep 어댑터 로드 실패
    set VERIFY_OK=0
)

python -c "from tools.tool_registry import ToolRegistry; r=ToolRegistry(); s=r.summary(); print(f'  [OK] 도구 레지스트리: {s[\"available\"]}개 도구 감지')" 2>nul
if %errorlevel% NEQ 0 (
    echo   [FAIL] 도구 레지스트리 로드 실패
    set VERIFY_OK=0
)

python -c "from logging_system import NexTSASTLogger; print('  [OK] 로깅 시스템')" 2>nul
if %errorlevel% NEQ 0 (
    echo   [FAIL] 로깅 시스템 로드 실패
    set VERIFY_OK=0
)

echo.
if "!VERIFY_OK!"=="1" (
    echo  ✅ 설치 성공! NextSAST v6.0이 준비되었습니다.
) else (
    echo  ⚠  일부 구성 요소 설치 실패. 기본 기능은 동작합니다.
)

:: ── 사용 안내 ────────────────────────────────────────────────────────────────
echo.
echo  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo  사용 방법:
echo.
echo  1. 가상환경 활성화 (매번 실행 전 필요)
echo     .venv\Scripts\activate.bat
echo.
echo  2. 코드 SAST 스캔
echo     python main.py scan ./your_code
echo.
echo  3. 도구 현황 확인
echo     python -c "from tools.tool_registry import ToolRegistry; print(ToolRegistry().install_guide())"
echo.
echo  4. API 서버 시작
echo     python main.py api
echo.
echo  5. 전체 테스트
echo     python -m pytest tests/ -q
echo.
echo  6. 글로벌 위협 인텔리전스 수집
echo     python scripts\launchers\nextsast_collect.bat
echo  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo.
echo  빠른 실행: nextsast_run.bat
echo.
pause
