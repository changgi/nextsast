@echo off
chcp 65001 >nul 2>&1
setlocal enabledelayedexpansion

REM ============================================================================
REM  NextSAST v6.0 Windows 설치 스크립트
REM  국가기록원 기록관리교육센터
REM
REM  실행 방법: 관리자 권한으로 실행
REM    1. 우클릭 → "관리자 권한으로 실행"
REM    2. 또는 PowerShell에서: .\install_windows.bat
REM ============================================================================

title NextSAST v6.0 Windows 설치

echo.
echo  ╔══════════════════════════════════════════════════════════╗
echo  ║         NextSAST v6.0  Windows 설치 프로그램            ║
echo  ║         국가기록원 기록관리교육센터                       ║
echo  ╚══════════════════════════════════════════════════════════╝
echo.
echo  [정보] 설치 시작: %DATE% %TIME%
echo.

REM ── 작업 디렉토리 설정 ─────────────────────────────────────────────────────
cd /d "%~dp0..\.."
set NEXTSAST_HOME=%CD%
echo  [정보] 설치 경로: %NEXTSAST_HOME%

REM ── 로그 파일 초기화 ───────────────────────────────────────────────────────
if not exist "%NEXTSAST_HOME%\logs" mkdir "%NEXTSAST_HOME%\logs"
set LOG_FILE=%NEXTSAST_HOME%\logs\install_%DATE:~0,4%%DATE:~5,2%%DATE:~8,2%_%TIME:~0,2%%TIME:~3,2%_windows.log
set LOG_FILE=%LOG_FILE: =0%

echo [%DATE% %TIME%] NextSAST v6.0 Windows 설치 시작 > "%LOG_FILE%"
echo [%DATE% %TIME%] 설치 경로: %NEXTSAST_HOME% >> "%LOG_FILE%"

REM ── Python 확인 ────────────────────────────────────────────────────────────
echo  [단계 1/8] Python 버전 확인...
python --version >nul 2>&1
if errorlevel 1 (
    echo  [오류] Python이 설치되지 않았습니다.
    echo  [안내] https://www.python.org/downloads/ 에서 Python 3.10 이상 설치 후 재시도
    echo [오류] Python 미설치 >> "%LOG_FILE%"
    goto :error
)
for /f "tokens=2" %%v in ('python --version 2^>^&1') do set PY_VER=%%v
echo  [확인] Python %PY_VER% 설치됨
echo [확인] Python %PY_VER% >> "%LOG_FILE%"

REM Python 3.10 이상 확인
for /f "tokens=1,2 delims=." %%a in ("%PY_VER%") do (
    if %%a LSS 3 (
        echo  [오류] Python 3.10 이상이 필요합니다. 현재: %PY_VER%
        goto :error
    )
    if %%a EQU 3 if %%b LSS 10 (
        echo  [경고] Python 3.10 이상 권장. 현재: %PY_VER%
    )
)

REM ── pip 업그레이드 ──────────────────────────────────────────────────────────
echo  [단계 2/8] pip 업그레이드...
python -m pip install --upgrade pip --quiet 2>>"%LOG_FILE%"
if errorlevel 1 (
    echo  [경고] pip 업그레이드 실패 (계속 진행)
    echo [경고] pip 업그레이드 실패 >> "%LOG_FILE%"
) else (
    echo  [완료] pip 업그레이드 성공
)

REM ── 가상환경 생성 ──────────────────────────────────────────────────────────
echo  [단계 3/8] Python 가상환경 생성...
if not exist "%NEXTSAST_HOME%\.venv" (
    python -m venv "%NEXTSAST_HOME%\.venv" 2>>"%LOG_FILE%"
    if errorlevel 1 (
        echo  [경고] 가상환경 생성 실패 - 시스템 Python 사용
        echo [경고] 가상환경 생성 실패 >> "%LOG_FILE%"
        set PYTHON_CMD=python
        set PIP_CMD=pip
    ) else (
        echo  [완료] 가상환경 생성: %NEXTSAST_HOME%\.venv
        set PYTHON_CMD=%NEXTSAST_HOME%\.venv\Scripts\python.exe
        set PIP_CMD=%NEXTSAST_HOME%\.venv\Scripts\pip.exe
    )
) else (
    echo  [정보] 기존 가상환경 사용: %NEXTSAST_HOME%\.venv
    set PYTHON_CMD=%NEXTSAST_HOME%\.venv\Scripts\python.exe
    set PIP_CMD=%NEXTSAST_HOME%\.venv\Scripts\pip.exe
)

REM ── 핵심 패키지 설치 ───────────────────────────────────────────────────────
echo  [단계 4/8] 핵심 Python 패키지 설치...
echo  [정보] bandit, semgrep, safety 설치 중... (시간이 걸릴 수 있습니다)

"%PIP_CMD%" install bandit semgrep safety --quiet 2>>"%LOG_FILE%"
if errorlevel 1 (
    echo  [경고] 일부 SAST 도구 설치 실패. 로그 확인: %LOG_FILE%
) else (
    echo  [완료] SAST 도구 설치 성공 (bandit, semgrep, safety)
    echo [완료] SAST 도구 설치 성공 >> "%LOG_FILE%"
)

REM ── requirements.txt 설치 ──────────────────────────────────────────────────
echo  [단계 5/8] requirements.txt 패키지 설치...
if exist "%NEXTSAST_HOME%\requirements.txt" (
    "%PIP_CMD%" install -r "%NEXTSAST_HOME%\requirements.txt" --quiet 2>>"%LOG_FILE%"
    if errorlevel 1 (
        echo  [경고] 일부 패키지 설치 실패. 로그 확인: %LOG_FILE%
    ) else (
        echo  [완료] 모든 패키지 설치 성공
    )
) else (
    echo  [경고] requirements.txt 없음 - 건너뜀
)

REM ── Chocolatey 확인 (선택 도구 설치용) ──────────────────────────────────────
echo  [단계 6/8] 선택적 보안 도구 설치 확인...
choco --version >nul 2>&1
if errorlevel 1 (
    echo  [정보] Chocolatey 미설치 - 보안 도구 자동 설치 건너뜀
    echo  [안내] Nmap, Wireshark 등 설치: https://chocolatey.org/install
) else (
    echo  [정보] Chocolatey 감지 - 보안 도구 설치 시도...
    choco install nmap --yes --quiet 2>>"%LOG_FILE%" && echo  [완료] Nmap 설치
    choco install nikto --yes --quiet 2>>"%LOG_FILE%" && echo  [완료] Nikto 설치
)

REM ── Nmap 직접 다운로드 확인 ────────────────────────────────────────────────
nmap --version >nul 2>&1
if errorlevel 1 (
    echo  [안내] Nmap 설치 필요: https://nmap.org/download.html#windows
    echo  [안내] 설치 후 PATH 환경변수에 추가하세요.
    echo [안내] Nmap 미설치 >> "%LOG_FILE%"
) else (
    for /f "tokens=3" %%v in ('nmap --version 2^>^&1 ^| findstr "Nmap"') do set NMAP_VER=%%v
    echo  [확인] Nmap !NMAP_VER! 설치됨
)

REM ── 환경 설정 파일 생성 ────────────────────────────────────────────────────
echo  [단계 7/8] 환경 설정 파일 생성...
if not exist "%NEXTSAST_HOME%\.env" (
    (
        echo # NextSAST v6.0 환경 설정
        echo # NVD API 키 (https://nvd.nist.gov/developers/request-an-api-key)
        echo NVD_API_KEY=
        echo.
        echo # KISA API 키 (선택)
        echo KISA_API_KEY=
        echo.
        echo # Snyk 토큰 (선택, https://snyk.io)
        echo SNYK_TOKEN=
        echo.
        echo # ZAP API 키 (선택)
        echo ZAP_API_KEY=
        echo.
        echo # 로그 디렉토리
        echo NEXTSAST_LOG_DIR=./logs
        echo.
        echo # 기본 타임아웃 (초)
        echo NEXTSAST_TIMEOUT=300
        echo.
        echo # 스캔 결과 저장 경로
        echo NEXTSAST_OUTPUT_DIR=./output
    ) > "%NEXTSAST_HOME%\.env"
    echo  [완료] .env 파일 생성 (API 키를 직접 입력하세요)
    echo [완료] .env 생성 >> "%LOG_FILE%"
) else (
    echo  [정보] 기존 .env 파일 유지
)

REM ── 결과 디렉토리 생성 ─────────────────────────────────────────────────────
if not exist "%NEXTSAST_HOME%\output" mkdir "%NEXTSAST_HOME%\output"
if not exist "%NEXTSAST_HOME%\logs" mkdir "%NEXTSAST_HOME%\logs"
if not exist "%NEXTSAST_HOME%\data" mkdir "%NEXTSAST_HOME%\data"

REM ── 설치 검증 ──────────────────────────────────────────────────────────────
echo  [단계 8/8] 설치 검증...
echo.

set PASS=0
set FAIL=0

"%PYTHON_CMD%" -c "import bandit; print('[확인] bandit OK')" 2>nul && (set /a PASS+=1) || (echo  [실패] bandit && set /a FAIL+=1)
"%PYTHON_CMD%" -c "import semgrep; print('[확인] semgrep OK')" 2>nul && (set /a PASS+=1) || (echo  [실패] semgrep && set /a FAIL+=1)
"%PYTHON_CMD%" -c "import safety; print('[확인] safety OK')" 2>nul && (set /a PASS+=1) || (echo  [실패] safety && set /a FAIL+=1)
"%PYTHON_CMD%" -c "import fastapi; print('[확인] fastapi OK')" 2>nul && (set /a PASS+=1) || (echo  [실패] fastapi && set /a FAIL+=1)
"%PYTHON_CMD%" -c "import requests; print('[확인] requests OK')" 2>nul && (set /a PASS+=1) || (echo  [실패] requests && set /a FAIL+=1)

echo.
echo  ┌─────────────────────────────────────┐
echo  │ 설치 결과:  통과 !PASS!개  실패 !FAIL!개    │
if !FAIL! EQU 0 (
echo  │ 상태: ✅ 설치 완료                  │
) else (
echo  │ 상태: ⚠️  일부 패키지 설치 필요      │
)
echo  └─────────────────────────────────────┘
echo.

REM ── 실행 배치파일 생성 (nextsast.bat) ──────────────────────────────────────
(
    echo @echo off
    echo chcp 65001 ^>nul 2^>^&1
    echo cd /d "%NEXTSAST_HOME%"
    echo "%PYTHON_CMD%" main.py %%*
) > "%NEXTSAST_HOME%\nextsast.bat"
echo  [완료] nextsast.bat 실행 파일 생성

echo.
echo  ══════════════════════════════════════════════════════
echo  설치 완료! 사용 방법:
echo.
echo    nextsast scan .\src                  코드 SAST 스캔
echo    nextsast sca  .\                     의존성 SCA 스캔
echo    nextsast api  --port 8080             REST API 서버
echo    nextsast cve-sync                     CVE DB 동기화
echo.
echo  로그 파일: %LOG_FILE%
echo  ══════════════════════════════════════════════════════
echo.
echo [%DATE% %TIME%] 설치 완료. PASS=%PASS% FAIL=%FAIL% >> "%LOG_FILE%"

pause
exit /b 0

:error
echo.
echo  [오류] 설치 실패. 로그 확인: %LOG_FILE%
echo [%DATE% %TIME%] 설치 실패 >> "%LOG_FILE%"
pause
exit /b 1
