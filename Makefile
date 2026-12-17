# NextSAST v7.1.0 Makefile
# Linux / macOS: make all
# Windows nmake: nmake /F Makefile all  (또는 make_all.bat 사용)

# Python 명령 자동 탐지
PYTHON := $(shell which python3 2>/dev/null || which python 2>/dev/null || echo python3)
PIP    := $(PYTHON) -m pip

.PHONY: all install serve test benchmark health scan pqc history update clean help

all: health scan pqc
	@echo ""
	@echo "✅ NextSAST v7.1.0 전체 분석 완료"

install:
	@echo "[INFO] 의존성 설치..."
	$(PIP) install -r requirements.txt -q
	@mkdir -p forensic_data output logs

serve:
	@echo "[INFO] API 서버 시작 → http://localhost:8080/docs"
	$(PYTHON) -m uvicorn api.api_server:app --host 0.0.0.0 --port 8080 --reload

test:
	@echo "[INFO] 전체 테스트 실행..."
	$(PYTHON) -m pytest tests/ -q --tb=short

e2e:
	@echo "[INFO] E2E 배포 관문 — 쇼케이스 HTTP · 샘플 스캔 왕복"
	$(PYTHON) scripts/e2e_gate.py --json reports/e2e.json

test-api:
	@echo "[INFO] API 실제 동작 테스트 (38개)..."
	$(PYTHON) scripts/test_api_live.py

benchmark:
	@echo "[INFO] 성능 벤치마크..."
	$(PYTHON) scripts/benchmark.py

health:
	@echo "[INFO] 헬스체크 (35개 항목)..."
	$(PYTHON) scripts/health_check.py

scan:
	@echo "[INFO] Ultra Rules 스캔..."
	$(PYTHON) -c "\
import sys; sys.path.insert(0,'.'); \
from scanner.multilang_scanner import MultiLangScanner; \
r = MultiLangScanner().scan_directory('.', max_files=100); \
print(f'스캔: {r[\"scanned_files\"]}파일, 발견: {r[\"total\"]}건 (CRITICAL={r[\"by_severity\"][\"CRITICAL\"]})')"

pqc:
	@echo "[INFO] PQC 감사 (NIST FIPS 203/204/205)..."
	$(PYTHON) -c "\
import sys; sys.path.insert(0,'.'); \
from scanner.quantum_safe_auditor import QuantumSafeAuditor; \
r = QuantumSafeAuditor().scan_directory('.'); \
print(f'PQC: {r[\"total\"]}건 발견 (CRITICAL={r[\"critical\"]})')"

history:
	@echo "[INFO] 역사 DB 증분 업데이트..."
	$(PYTHON) -c "\
import sys; sys.path.insert(0,'.'); \
from cve_pipeline.historical_db import HistoricalDatabase; \
db = HistoricalDatabase(); \
r = db.full_incremental_update(); \
print(f'업데이트: {r}')"

update:
	@echo "[INFO] 전체 CVE/KEV/CWE 증분 수집..."
	$(PYTHON) -c "\
import sys; sys.path.insert(0,'.'); \
from global_intel.collectors.continuous_updater import ContinuousUpdater; \
u = ContinuousUpdater(); \
results = u.run_once(max_priority=2); \
print(f'수집 완료: {len(results)}개 우선순위')"

clean:
	@find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	@find . -name "*.pyc" -delete 2>/dev/null || true
	@find . -name "*.db" -path "*/forensic_data/*" -delete 2>/dev/null || true
	@echo "✅ 정리 완료"

help:
	@echo ""
	@echo "NextSAST v7.1.0 Makefile"
	@echo "========================"
	@echo "  make all       — 전체 분석 (health+scan+pqc)"
	@echo "  make install   — 의존성 설치"
	@echo "  make serve     — API 서버 기동 (:8080)"
	@echo "  make test      — pytest 전체 (520개)"
	@echo "  make test-api  — API 동작 테스트 (38개)"
	@echo "  make benchmark — 성능 벤치마크"
	@echo "  make health    — 헬스체크 (35항목)"
	@echo "  make scan      — Ultra Rules 스캔"
	@echo "  make pqc       — PQC 양자 취약 감사"
	@echo "  make history   — 역사 DB 증분 업데이트"
	@echo "  make update    — CVE/KEV 수집"
	@echo "  make clean     — 캐시 정리"
	@echo ""
