#!/usr/bin/env python3
"""
scripts/migrate_db.py
NextSAST v7.1.0 — DB 마이그레이션 스크립트

v7.0 → v7.1 마이그레이션:
  - Historical DB 신규 생성 (CWE/OWASP/ISMS-P 시드)
  - Zero-Day Intel DB 신규
  - Supply Chain DB 신규
  - Forensic DB 스키마 업데이트
"""
import sys, os, sqlite3, shutil
from datetime import datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

C_OK = "\033[92m✅\033[0m"; C_FAIL = "\033[91m❌\033[0m"
C_B  = "\033[1m";           C_C    = "\033[96m"
C_N  = "\033[0m"

now = datetime.now().strftime("%Y-%m-%d %H:%M")

print(f"\n{C_B}{C_C}NextSAST v7.1.0 — DB 마이그레이션{C_N}")
print(f"시작: {now}\n")

data_dir = "forensic_data"
os.makedirs(data_dir, exist_ok=True)

migrations = []

def migrate(name, fn):
    try:
        fn()
        migrations.append((name, True))
        print(f"  {C_OK} {name}")
    except Exception as e:
        migrations.append((name, False))
        print(f"  {C_FAIL} {name}: {str(e)[:50]}")

# 1. Historical DB 초기화 (CWE/OWASP/ISMS-P 225개 레코드)
def init_historical():
    from cve_pipeline.historical_db import HistoricalDatabase
    db = HistoricalDatabase(db_path=f"{data_dir}/historical.db")
    s  = db.stats()
    # `assert` 는 `python -O` 에서 사라진다 — 마이그레이션 사전조건은 명시적으로 검사한다.
    if s['total_cwe_records'] < 200:
        raise RuntimeError(f"CWE 레코드 부족: {s['total_cwe_records']}건")
    return s

migrate("Historical DB 초기화 (CWE/OWASP/ISMS-P)", init_historical)

# 2. Zero-Day DB
def init_zeroday():
    from scanner.zeroday_intel import ZeroDayIntelligence
    ZeroDayIntelligence(db_path=f"{data_dir}/zeroday.db")

migrate("Zero-Day Intel DB 초기화", init_zeroday)

# 3. Supply Chain DB
def init_supply_chain():
    from scanner.supply_chain_analyzer import SupplyChainAnalyzer
    SupplyChainAnalyzer(db_path=f"{data_dir}/supply_chain.db")

migrate("Supply Chain DB 초기화", init_supply_chain)

# 4. Continuous Updater DB
def init_updater():
    from global_intel.collectors.continuous_updater import ContinuousUpdater
    ContinuousUpdater(db_path=f"{data_dir}/updater.db")

migrate("Continuous Updater DB 초기화", init_updater)

# 5. Forensic DB 스키마 확인
def check_forensic():
    db_path = f"{data_dir}/forensic.db"
    conn    = sqlite3.connect(db_path)
    # 기본 테이블 생성
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS migration_log (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            version TEXT,
            applied_at TEXT
        );
    """)
    conn.execute("INSERT INTO migration_log (version, applied_at) VALUES (?, ?)",
                 ("7.1.0", now))
    conn.commit()
    conn.close()

migrate("Forensic DB 스키마 확인", check_forensic)

# 6. VERSION 파일 확인
def check_version():
    v = open("VERSION").read().strip()
    if v not in ("7.1.0", "7.2.0", "7.3.0"):
        raise RuntimeError(f"버전 불일치: {v}")

migrate("VERSION 파일 확인 (7.3.0)", check_version)

# 7. 필수 디렉토리
def ensure_dirs():
    for d in ["forensic_data", "output", "logs", "output/sarif", "output/vex"]:
        os.makedirs(d, exist_ok=True)

migrate("필수 디렉토리 생성", ensure_dirs)

# 결과
ok = sum(1 for _,s in migrations if s)
print(f"\n{C_B}마이그레이션 완료: {ok}/{len(migrations)}{C_N}")
print(f"DB 위치: {os.path.abspath(data_dir)}/\n")
