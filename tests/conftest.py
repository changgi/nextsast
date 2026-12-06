"""
tests/conftest.py — NextSAST v7.1 pytest 공통 설정 및 픽스처
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
모든 테스트 모듈이 공유하는 fixture, 마커, 헬퍼 함수를 정의합니다.
"""
import sys
import os
import tempfile
import shutil
from pathlib import Path

import pytest

# 프로젝트 루트를 sys.path에 추가 (각 test_*.py에서 중복 선언 불필요)
ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))


# ── 마커 등록 ─────────────────────────────────────────────────────────────────

def pytest_configure(config):
    config.addinivalue_line("markers", "slow: 실행 시간이 긴 테스트")
    config.addinivalue_line("markers", "integration: 외부 서비스 연동 테스트")
    config.addinivalue_line("markers", "network: 네트워크 필요 테스트")
    config.addinivalue_line("markers", "api: FastAPI TestClient 필요 테스트")


# ── 임시 프로젝트 fixture ─────────────────────────────────────────────────────

@pytest.fixture
def tmp_py_project(tmp_path: Path):
    """
    Python 취약 코드가 포함된 임시 프로젝트 디렉토리.
    tests/test_rules.py 등에서 재사용.
    """
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text(
        "import subprocess\n"
        "import pickle\n"
        "SECRET = 'hardcoded_secret_key_12345'\n\n"
        "def run_cmd(cmd):\n"
        "    subprocess.call(cmd, shell=True)\n\n"
        "def load(data):\n"
        "    return pickle.loads(data)\n\n"
        "def query(uid):\n"
        '    db.execute("SELECT * FROM users WHERE id=" + uid)\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "utils.py").write_text(
        "def safe_add(a: int, b: int) -> int:\n"
        "    return a + b\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text(
        "flask==3.0.0\nrequests==2.31.0\n",
        encoding="utf-8",
    )
    return tmp_path


@pytest.fixture
def tmp_ai_project(tmp_path: Path):
    """AI/ML 라이브러리가 포함된 임시 프로젝트."""
    (tmp_path / "requirements.txt").write_text(
        "openai==1.14.0\n"
        "langchain==0.1.0\n"
        "torch==2.2.0\n"
        "chromadb==0.4.22\n"
        "crewai==0.1.0\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "from langchain.chat_models import ChatOpenAI\n"
        "import autogen\n"
        "client = openai.OpenAI()\n"
        "result = client.chat.completions.create(model='gpt-4', messages=[])\n",
        encoding="utf-8",
    )
    return tmp_path


@pytest.fixture
def tmp_iac_project(tmp_path: Path):
    """취약한 IaC 파일이 포함된 임시 프로젝트."""
    # Dockerfile
    (tmp_path / "Dockerfile").write_text(
        "FROM python:latest\n"
        "USER root\n"
        "ENV PASSWORD=supersecret123\n"
        "EXPOSE 22\n"
        "COPY . .\n"
        'CMD ["python", "app.py"]\n',
        encoding="utf-8",
    )
    # K8s YAML
    (tmp_path / "deploy.yaml").write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      hostNetwork: true\n"
        "      containers:\n"
        "      - name: app\n"
        "        securityContext:\n"
        "          privileged: true\n"
        "          runAsUser: 0\n"
        "        resources: {}\n",
        encoding="utf-8",
    )
    # Terraform
    (tmp_path / "main.tf").write_text(
        'resource "aws_s3_bucket" "data" {\n'
        '  acl = "public-read-write"\n'
        "}\n"
        'resource "aws_security_group_rule" "all" {\n'
        '  cidr_blocks = ["0.0.0.0/0"]\n'
        "}\n",
        encoding="utf-8",
    )
    return tmp_path


@pytest.fixture
def tmp_unreliable_project(tmp_path: Path):
    """신뢰성 안티패턴이 포함된 임시 프로젝트."""
    (tmp_path / "service.py").write_text(
        "import requests, time, psycopg2\n\n"
        "def fetch(url):\n"
        "    return requests.get(url).json()\n\n"
        "def process():\n"
        "    try:\n"
        "        risky()\n"
        "    except Exception:\n"
        "        pass\n\n"
        "async def handler():\n"
        "    time.sleep(5)\n"
        "    return 'ok'\n\n"
        "while True:\n"
        "    try:\n"
        "        connect()\n"
        "    except Exception:\n"
        "        continue\n\n"
        "def query(sql):\n"
        "    conn = psycopg2.connect(dsn)\n"
        "    return conn.execute(sql)\n",
        encoding="utf-8",
    )
    return tmp_path


# ── 코드 스캔 헬퍼 ────────────────────────────────────────────────────────────

@pytest.fixture
def scan_python():
    """Python 코드 문자열을 HybridRunner로 스캔하는 헬퍼 함수를 반환."""
    from scanner.hybrid_runner import HybridRunner
    runner = HybridRunner()

    def _scan(code: str, filename: str = "test.py"):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / filename
            f.write_text(code, encoding="utf-8")
            findings, _ = runner.scan_files([str(f)])
        return findings

    return _scan


@pytest.fixture
def iac_scanner():
    """IaCScanner 인스턴스를 반환."""
    from iac_rules.iac_scanner import IaCScanner
    return IaCScanner()


@pytest.fixture
def reliability_engine():
    """ReliabilityEngine 인스턴스를 반환."""
    from reliability.reliability_engine import ReliabilityEngine
    return ReliabilityEngine()


@pytest.fixture
def aibom_gen():
    """AIBOMGenerator 인스턴스 (승인 목록: openai, torch)를 반환."""
    from aibom.aibom_generator import AIBOMGenerator
    return AIBOMGenerator(approved_list=["openai", "torch", "scikit-learn"])


# ── 환경변수 fixture ──────────────────────────────────────────────────────────

@pytest.fixture(autouse=False)
def set_api_key():
    """테스트용 API 키를 환경변수에 설정."""
    old = os.environ.get("NEXTSAST_API_KEY")
    os.environ["NEXTSAST_API_KEY"] = "test-nextsast-key-2025"
    yield "test-nextsast-key-2025"
    if old is None:
        os.environ.pop("NEXTSAST_API_KEY", None)
    else:
        os.environ["NEXTSAST_API_KEY"] = old


# ── 공통 assertion 헬퍼 ───────────────────────────────────────────────────────

def assert_finding_valid(finding: dict):
    """finding 딕셔너리가 필수 필드를 가지는지 검증."""
    required = ("rule_id", "severity", "filepath", "line")
    for key in required:
        assert key in finding, f"finding에 '{key}' 없음: {finding.keys()}"
    valid_sevs = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
    assert finding["severity"] in valid_sevs, \
        f"비정상 severity: {finding['severity']}"
    assert isinstance(finding["line"], int) and finding["line"] > 0, \
        f"비정상 line: {finding['line']}"


def assert_iac_finding_valid(finding):
    """IaCFinding이 필수 필드를 가지는지 검증."""
    assert finding.rule_id,     "rule_id 없음"
    assert finding.severity,    "severity 없음"
    assert finding.filepath,    "filepath 없음"
    assert finding.line_no > 0, "line_no 비정상"
    assert finding.iac_type,    "iac_type 없음"
    assert finding.fix_guide,   "fix_guide 없음"
