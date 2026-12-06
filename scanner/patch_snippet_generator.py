"""
scanner/patch_snippet_generator.py
NextSAST v7.1 — 자동 패치 코드 스니펫 생성기

취약점 발견 시 언어별 안전한 대체 코드를 자동 생성합니다.
AI 기반 코드 수정 제안으로 개발자 수정 속도를 높입니다.
"""
from __future__ import annotations
import re
from typing import Dict, List, Optional

# 취약점 패턴 → 안전 코드 변환 DB
PATCH_DB: Dict[str, Dict] = {

    # ── Python ──────────────────────────────────────────────────────────────
    "ULTRA-SQLI-001": {
        "lang": "python",
        "title": "SQL 인젝션 패치 — 파라미터화 쿼리 사용",
        "before": """# ❌ 취약 코드
query = "SELECT * FROM users WHERE id = " + user_id
cursor.execute(query)""",
        "after": """# ✅ 안전 코드 (파라미터화 쿼리)
query = "SELECT * FROM users WHERE id = %s"
cursor.execute(query, (user_id,))""",
        "orms": {
            "sqlalchemy": "User.query.filter_by(id=user_id).first()",
            "django":     "User.objects.get(id=user_id)",
            "peewee":     "User.get(User.id == user_id)",
        },
    },
    "ULTRA-CMD-001": {
        "lang": "python",
        "title": "Command Injection 패치 — subprocess 안전 사용",
        "before": """# ❌ 취약 코드
import os
os.system("ls " + user_input)""",
        "after": """# ✅ 안전 코드 (리스트 인자 + shell=False)
import subprocess, shlex
result = subprocess.run(
    ["ls", shlex.quote(user_input)],
    capture_output=True, text=True, shell=False, timeout=10
)""",
    },
    "ULTRA-PATH-001": {
        "lang": "python",
        "title": "경로 트래버셜 패치",
        "before": """# ❌ 취약 코드
path = os.path.join(base_dir, user_input)
open(path).read()""",
        "after": """# ✅ 안전 코드 (경로 정규화 + 범위 제한)
import os
base = os.path.realpath(base_dir)
path = os.path.realpath(os.path.join(base, user_input))
if not path.startswith(base + os.sep) and path != base:
    raise PermissionError("접근 거부: 허용 범위 초과")
open(path).read()""",
    },
    "ULTRA-XSS-001": {
        "lang": "python",
        "title": "XSS 패치 — HTML 이스케이프",
        "before": """# ❌ 취약 코드
return f"<div>{user_input}</div>" """,
        "after": """# ✅ 안전 코드 (HTML 이스케이프)
import html
return f"<div>{html.escape(user_input)}</div>" """,
    },
    "ULTRA-HARDCODE-001": {
        "lang": "python",
        "title": "하드코딩 비밀값 패치 — 환경변수 사용",
        "before": """# ❌ 취약 코드
API_KEY = "sk-abc123hardcodedkey"
DB_PASS = "mysecretpassword"  """,
        "after": """# ✅ 안전 코드 (환경변수 + python-dotenv)
import os
from dotenv import load_dotenv
load_dotenv()

API_KEY = os.environ["API_KEY"]      # 환경변수 필수
DB_PASS = os.getenv("DB_PASS", "")  # 기본값 빈 문자열

# .env 파일 (절대 git에 커밋 금지!)
# API_KEY=your_actual_key
# DB_PASS=your_actual_password""",
    },
    "ULTRA-DESERIAL-001": {
        "lang": "python",
        "title": "역직렬화 패치 — 안전한 JSON 사용",
        "before": """# ❌ 취약 코드
import pickle
data = pickle.loads(user_data)""",
        "after": """# ✅ 안전 코드 (JSON 사용)
import json
try:
    data = json.loads(user_data)
except json.JSONDecodeError:
    raise ValueError("유효하지 않은 JSON")
# pickle은 신뢰할 수 없는 입력에 절대 사용 금지""",
    },
    "ULTRA-PII-KR-001": {
        "lang": "python",
        "title": "주민등록번호 처리 패치 — 마스킹 적용",
        "before": """# ❌ 취약 코드
print(f"주민번호: {ssn}")
log.info("User SSN: %s", ssn)""",
        "after": """# ✅ 안전 코드 (마스킹 처리)
def mask_ssn(ssn: str) -> str:
    \"\"\"주민번호 마스킹: 900101-1****** \"\"\"
    import re
    if re.match(r'^\\d{6}-\\d{7}$', ssn):
        return ssn[:8] + "******"
    return "***-*******"

print(f"주민번호: {mask_ssn(ssn)}")
# 암호화 저장 시
from cryptography.fernet import Fernet
key = Fernet.generate_key()  # 키는 HSM/KMS에 보관
f   = Fernet(key)
encrypted_ssn = f.encrypt(ssn.encode())""",
    },

    # ── JavaScript / Node.js ─────────────────────────────────────────────────
    "ULTRA-SQLI-JS-001": {
        "lang": "javascript",
        "title": "Node.js SQL 인젝션 패치",
        "before": """// ❌ 취약 코드
const query = `SELECT * FROM users WHERE id = ${userId}`;
db.query(query);""",
        "after": """// ✅ 안전 코드 (파라미터화 쿼리)
const query = 'SELECT * FROM users WHERE id = ?';
db.query(query, [userId]);
// ORM 사용 시 (Sequelize)
// const user = await User.findByPk(userId);""",
    },
    "ULTRA-XSS-JS-001": {
        "lang": "javascript",
        "title": "XSS 패치 — textContent 사용",
        "before": """// ❌ 취약 코드
element.innerHTML = userInput;""",
        "after": """// ✅ 안전 코드
element.textContent = userInput;  // HTML 이스케이프 자동
// 또는 DOMPurify 사용
// import DOMPurify from 'dompurify';
// element.innerHTML = DOMPurify.sanitize(userInput);""",
    },

    # ── Java ─────────────────────────────────────────────────────────────────
    "ULTRA-SQLI-JAVA-001": {
        "lang": "java",
        "title": "Java SQL 인젝션 패치 — PreparedStatement",
        "before": """// ❌ 취약 코드
Statement stmt = conn.createStatement();
ResultSet rs = stmt.executeQuery(
    "SELECT * FROM users WHERE id = " + userId);""",
        "after": """// ✅ 안전 코드 (PreparedStatement)
String sql = "SELECT * FROM users WHERE id = ?";
PreparedStatement pstmt = conn.prepareStatement(sql);
pstmt.setString(1, userId);
ResultSet rs = pstmt.executeQuery();""",
    },

    # ── IaC (Terraform) ──────────────────────────────────────────────────────
    "ULTRA-AWS-001": {
        "lang": "terraform",
        "title": "AWS IAM 과도한 권한 패치",
        "before": """# ❌ 취약 코드 (모든 권한)
resource "aws_iam_policy" "bad" {
  policy = jsonencode({
    Statement = [{
      Action   = ["*"]
      Resource = "*"
      Effect   = "Allow"
    }]
  })
}""",
        "after": """# ✅ 안전 코드 (최소 권한)
resource "aws_iam_policy" "good" {
  policy = jsonencode({
    Statement = [{
      Action   = [
        "s3:GetObject",
        "s3:PutObject"
      ]
      Resource = "arn:aws:s3:::my-bucket/*"
      Effect   = "Allow"
    }]
  })
}""",
    },
}


class PatchSnippetGenerator:
    """취약점별 언어별 안전 코드 스니펫 생성"""

    def get_snippet(self, rule_id: str,
                     lang: str = None) -> Optional[Dict]:
        """규칙 ID → 패치 스니펫"""
        # 직접 매핑
        if rule_id in PATCH_DB:
            return PATCH_DB[rule_id]
        # 유사 매핑
        for key, val in PATCH_DB.items():
            if rule_id.upper().startswith(key.split("-")[0]+"-"+key.split("-")[1]):
                if not lang or val.get("lang","") == lang:
                    return val
        return None

    def get_for_findings(self, findings: List[Dict]) -> List[Dict]:
        """발견 목록 → 패치 스니펫 일괄 생성"""
        results = []
        for f in findings:
            rule_id  = f.get("rule_id","")
            lang     = self._detect_lang(f)
            snippet  = self.get_snippet(rule_id, lang)
            if snippet:
                results.append({
                    "rule_id":   rule_id,
                    "severity":  f.get("severity",""),
                    "filepath":  f.get("filepath",""),
                    "line":      f.get("line",0),
                    "snippet":   snippet,
                    "has_patch": True,
                })
        return results

    def generate_pr_body(self, findings: List[Dict]) -> str:
        """GitHub PR 본문 자동 생성"""
        patches = self.get_for_findings(findings)
        if not patches:
            return "## NextSAST v7.1 자동 패치 제안\n\n수동 분석이 필요합니다."

        body  = "## 🔧 NextSAST v7.1 자동 패치 제안\n\n"
        body += f"총 {len(patches)}개 취약점에 대한 패치 스니펫입니다.\n\n"
        for p in patches[:5]:
            s = p["snippet"]
            body += f"### `{p['rule_id']}` — {s.get('title','')}\n\n"
            if p.get("filepath"):
                body += f"📁 파일: `{p['filepath']}`"
                if p.get("line"):
                    body += f" (라인 {p['line']})"
                body += "\n\n"
            body += f"**Before:**\n```{s.get('lang','')}\n{s.get('before','')}\n```\n\n"
            body += f"**After:**\n```{s.get('lang','')}\n{s.get('after','')}\n```\n\n"
            body += "---\n\n"
        body += "*NextSAST v7.1 PatchSnippetGenerator 자동 생성*"
        return body

    def _detect_lang(self, finding: Dict) -> str:
        fp = finding.get("filepath","").lower()
        ext_map = {
            ".py":"python",".js":"javascript",".ts":"javascript",
            ".java":"java",".tf":"terraform",".go":"go",".rb":"ruby",
            ".php":"php",".cs":"csharp",
        }
        for ext, lang in ext_map.items():
            if fp.endswith(ext):
                return lang
        return finding.get("language","")

    def list_supported_rules(self) -> List[str]:
        return list(PATCH_DB.keys())

    def stats(self) -> Dict:
        by_lang = {}
        for v in PATCH_DB.values():
            lang = v.get("lang","other")
            by_lang[lang] = by_lang.get(lang,0) + 1
        return {
            "total_snippets": len(PATCH_DB),
            "by_language":    by_lang,
            "rules":          list(PATCH_DB.keys()),
        }
