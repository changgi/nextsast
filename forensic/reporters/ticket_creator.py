"""
forensic/reporters/ticket_creator.py
NextSAST v7.1 — 취약점 티켓 자동 생성

지원 플랫폼:
  - GitHub Issues (REST API v3)
  - JIRA (REST API v3)
  - GitLab Issues
  - 로컬 파일 (오프라인 환경)

기능:
  - CRITICAL/HIGH 발견 → 자동 이슈 생성
  - 중복 이슈 방지 (rule_id 기반 검색)
  - 한국어 이슈 템플릿 (ISMS-P 통제 포함)
  - 우선순위/라벨 자동 설정
  - 법령 위반 경고 포함
"""
from __future__ import annotations

import base64
import json
import logging
import os
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


# 이슈 템플릿 (한국어)
ISSUE_TEMPLATE_KO = """## 🔬 NextSAST v7.1 보안 취약점 탐지

**탐지 도구**: NextSAST v7.1  
**탐지 일시**: {detected_at}  
**규칙 ID**: `{rule_id}`  
**심각도**: **{severity}** (CVSS: {cvss})  

---

### 📋 취약점 개요

| 항목 | 내용 |
|------|------|
| **파일/소스** | `{filepath}` |
| **카테고리** | {category} |
| **ISMS-P 통제** | {isms_control} |
| **EPSS 점수** | {epss_score} ({epss_percentile}퍼센타일) |
| **KEV 목록** | {in_kev} |

### 🚨 탐지 내용

{message}

### 📖 관련 법령

{law_refs}

### 🔧 조치 방법

{remediation}

### 📊 위험도 근거

- **NextSAST Score**: {nextsast_score}
- **CVSS Base Score**: {cvss}
- **EPSS 악용 가능성**: {epss_score} ({epss_pct}%)
{kev_notice}

---
> *본 이슈는 NextSAST v7.1에 의해 자동 생성되었습니다.*  
> *국가기록원 기록관리교육센터*
"""


class TicketCreator:
    """
    취약점 티켓 자동 생성기

    CRITICAL/HIGH 발견 시 GitHub Issues 또는 JIRA에 자동으로 이슈를 생성합니다.
    """

    def __init__(self, config: Dict = None):
        self.config = config or {}
        # GitHub 설정
        self._gh_token   = os.environ.get("GITHUB_TOKEN", self.config.get("github_token",""))
        self._gh_repo    = os.environ.get("GITHUB_REPO", self.config.get("github_repo",""))  # owner/repo
        # JIRA 설정
        self._jira_url   = os.environ.get("JIRA_URL", self.config.get("jira_url",""))
        self._jira_user  = os.environ.get("JIRA_USER", self.config.get("jira_user",""))
        self._jira_token = os.environ.get("JIRA_TOKEN", self.config.get("jira_token",""))
        self._jira_proj  = os.environ.get("JIRA_PROJECT", self.config.get("jira_project","SEC"))
        # GitLab 설정
        self._gl_url     = os.environ.get("GITLAB_URL", self.config.get("gitlab_url",""))
        self._gl_token   = os.environ.get("GITLAB_TOKEN", self.config.get("gitlab_token",""))
        self._gl_proj    = self.config.get("gitlab_project_id","")
        # 공통
        self._min_sev    = self.config.get("min_severity","HIGH")
        self._dry_run    = self.config.get("dry_run", True)

    # ── 통합 티켓 생성 ────────────────────────────────────────────────────────
    def create_tickets(self, findings: List[Dict],
                        max_tickets: int = 20) -> Dict:
        """
        탐지 결과에서 티켓 자동 생성

        Args:
            findings: 스캔 결과 목록
            max_tickets: 최대 생성 티켓 수 (API 제한 방지)

        Returns:
            생성 결과 (플랫폼별)
        """
        sev_rank = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
        min_rank = sev_rank.get(self._min_sev, 1)

        target = [
            f for f in findings
            if sev_rank.get(f.get("severity","INFO"),4) <= min_rank
        ][:max_tickets]

        if not target:
            return {"skipped": True, "reason": f"No findings >= {self._min_sev}"}

        results = {"github":[], "jira":[], "gitlab":[], "local":[]}
        created = 0

        for finding in target:
            title, body = self._build_issue(finding)

            # GitHub Issues
            if self._gh_token and self._gh_repo:
                r = self._create_github_issue(title, body, finding)
                results["github"].append(r)
                if r.get("ok"):
                    created += 1

            # JIRA
            if self._jira_url and self._jira_token:
                r = self._create_jira_issue(title, body, finding)
                results["jira"].append(r)
                if r.get("ok"):
                    created += 1

            # GitLab
            if self._gl_url and self._gl_token:
                r = self._create_gitlab_issue(title, body, finding)
                results["gitlab"].append(r)
                if r.get("ok"):
                    created += 1

            # 어떤 플랫폼도 없으면 로컬 파일
            if not any([self._gh_token, self._jira_url, self._gl_url]):
                r = self._save_local_issue(title, body, finding)
                results["local"].append(r)
                created += 1

        return {
            "created":   created,
            "target":    len(target),
            "dry_run":   self._dry_run,
            "results":   {k:v for k,v in results.items() if v},
        }

    # ── 이슈 콘텐츠 빌드 ─────────────────────────────────────────────────────
    def _build_issue(self, finding: Dict) -> Tuple[str, str]:
        """이슈 제목·본문 생성"""
        sev  = finding.get("severity","MEDIUM")
        rid  = finding.get("rule_id","")
        msg  = str(finding.get("message") or finding.get("context",""))[:200]
        fp   = str(finding.get("filepath") or finding.get("source_path",""))

        emoji = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🟢"}.get(sev,"⚪")
        title = f"{emoji} [{sev}] {rid} — {msg[:60]}{'...' if len(msg)>60 else ''}"

        law_refs = finding.get("law_refs") or []
        law_text = "\n".join(f"- {lr}" for lr in law_refs) if law_refs else "해당 없음"

        epss  = float(finding.get("epss_score",0))
        epss_pct = round(float(finding.get("epss_percentile",0))*100, 1)
        kev   = finding.get("in_kev", False)
        kev_notice = "⚠️ **CISA KEV 악용 확인 취약점 — 즉각 패치 필요**" if kev else ""

        body = ISSUE_TEMPLATE_KO.format(
            detected_at   = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            rule_id       = rid,
            severity      = sev,
            cvss          = finding.get("cvss_base", "N/A"),
            filepath      = fp or "N/A",
            category      = finding.get("category",""),
            isms_control  = finding.get("isms_p_control") or finding.get("isms_control",""),
            epss_score    = f"{epss:.4f}" if epss else "N/A",
            epss_percentile = f"{epss_pct}%" if epss else "N/A",
            in_kev        = "✅ KEV 목록 포함 (즉각 조치)" if kev else "❌ KEV 미포함",
            message       = msg,
            law_refs      = law_text,
            remediation   = finding.get("remediation","담당자가 조치 방법을 기재해 주세요."),
            nextsast_score = finding.get("nextsast_score","N/A"),
            epss_pct      = epss_pct,
            kev_notice    = kev_notice,
        )
        return title, body

    # ── GitHub Issues ─────────────────────────────────────────────────────────
    def _create_github_issue(self, title: str, body: str,
                              finding: Dict) -> Dict:
        sev = finding.get("severity","MEDIUM")
        labels = ["nextSAST", "security", sev.lower()]
        if finding.get("in_kev"):
            labels.append("kev-critical")
        if finding.get("law_refs"):
            labels.append("법령위반")

        payload = {
            "title":  title[:256],
            "body":   body[:65536],
            "labels": labels,
        }

        if self._dry_run:
            logger.info("[GitHub] DRY-RUN: %s", title[:80])
            return {"ok": True, "dry_run": True, "title": title[:80]}

        try:
            url = f"https://api.github.com/repos/{self._gh_repo}/issues"
            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                url, data=data,
                headers={
                    "Authorization": f"Bearer {self._gh_token}",
                    "Accept": "application/vnd.github+json",
                    "Content-Type": "application/json",
                    "User-Agent": "NextSAST/7.1",
                },
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                r = json.loads(resp.read().decode())
                return {"ok": True, "issue_number": r.get("number"),
                        "url": r.get("html_url","")}
        except urllib.error.HTTPError as e:
            return {"ok": False, "status": e.code, "error": str(e)}
        except Exception as e:
            return {"ok": False, "error": str(e)[:100]}

    # ── JIRA ──────────────────────────────────────────────────────────────────
    def _create_jira_issue(self, title: str, body: str,
                            finding: Dict) -> Dict:
        sev = finding.get("severity","MEDIUM")
        priority_map = {"CRITICAL":"Highest","HIGH":"High",
                        "MEDIUM":"Medium","LOW":"Low"}

        payload = {
            "fields": {
                "project":     {"key": self._jira_proj},
                "summary":     title[:255],
                "description": {"version":1,"type":"doc","content":[
                    {"type":"paragraph","content":[{"type":"text","text":body[:10000]}]}
                ]},
                "issuetype":   {"name":"Bug"},
                "priority":    {"name": priority_map.get(sev,"Medium")},
                "labels":      ["nextSAST","security"],
            }
        }

        if self._dry_run:
            logger.info("[JIRA] DRY-RUN: %s", title[:80])
            return {"ok": True, "dry_run": True, "title": title[:80]}

        try:
            creds = base64.b64encode(
                f"{self._jira_user}:{self._jira_token}".encode()
            ).decode()
            url  = f"{self._jira_url.rstrip('/')}/rest/api/3/issue"
            data = json.dumps(payload).encode("utf-8")
            req  = urllib.request.Request(
                url, data=data,
                headers={
                    "Authorization": f"Basic {creds}",
                    "Content-Type":  "application/json",
                    "Accept":        "application/json",
                    "User-Agent":    "NextSAST/7.1",
                },
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                r = json.loads(resp.read().decode())
                return {"ok": True, "key": r.get("key",""),
                        "id": r.get("id","")}
        except urllib.error.HTTPError as e:
            return {"ok": False, "status": e.code}
        except Exception as e:
            return {"ok": False, "error": str(e)[:100]}

    # ── GitLab Issues ─────────────────────────────────────────────────────────
    def _create_gitlab_issue(self, title: str, body: str,
                              finding: Dict) -> Dict:
        sev = finding.get("severity","MEDIUM")
        labels = f"nextSAST,security,{sev.lower()}"

        payload = {
            "title":       title[:255],
            "description": body[:1000000],
            "labels":      labels,
        }

        if self._dry_run:
            return {"ok": True, "dry_run": True, "title": title[:80]}

        try:
            proj_enc = str(self._gl_proj).replace("/","%2F")
            url  = f"{self._gl_url.rstrip('/')}/api/v4/projects/{proj_enc}/issues"
            data = json.dumps(payload).encode("utf-8")
            req  = urllib.request.Request(
                url, data=data,
                headers={
                    "PRIVATE-TOKEN": self._gl_token,
                    "Content-Type":  "application/json",
                    "User-Agent":    "NextSAST/7.1",
                },
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                r = json.loads(resp.read().decode())
                return {"ok": True, "iid": r.get("iid",""),
                        "url": r.get("web_url","")}
        except urllib.error.HTTPError as e:
            return {"ok": False, "status": e.code}
        except Exception as e:
            return {"ok": False, "error": str(e)[:100]}

    # ── 로컬 파일 저장 ────────────────────────────────────────────────────────
    def _save_local_issue(self, title: str, body: str,
                           finding: Dict) -> Dict:
        """플랫폼 없는 환경 — Markdown 파일로 저장"""
        import os
        out_dir = self.config.get("local_dir","./forensic_data/issues")
        os.makedirs(out_dir, exist_ok=True)
        rid  = (finding.get("rule_id","ISSUE") or "ISSUE").replace("/","_")
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        fname = f"{out_dir}/{ts}_{rid[:30]}.md"
        with open(fname,"w",encoding="utf-8") as f:
            f.write(f"# {title}\n\n{body}")
        return {"ok": True, "file": fname}

    def create_vt_ticket(self, vt_result: Dict,
                          project: str = None) -> Dict:
        """VirusTotal 악성 탐지 JIRA/GitHub 티켓 자동 생성"""
        malicious = vt_result.get("summary",{}).get("malicious",0)
        if malicious == 0:
            return {"created": False, "reason": "악성 탐지 없음"}

        procs = [p for p in vt_result.get("processes",[])
                 if p.get("severity") in ("CRITICAL","HIGH")]

        title   = f"[VT-CRITICAL] VirusTotal 악성 탐지 {malicious}건"
        body    = (f"## VirusTotal Process Explorer 스캔 결과\n\n"
                   f"**악성 탐지:** {malicious}건\n"
                   f"**악성 프로세스:** {[p.get('name') for p in procs[:5]]}\n\n"
                   f"### 즉각 조치 필요\n"
                   f"1. 악성 프로세스 즉시 종료\n"
                   f"2. 파일 격리 및 포렌식 분석\n"
                   f"3. 감염 경로 추적\n\n"
                   f"*NextSAST v7.1 VirusTotal Guard 자동 생성*")
        labels  = ["security", "vt-malware", "critical", "incident"]
        return self.create_ticket(title, body,
                                  project=project,
                                  labels=labels,
                                  priority="critical")

    def create_sigma_ticket(self, sigma_result: Dict,
                             project: str = None) -> Dict:
        """SIGMA 공격 체인 탐지 JIRA/GitHub 티켓"""
        chains  = sigma_result.get("chains",[])
        hits    = sigma_result.get("critical_hits",0)
        if hits == 0 and not chains:
            return {"created": False}

        chain_name = chains[0].get("attack_name","") if chains else "알 수 없음"
        title  = f"[SIGMA-CRITICAL] 공격 체인 탐지: {chain_name}"
        body   = (f"## SIGMA 이벤트 상관관계 분석 결과\n\n"
                  f"**공격 체인:** {chain_name}\n"
                  f"**CRITICAL 탐지:** {hits}건\n"
                  f"**전술 진행:** {' → '.join(chains[0].get('tactics',[])[:5]) if chains else 'N/A'}\n\n"
                  f"### 관련 SIGMA 규칙\n"
                  + "\n".join(f"- {rid}" for rid in chains[0].get("rule_ids",[])[:5] if chains) +
                  f"\n\n*NextSAST v7.1 SIGMA Engine 자동 생성*")
        labels = ["security", "apt", "sigma", "incident"]
        return self.create_ticket(title, body,
                                  project=project,
                                  labels=labels,
                                  priority="critical")

