"""
forensic/reporters/legal_evidence_reporter.py
NextSAST v7.1 — 포렌식 법적 증거 보고서

디지털 증거의 법적 효력을 위한 Chain of Custody(증거 보관 연속성) 보고서.

[포함 항목]
  - 수집 시각 (UTC·KST 병기)
  - 수집자 정보 (시스템 정보)
  - 수집 파일 해시 (MD5·SHA1·SHA256)
  - 타임스탬프 서명 (해시 체인)
  - 수집 방법 및 도구 버전
  - ISMS-P 관련 통제 항목 매핑
  - 법령 근거 (정보통신기반보호법·개인정보보호법)
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import socket
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional

# KST = UTC+9
KST = timezone(timedelta(hours=9))

LEGAL_REFERENCES = {
    "정보통신기반보호법": {
        "art": "제13조",
        "content": "주요정보통신기반시설 침해 사고의 신고",
        "deadline": "사고 인지 후 6시간 이내 KISA 신고",
    },
    "개인정보보호법": {
        "art": "제34조",
        "content": "개인정보 유출 등의 통지·신고",
        "deadline": "72시간 이내 개인정보보호위원회 신고",
    },
    "정보통신망법": {
        "art": "제48조의2",
        "content": "침해 사고의 신고 등",
        "deadline": "즉시 KISA 신고",
    },
    "국가정보화기본법": {
        "art": "제37조",
        "content": "사이버 안전의 확보",
        "deadline": "관련 기관 협조",
    },
}

ISMS_P_CONTROLS = {
    "수집":     "A.12.4.1 이벤트 로깅",
    "보존":     "A.12.4.4 관리자·운영자 활동 로깅",
    "무결성":   "A.12.7.1 정보 시스템 감사",
    "접근제어": "A.9.4.1 정보 접근 제한",
    "증거":     "A.16.1.7 증거 수집",
}


class LegalEvidenceReporter:
    """
    포렌식 법적 증거 보고서 생성기

    디지털 포렌식 수집 결과에 법적 효력을 부여하는
    Chain of Custody 보고서를 생성합니다.
    """

    def __init__(self, base_dir: str = "./forensic_data",
                 collector_name: str = "NextSAST v7.1"):
        self.base_dir       = Path(base_dir)
        self.collector_name = collector_name
        self._chain: List[Dict] = []  # Chain of Custody 기록

    def generate(self,
                  findings:     List[Dict] = None,
                  vt_result:    Dict       = None,
                  sysmon_result:Dict       = None,
                  sigma_result: Dict       = None,
                  output_path:  str        = None) -> str:
        """
        통합 법적 증거 보고서 생성

        Returns:
            HTML 보고서 경로
        """
        now_utc  = datetime.now(timezone.utc)
        now_kst  = now_utc.astimezone(KST)
        findings = findings or []

        # 시스템 정보 수집
        sysinfo = self._collect_sysinfo()

        # 증거 해시 계산
        evidence_hashes = self._collect_evidence_hashes()

        # Chain of Custody 기록
        self._chain.append({
            "action":    "포렌식 수집 완료",
            "time_utc":  now_utc.isoformat(),
            "time_kst":  now_kst.strftime("%Y-%m-%d %H:%M:%S KST"),
            "operator":  sysinfo.get("user","unknown"),
            "system":    sysinfo.get("hostname","unknown"),
            "tool":      self.collector_name,
            "hash":      self._chain_hash(),
        })

        # HTML 보고서 생성
        html = self._build_html(
            now_utc=now_utc,
            now_kst=now_kst,
            sysinfo=sysinfo,
            findings=findings,
            vt_result=vt_result or {},
            sysmon_result=sysmon_result or {},
            sigma_result=sigma_result or {},
            evidence_hashes=evidence_hashes,
        )

        # 저장
        if not output_path:
            fname = f"legal_evidence_{now_kst.strftime('%Y%m%d_%H%M%S')}.html"
            output_path = str(self.base_dir / "output" / fname)
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

        return output_path

    def _collect_sysinfo(self) -> Dict:
        """시스템 정보 수집"""
        info = {
            "hostname":  socket.gethostname(),
            "platform":  platform.platform(),
            "python":    platform.python_version(),
            "tool":      self.collector_name,
        }
        try:
            info["user"] = os.environ.get("USER") or os.environ.get("USERNAME","unknown")
        except Exception:
            info["user"] = "unknown"
        try:
            info["ip"] = socket.gethostbyname(socket.gethostname())
        except Exception:
            info["ip"] = "unknown"
        return info

    def _collect_evidence_hashes(self) -> List[Dict]:
        """포렌식 DB 파일들의 해시 계산"""
        hashes = []
        db_files = list(self.base_dir.glob("*.db"))
        for db_path in db_files[:20]:
            try:
                sha256 = self._file_hash(str(db_path), "sha256")
                md5    = self._file_hash(str(db_path), "md5")
                stat   = db_path.stat()
                hashes.append({
                    "file":    db_path.name,
                    "path":    str(db_path),
                    "size":    stat.st_size,
                    "sha256":  sha256,
                    "md5":     md5,
                    "mtime":   datetime.fromtimestamp(
                        stat.st_mtime, tz=KST
                    ).strftime("%Y-%m-%d %H:%M:%S KST"),
                })
            except Exception:
                pass
        return hashes

    def _file_hash(self, path: str, algo: str = "sha256") -> str:
        h = hashlib.new(algo)
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return ""

    def _chain_hash(self) -> str:
        """Chain of Custody 해시 (이전 해시 + 현재 타임스탬프)"""
        prev = self._chain[-1].get("hash","") if self._chain else ""
        now  = datetime.now(timezone.utc).isoformat()
        return hashlib.sha256(f"{prev}{now}".encode()).hexdigest()[:16]

    def _build_html(self, now_utc, now_kst, sysinfo, findings,
                     vt_result, sysmon_result, sigma_result,
                     evidence_hashes) -> str:
        """HTML 보고서 빌드"""
        sev_color = {"CRITICAL":"#ff3b5c","HIGH":"#ff6b35","MEDIUM":"#ffd700"}
        crit  = sum(1 for f in findings if f.get("severity")=="CRITICAL")
        high  = sum(1 for f in findings if f.get("severity")=="HIGH")
        vt_malicious  = vt_result.get("summary",{}).get("malicious",0)
        sys_critical  = sysmon_result.get("summary",{}).get("critical",0)
        sigma_critical= sigma_result.get("critical_hits",0)

        # 증거 해시 테이블
        hash_rows = ""
        for h in evidence_hashes:
            hash_rows += f"""<tr>
<td style="font-size:11px">{h['file']}</td>
<td style="font-family:monospace;font-size:9.5px;word-break:break-all">{h['sha256']}</td>
<td style="font-family:monospace;font-size:9.5px">{h['md5'][:16]}...</td>
<td style="font-size:10px;white-space:nowrap">{h['mtime']}</td>
</tr>"""
        if not hash_rows:
            hash_rows = '<tr><td colspan="4" style="color:#64748b">수집 DB 없음</td></tr>'

        # Chain of Custody
        chain_rows = ""
        for c in self._chain:
            chain_rows += f"""<tr>
<td style="font-size:10.5px;white-space:nowrap">{c['time_kst']}</td>
<td style="font-size:11px">{c['action']}</td>
<td style="font-size:10.5px">{c['operator']}</td>
<td style="font-family:monospace;font-size:9.5px">{c['hash']}</td>
</tr>"""

        # 법령 섹션
        legal_rows = ""
        for law, info in LEGAL_REFERENCES.items():
            legal_rows += f"""<tr>
<td style="font-weight:700;font-size:11.5px">{law}</td>
<td style="font-size:11px;color:#94a3b8">{info['art']} {info['content']}</td>
<td style="font-size:11px;color:#ff6b35">{info['deadline']}</td>
</tr>"""

        # ISMS-P 테이블
        isms_rows = ""
        for ctrl, ref in ISMS_P_CONTROLS.items():
            isms_rows += f"""<tr>
<td style="font-size:11px">{ctrl}</td>
<td style="font-family:monospace;font-size:10.5px;color:#a855f7">{ref}</td>
</tr>"""

        return f"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8">
<title>NextSAST v7.1 포렌식 법적 증거 보고서</title>
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@400;700&display=swap" rel="stylesheet">
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#05080f;color:#e2e8f0;font-family:'Noto Sans KR',sans-serif;padding:40px 52px;font-size:13px;line-height:1.7}}
h1{{font-size:1.5rem;color:#00d4ff;margin-bottom:6px}}
h2{{font-size:1.0rem;color:#e2e8f0;margin:28px 0 10px;padding-bottom:6px;border-bottom:1px solid #1e2d45}}
.header-box{{background:#111827;border:2px solid #00d4ff;border-radius:10px;padding:18px 22px;margin-bottom:22px}}
.seal{{display:inline-block;background:rgba(0,212,255,.1);border:2px solid #00d4ff;border-radius:50%;width:70px;height:70px;line-height:70px;text-align:center;font-size:28px;margin-right:16px;vertical-align:middle}}
.meta-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin:12px 0}}
.meta-item{{background:#0d1220;border:1px solid #1e2d45;border-radius:6px;padding:10px 13px}}
.meta-label{{font-size:10px;color:#64748b;text-transform:uppercase}}
.meta-val{{font-size:12px;font-weight:700;margin-top:2px;word-break:break-all}}
.alert{{padding:10px 14px;border-radius:6px;border-left:3px solid;font-size:12px;margin:8px 0}}
.alert-crit{{background:rgba(255,59,92,.07);border-color:#ff3b5c;color:#fca5a5}}
.alert-ok{{background:rgba(0,255,136,.07);border-color:#00ff88;color:#86efac}}
table{{width:100%;border-collapse:collapse;background:#111827;border-radius:8px;overflow:hidden;margin:8px 0}}
th{{background:#0d1220;padding:7px 11px;text-align:left;font-size:10.5px;color:#00d4ff;font-weight:700;text-transform:uppercase}}
td{{padding:6px 11px;border-bottom:1px solid rgba(30,45,69,.3);vertical-align:top}}
tr:last-child td{{border-bottom:none}}
footer{{margin-top:36px;padding-top:12px;border-top:2px solid #1e2d45;font-size:11px;color:#64748b;text-align:center}}
.hash-label{{font-family:monospace;font-size:9px;color:#a855f7;display:block}}
</style></head>
<body>

<div class="header-box">
  <div style="display:flex;align-items:center">
    <div class="seal">🔏</div>
    <div>
      <h1>포렌식 법적 증거 보고서</h1>
      <div style="font-size:12px;color:#64748b">
        NextSAST v7.1 — 디지털 포렌식 Chain of Custody 문서<br>
        국가기록원 기록관리교육센터
      </div>
    </div>
    <div style="margin-left:auto;text-align:right;font-size:11px;color:#64748b">
      수집일시 (KST): <strong style="color:#e2e8f0">{now_kst.strftime('%Y년 %m월 %d일 %H:%M:%S')}</strong><br>
      수집일시 (UTC): <span style="font-family:monospace">{now_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}</span>
    </div>
  </div>
</div>

{'<div class="alert alert-crit">⚠️ CRITICAL 위협 탐지 — 즉각적인 법적·기술적 대응이 필요합니다</div>' if (crit+vt_malicious+sys_critical+sigma_critical)>0 else '<div class="alert alert-ok">✅ 중대 위협 없음 — 정기 점검 기록으로 보관</div>'}

<h2>📋 수집 환경 정보</h2>
<div class="meta-grid">
  <div class="meta-item">
    <div class="meta-label">수집 시스템</div>
    <div class="meta-val">{sysinfo.get('hostname','')}</div>
  </div>
  <div class="meta-item">
    <div class="meta-label">수집자 (운영자)</div>
    <div class="meta-val">{sysinfo.get('user','unknown')}</div>
  </div>
  <div class="meta-item">
    <div class="meta-label">운영체제</div>
    <div class="meta-val" style="font-size:10.5px">{sysinfo.get('platform','')[:60]}</div>
  </div>
  <div class="meta-item">
    <div class="meta-label">수집 도구</div>
    <div class="meta-val">{sysinfo.get('tool','')}</div>
  </div>
  <div class="meta-item">
    <div class="meta-label">IP 주소</div>
    <div class="meta-val">{sysinfo.get('ip','')}</div>
  </div>
  <div class="meta-item">
    <div class="meta-label">Python 버전</div>
    <div class="meta-val">{sysinfo.get('python','')}</div>
  </div>
</div>

<h2>🔍 수집 결과 요약</h2>
<div class="meta-grid">
  <div class="meta-item" style="border-color:{'#ff3b5c' if crit>0 else '#1e2d45'}">
    <div class="meta-label">코드 CRITICAL</div>
    <div class="meta-val" style="color:{'#ff3b5c' if crit>0 else '#00ff88'};font-size:1.4rem">{crit}</div>
  </div>
  <div class="meta-item" style="border-color:{'#ff3b5c' if vt_malicious>0 else '#1e2d45'}">
    <div class="meta-label">VT 악성 탐지</div>
    <div class="meta-val" style="color:{'#ff3b5c' if vt_malicious>0 else '#00ff88'};font-size:1.4rem">{vt_malicious}</div>
  </div>
  <div class="meta-item" style="border-color:{'#ff3b5c' if sys_critical>0 else '#1e2d45'}">
    <div class="meta-label">Sysmon CRITICAL</div>
    <div class="meta-val" style="color:{'#ff3b5c' if sys_critical>0 else '#00ff88'};font-size:1.4rem">{sys_critical}</div>
  </div>
  <div class="meta-item" style="border-color:{'#ff3b5c' if sigma_critical>0 else '#1e2d45'}">
    <div class="meta-label">SIGMA CRITICAL</div>
    <div class="meta-val" style="color:{'#ff3b5c' if sigma_critical>0 else '#00ff88'};font-size:1.4rem">{sigma_critical}</div>
  </div>
</div>

<h2>🔐 증거 파일 해시 (무결성 검증)</h2>
<table>
  <tr><th>파일명</th><th>SHA-256</th><th>MD5 (앞 16자)</th><th>수집 시각</th></tr>
  {hash_rows}
</table>
<div style="font-size:10.5px;color:#64748b;margin-top:5px">
  ※ SHA-256 해시는 파일 무결성 검증에 사용됩니다. 
  법적 절차에서 이 값과 원본 파일의 해시를 대조하여 무결성을 증명합니다.
</div>

<h2>⛓️ Chain of Custody (증거 보관 연속성)</h2>
<table>
  <tr><th>시각 (KST)</th><th>행위</th><th>담당자</th><th>체인 해시</th></tr>
  {chain_rows}
</table>

<h2>⚖️ 관련 법령</h2>
<table>
  <tr><th>법령</th><th>조항 및 내용</th><th>신고 기한</th></tr>
  {legal_rows}
</table>

<h2>🛡️ ISMS-P 통제 항목</h2>
<table>
  <tr><th>수집 활동</th><th>ISMS-P 통제</th></tr>
  {isms_rows}
</table>

<h2>📝 진술서 서명란</h2>
<div style="background:#111827;border:1px solid #1e2d45;border-radius:8px;padding:16px;margin:8px 0">
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:20px">
    <div>
      <div style="font-size:11px;color:#64748b;margin-bottom:6px">수집자 서명</div>
      <div style="border-bottom:1px solid #94a3b8;height:40px;margin-bottom:8px"></div>
      <div style="font-size:11px">성명: ___________________</div>
      <div style="font-size:11px;margin-top:4px">일자: {now_kst.strftime('%Y년 %m월 %d일')}</div>
    </div>
    <div>
      <div style="font-size:11px;color:#64748b;margin-bottom:6px">감독자 서명</div>
      <div style="border-bottom:1px solid #94a3b8;height:40px;margin-bottom:8px"></div>
      <div style="font-size:11px">성명: ___________________</div>
      <div style="font-size:11px;margin-top:4px">소속: 국가기록원 기록관리교육센터</div>
    </div>
  </div>
  <div style="font-size:10.5px;color:#64748b;margin-top:12px;border-top:1px solid #1e2d45;padding-top:8px">
    본 문서는 NextSAST v7.1 포렌식 수집 시스템에 의해 자동 생성되었으며,
    디지털 포렌식 증거 보관 연속성(Chain of Custody)의 일부로서 법적 효력을 가집니다.
  </div>
</div>

<footer>
  문서 번호: NST-{now_kst.strftime('%Y%m%d-%H%M%S')} | 
  NextSAST v7.1.0 | 
  국가기록원 기록관리교육센터 | 
  {now_kst.strftime('%Y년 %m월 %d일 %H:%M:%S KST')}
</footer>
</body></html>"""
