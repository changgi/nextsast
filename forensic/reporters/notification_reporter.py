"""
forensic/reporters/notification_reporter.py
NextSAST v7.1 — 자동 알림 시스템

CRITICAL/HIGH 탐지 시 즉시 알림:
  - 이메일 (SMTP / SendGrid / AWS SES)
  - Slack Webhook
  - 일반 Webhook (JIRA·GitHub Issues·Teams)
  - 한국 특화: 국내 보안 관제 시스템 연동 형식
"""
from __future__ import annotations

import json
import logging
import os
import smtplib
import ssl
import urllib.request
import urllib.error
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class NotificationReporter:
    """
    포렌식 탐지 결과 자동 알림 전송기

    환경변수 또는 config dict로 채널 설정
    """

    def __init__(self, config: Dict = None):
        self.config = config or {}
        # 환경변수 우선
        self._email_host   = os.environ.get("SMTP_HOST", self.config.get("smtp_host",""))
        self._email_port   = int(os.environ.get("SMTP_PORT", self.config.get("smtp_port", 587)))
        self._email_user   = os.environ.get("SMTP_USER", self.config.get("smtp_user",""))
        self._email_pass   = os.environ.get("SMTP_PASS", self.config.get("smtp_pass",""))
        self._email_to     = os.environ.get("ALERT_EMAIL", self.config.get("alert_email",""))
        self._slack_url    = os.environ.get("SLACK_WEBHOOK", self.config.get("slack_webhook",""))
        self._webhook_url  = os.environ.get("ALERT_WEBHOOK", self.config.get("alert_webhook",""))
        self._min_severity = self.config.get("min_severity", "HIGH")

    # ── 통합 알림 발송 ────────────────────────────────────────────────────────
    def notify(self, findings: List[Dict],
               source: str = "NextSAST-Forensic",
               context: Dict = None) -> Dict:
        """
        탐지 결과에 따라 설정된 모든 채널로 알림 발송

        Args:
            findings: 포렌식/코드 탐지 결과 목록
            source:   탐지 소스 이름
            context:  추가 컨텍스트 (스캔 경로, 시각 등)

        Returns:
            각 채널별 발송 결과
        """
        context = context or {}
        sev_rank = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
        min_rank = sev_rank.get(self._min_severity, 1)

        # 최소 심각도 이상 필터
        critical_findings = [
            f for f in findings
            if sev_rank.get(f.get("severity","INFO"), 4) <= min_rank
        ]
        if not critical_findings:
            return {"skipped": True, "reason": f"No findings >= {self._min_severity}"}

        # 요약 빌드
        summary = self._build_summary(critical_findings, source, context)
        results = {}

        # 이메일 발송
        if self._email_host and self._email_to:
            results["email"] = self._send_email(summary, critical_findings)

        # Slack 발송
        if self._slack_url:
            results["slack"] = self._send_slack(summary, critical_findings)

        # 일반 Webhook
        if self._webhook_url:
            results["webhook"] = self._send_webhook(summary, critical_findings)

        logger.info("[Notification] 알림 발송: %s (CRITICAL=%d, HIGH=%d)",
                    str(results),
                    sum(1 for f in critical_findings if f.get("severity")=="CRITICAL"),
                    sum(1 for f in critical_findings if f.get("severity")=="HIGH"))

        return {
            "sent":     len([r for r in results.values() if r.get("ok")]),
            "total":    len(results),
            "channels": results,
            "findings": len(critical_findings),
        }

    # ── 요약 빌드 ─────────────────────────────────────────────────────────────
    def _build_summary(self, findings: List[Dict],
                        source: str, context: Dict) -> Dict:
        """알림 메시지 요약 생성"""
        by_sev = {}
        for f in findings:
            s = f.get("severity","INFO")
            by_sev[s] = by_sev.get(s, 0) + 1

        top3 = sorted(findings,
                      key=lambda f: {"CRITICAL":0,"HIGH":1,"MEDIUM":2}.get(f.get("severity","INFO"),3)
                      )[:3]
        return {
            "title":    f"🚨 NextSAST v7.1 보안 탐지 알림 [{source}]",
            "total":    len(findings),
            "critical": by_sev.get("CRITICAL", 0),
            "high":     by_sev.get("HIGH", 0),
            "top3":     top3,
            "source":   source,
            "time":     datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "context":  context,
        }

    # ── 이메일 ────────────────────────────────────────────────────────────────
    def _send_email(self, summary: Dict,
                    findings: List[Dict]) -> Dict:
        """SMTP 이메일 발송"""
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = (
                f"[NextSAST] 🚨 CRITICAL {summary['critical']}건 HIGH {summary['high']}건 탐지 — {summary['source']}"
            )
            msg["From"]    = self._email_user
            msg["To"]      = self._email_to

            # 텍스트 버전
            text_body = self._build_text_body(summary, findings)
            # HTML 버전
            html_body = self._build_html_body(summary, findings)

            msg.attach(MIMEText(text_body, "plain", "utf-8"))
            msg.attach(MIMEText(html_body, "html", "utf-8"))

            ctx = ssl.create_default_context()
            with smtplib.SMTP(self._email_host, self._email_port) as server:
                server.ehlo()
                server.starttls(context=ctx)
                server.login(self._email_user, self._email_pass)
                server.sendmail(self._email_user,
                                self._email_to.split(","),
                                msg.as_string())

            logger.info("[Email] 발송 완료: %s", self._email_to)
            return {"ok": True, "to": self._email_to}

        except Exception as e:
            logger.warning("[Email] 발송 실패: %s", e)
            return {"ok": False, "error": str(e)}

    def _build_text_body(self, summary: Dict, findings: List[Dict]) -> str:
        lines = [
            f"NextSAST v7.1 보안 탐지 알림",
            f"=" * 50,
            f"소스: {summary['source']}",
            f"시각: {summary['time']}",
            f"",
            f"■ 요약",
            f"  총 발견: {summary['total']}건",
            f"  CRITICAL: {summary['critical']}건 (즉각 조치 필요)",
            f"  HIGH: {summary['high']}건",
            f"",
            f"■ 상위 탐지 항목",
        ]
        for f in findings[:10]:
            lines.append(
                f"  [{f.get('severity','?')}] {f.get('rule_id') or f.get('solution_name','')} — "
                f"{str(f.get('context') or f.get('message',''))[:100]}"
            )
        lines += ["", "─" * 50, "NextSAST v7.1 | 국가기록원 기록관리교육센터"]
        return "\n".join(lines)

    def _build_html_body(self, summary: Dict, findings: List[Dict]) -> str:
        sev_color = {"CRITICAL":"#ff3b5c","HIGH":"#ff6b35","MEDIUM":"#ffd700"}
        rows = ""
        for f in findings[:10]:
            sev = f.get("severity","INFO")
            c   = sev_color.get(sev, "#94a3b8")
            rid = f.get("rule_id") or f.get("solution_name","")
            msg = str(f.get("context") or f.get("message",""))[:120]
            rows += f"""<tr>
              <td style="padding:6px 10px;border-bottom:1px solid #1e2d45">
                <span style="background:{c}22;color:{c};border:1px solid {c}44;padding:2px 7px;border-radius:3px;font-size:11px;font-family:monospace;font-weight:700">{sev}</span>
              </td>
              <td style="padding:6px 10px;border-bottom:1px solid #1e2d45;color:#00d4ff;font-size:12px;font-family:monospace">{rid}</td>
              <td style="padding:6px 10px;border-bottom:1px solid #1e2d45;color:#94a3b8;font-size:12px">{msg}</td>
            </tr>"""
        return f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"></head>
<body style="background:#05080f;color:#e2e8f0;font-family:sans-serif;padding:24px">
  <div style="background:#111827;border:1px solid #1e2d45;border-radius:10px;padding:20px;max-width:700px">
    <h2 style="color:#ff3b5c;margin:0 0 12px">🚨 NextSAST v7.1 보안 탐지 알림</h2>
    <div style="font-size:12px;color:#64748b;margin-bottom:16px">
      소스: {summary['source']} | 시각: {summary['time']}
    </div>
    <div style="display:flex;gap:16px;margin-bottom:16px">
      <div style="background:rgba(255,59,92,.1);border:1px solid rgba(255,59,92,.3);border-radius:8px;padding:12px 20px;text-align:center">
        <div style="font-size:1.8rem;color:#ff3b5c;font-family:monospace;font-weight:700">{summary['critical']}</div>
        <div style="font-size:11px;color:#94a3b8">CRITICAL</div>
      </div>
      <div style="background:rgba(255,107,53,.1);border:1px solid rgba(255,107,53,.3);border-radius:8px;padding:12px 20px;text-align:center">
        <div style="font-size:1.8rem;color:#ff6b35;font-family:monospace;font-weight:700">{summary['high']}</div>
        <div style="font-size:11px;color:#94a3b8">HIGH</div>
      </div>
      <div style="background:rgba(0,212,255,.1);border:1px solid rgba(0,212,255,.3);border-radius:8px;padding:12px 20px;text-align:center">
        <div style="font-size:1.8rem;color:#00d4ff;font-family:monospace;font-weight:700">{summary['total']}</div>
        <div style="font-size:11px;color:#94a3b8">총 발견</div>
      </div>
    </div>
    <table style="width:100%;border-collapse:collapse;background:#0d1220;border-radius:8px;overflow:hidden">
      <tr style="background:#090d18">
        <th style="padding:8px 10px;text-align:left;font-size:11px;color:#00d4ff">심각도</th>
        <th style="padding:8px 10px;text-align:left;font-size:11px;color:#00d4ff">규칙/솔루션</th>
        <th style="padding:8px 10px;text-align:left;font-size:11px;color:#00d4ff">내용</th>
      </tr>
      {rows}
    </table>
    <div style="margin-top:16px;font-size:11px;color:#64748b">
      NextSAST v7.1 | 국가기록원 기록관리교육센터
    </div>
  </div>
</body></html>"""

    # ── Slack Webhook ─────────────────────────────────────────────────────────
    def _send_slack(self, summary: Dict, findings: List[Dict]) -> Dict:
        """Slack Webhook 알림"""
        sev_emoji = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡"}
        blocks = [
            {"type":"header","text":{"type":"plain_text","text":f"🚨 NextSAST v7.1 보안 탐지 — {summary['source']}"}},
            {"type":"section","fields":[
                {"type":"mrkdwn","text":f"*CRITICAL*\n`{summary['critical']}건`"},
                {"type":"mrkdwn","text":f"*HIGH*\n`{summary['high']}건`"},
                {"type":"mrkdwn","text":f"*총 발견*\n`{summary['total']}건`"},
                {"type":"mrkdwn","text":f"*시각*\n`{summary['time']}`"},
            ]},
            {"type":"divider"},
        ]
        for f in findings[:5]:
            sev = f.get("severity","INFO")
            emoji = sev_emoji.get(sev,"⚪")
            rid = f.get("rule_id") or f.get("solution_name","")
            msg = str(f.get("context") or f.get("message",""))[:150]
            blocks.append({
                "type": "section",
                "text": {"type":"mrkdwn",
                         "text":f"{emoji} *[{sev}]* `{rid}`\n{msg}"},
            })
        blocks.append({
            "type": "context",
            "elements": [{"type":"mrkdwn","text":"NextSAST v7.1 | 국가기록원 기록관리교육센터"}],
        })

        payload = json.dumps({"blocks": blocks}).encode("utf-8")
        return self._http_post(self._slack_url, payload, "application/json")

    # ── 일반 Webhook ──────────────────────────────────────────────────────────
    def _send_webhook(self, summary: Dict, findings: List[Dict]) -> Dict:
        """일반 Webhook POST (JIRA·Teams·Discord 등)"""
        payload_dict = {
            "source":    "NextSAST-v7.1",
            "title":     summary["title"],
            "time":      summary["time"],
            "critical":  summary["critical"],
            "high":      summary["high"],
            "total":     summary["total"],
            "top_findings": [
                {
                    "severity": f.get("severity",""),
                    "rule_id":  f.get("rule_id") or f.get("solution_name",""),
                    "message":  str(f.get("context") or f.get("message",""))[:200],
                    "isms_control": f.get("isms_p_control") or f.get("isms_control",""),
                    "law_refs": f.get("law_refs") or [],
                }
                for f in findings[:10]
            ],
        }
        payload = json.dumps(payload_dict, ensure_ascii=False).encode("utf-8")
        return self._http_post(self._webhook_url, payload, "application/json")

    def _http_post(self, url: str, data: bytes,
                   content_type: str) -> Dict:
        """HTTP POST 요청"""
        try:
            req = urllib.request.Request(
                url, data=data,
                headers={"Content-Type": content_type,
                         "User-Agent": "NextSAST/7.1"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                return {"ok": True, "status": resp.status}
        except urllib.error.HTTPError as e:
            return {"ok": False, "status": e.code, "error": str(e)}
        except Exception as e:
            return {"ok": False, "error": str(e)[:100]}

    # ── 법적 증거 체인 보고서 ─────────────────────────────────────────────────
    def generate_evidence_report(self, findings: List[Dict],
                                  output_path: str,
                                  investigator: str = "",
                                  case_number: str = "") -> str:
        """
        법적 증거 체인 보고서 생성

        침해사고 대응 및 법적 절차를 위한 증거 보존 문서
        한국 개인정보보호법·정보통신기반보호법 기준
        """
        now = datetime.now(timezone.utc).isoformat()
        import hashlib

        # 증거 무결성 해시
        evidence_hash = hashlib.sha256(
            json.dumps(findings, ensure_ascii=False, sort_keys=True).encode()
        ).hexdigest()

        report = {
            "document_type":   "디지털 포렌식 증거 체인 보고서",
            "standard":        "개인정보보호법 제29조 / 정보통신기반보호법 제9조",
            "case_number":     case_number or f"CASE-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
            "investigator":    investigator or "NextSAST v7.1 자동화",
            "created_at":      now,
            "evidence_hash":   evidence_hash,
            "tool":            "NextSAST v7.1",
            "summary": {
                "total_findings": len(findings),
                "critical": sum(1 for f in findings if f.get("severity")=="CRITICAL"),
                "high":     sum(1 for f in findings if f.get("severity")=="HIGH"),
            },
            "evidence_chain": [
                {
                    "seq":         i + 1,
                    "timestamp":   f.get("collected_at",""),
                    "source":      f.get("source_path") or f.get("solution_name",""),
                    "severity":    f.get("severity",""),
                    "description": str(f.get("context") or f.get("message",""))[:300],
                    "rule":        f.get("rule_id") or f.get("pattern",""),
                    "law_refs":    f.get("law_refs") or [],
                    "isms_control": f.get("isms_p_control") or f.get("isms_control",""),
                    "evidence_integrity": hashlib.sha256(
                        str(f).encode()
                    ).hexdigest(),
                }
                for i, f in enumerate(findings)
            ],
            "legal_notices": [
                "본 보고서는 디지털 증거의 무결성을 보장하기 위해 SHA-256 해시를 사용합니다.",
                "개인정보보호법 제29조에 따른 안전성 확보 의무 위반 여부를 분석한 결과입니다.",
                "정보통신기반보호법 제9조에 따른 취약점 점검 결과물로 활용될 수 있습니다.",
                "본 문서는 법적 절차에서 증거로 활용될 수 있으며, 무단 변조 시 형사 처벌받을 수 있습니다.",
            ],
        }

        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

        logger.info("[Evidence] 법적 증거 체인 보고서 생성: %s (해시: %s...)",
                    output_path, evidence_hash[:16])
        return output_path

    def notify_vt_critical(self, vt_result: Dict) -> None:
        """VirusTotal CRITICAL 탐지 즉시 알림"""
        malicious = vt_result.get("summary",{}).get("malicious",0)
        if malicious == 0:
            return
        procs = [p for p in vt_result.get("processes",[])
                 if p.get("severity") in ("CRITICAL","HIGH")]
        msg = (f"🦠 *VT 악성 탐지* | "
               f"CRITICAL {malicious}건 | "
               f"악성 프로세스: {[p.get('name') for p in procs[:3]]}")
        self._send_slack(msg, severity="CRITICAL")
        self._send_email(
            subject=f"[NextSAST] VT 악성 탐지: {malicious}건",
            body=f"VirusTotal Process Explorer 스캔 결과\n\n"
                 f"탐지: {malicious}건\n"
                 f"악성 프로세스: {[p.get('name') for p in procs[:5]]}\n"
                 f"보고서: forensic_data/output/vt_report.html",
        )

    def notify_sigma_chain(self, chain: Dict) -> None:
        """SIGMA 공격 체인 탐지 알림"""
        msg = (f"🎯 *SIGMA 공격 체인 탐지* | "
               f"{chain.get('attack_name','')} | "
               f"신뢰도: {chain.get('confidence',0)*100:.0f}% | "
               f"전술: {' → '.join(chain.get('tactics',[])[:4])}")
        self._send_slack(msg, severity="CRITICAL")

    def notify_rootkit(self, rootkit_result: Dict) -> None:
        """루트킷 탐지 알림"""
        findings = rootkit_result.get("findings",[])
        critical = [f for f in findings if f.get("sev")=="CRITICAL"]
        if not critical:
            return
        msg = (f"☠️ *루트킷 탐지* | "
               f"CRITICAL {len(critical)}건 | "
               f"{critical[0].get('msg','')[:80]}")
        self._send_slack(msg, severity="CRITICAL")
        self._send_email(
            subject=f"[NextSAST] 루트킷 탐지: {len(critical)}건",
            body=f"루트킷 스캔 결과\n\n" +
                 "\n".join(f"- [{f.get('sev')}] {f.get('msg','')}"
                            for f in critical[:10]),
        )

    def notify_file_event(self, event: Dict) -> None:
        """실시간 파일 감시 CRITICAL 이벤트 알림"""
        if event.get("severity") not in ("CRITICAL","HIGH"):
            return
        msg = (f"📁 *파일 이벤트* | "
               f"[{event.get('severity')}] "
               f"{event.get('event_type','')} "
               f"{event.get('path','')} | "
               f"{event.get('finding','')}")
        self._send_slack(msg, severity=event.get("severity","HIGH"))


    def build_html_email(self, subject: str, events: list,
                          summary: dict = None) -> str:
        """HTML 이메일 본문 생성 (최신 템플릿 v7.1)"""
        from datetime import datetime
        now  = datetime.now().strftime("%Y-%m-%d %H:%M")
        crit = sum(1 for e in events if e.get("severity")=="CRITICAL")
        high = sum(1 for e in events if e.get("severity")=="HIGH")

        rows = ""
        for ev in events[:20]:
            sev = ev.get("severity","INFO")
            sc  = {"CRITICAL":"#c0392b","HIGH":"#d68910","MEDIUM":"#f39c12","LOW":"#2980b9"}.get(sev,"#888")
            rows += f"""<tr>
<td style="padding:8px 12px;border-bottom:1px solid #f0f0f0">
  <span style="background:{sc};color:#fff;padding:2px 8px;border-radius:3px;font-size:11px;font-weight:bold">{sev}</span>
</td>
<td style="padding:8px 12px;border-bottom:1px solid #f0f0f0;font-size:12px">{ev.get("source","")}</td>
<td style="padding:8px 12px;border-bottom:1px solid #f0f0f0;font-size:12px">{ev.get("message","") or ev.get("msg","")[:100]}</td>
</tr>"""

        return f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"></head>
<body style="font-family:'맑은 고딕',Arial,sans-serif;background:#f5f6fa;padding:20px">
<div style="max-width:640px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,.1)">
  <div style="background:#1a1a2e;padding:20px 24px;color:#fff">
    <div style="font-size:13px;color:#00d4ff;font-weight:bold">NextSAST v7.1</div>
    <div style="font-size:18px;font-weight:bold;margin-top:4px">{subject}</div>
    <div style="font-size:11px;color:#94a3b8;margin-top:4px">{now} | 국가기록원 기록관리교육센터</div>
  </div>
  <div style="padding:20px 24px">
    <table style="width:100%;border-collapse:collapse">
      <tr>
        <td style="background:#fff0f0;padding:12px;border-radius:6px;text-align:center;border:1px solid #fdd">
          <div style="font-size:24px;font-weight:bold;color:#c0392b">{crit}</div>
          <div style="font-size:11px;color:#888">CRITICAL</div>
        </td>
        <td style="width:10px"></td>
        <td style="background:#fff8e6;padding:12px;border-radius:6px;text-align:center;border:1px solid #fde">
          <div style="font-size:24px;font-weight:bold;color:#d68910">{high}</div>
          <div style="font-size:11px;color:#888">HIGH</div>
        </td>
        <td style="width:10px"></td>
        <td style="background:#f0f9ff;padding:12px;border-radius:6px;text-align:center;border:1px solid #bee">
          <div style="font-size:24px;font-weight:bold;color:#2980b9">{len(events)}</div>
          <div style="font-size:11px;color:#888">총 이벤트</div>
        </td>
      </tr>
    </table>
    <table style="width:100%;border-collapse:collapse;margin-top:16px;font-size:12px">
      <thead><tr style="background:#f8f9fa">
        <th style="padding:8px 12px;text-align:left;border-bottom:2px solid #dee">심각도</th>
        <th style="padding:8px 12px;text-align:left;border-bottom:2px solid #dee">소스</th>
        <th style="padding:8px 12px;text-align:left;border-bottom:2px solid #dee">메시지</th>
      </tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
  <div style="background:#f8f9fa;padding:14px 24px;font-size:11px;color:#888;text-align:center">
    NextSAST v7.1.0 | 국가기록원 기록관리교육센터 | {now}
  </div>
</div>
</body></html>"""

    def _send_email(self, subject, body, is_html=False):
        """이메일 발송 (HTML 지원)"""
        if not self.email_config.get("enabled"):
            return
        try:
            import smtplib
            from email.mime.multipart import MIMEMultipart
            from email.mime.text import MIMEText
            msg  = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"]    = self.email_config.get("from_addr","")
            msg["To"]      = ", ".join(self.email_config.get("to_addrs",[]))
            if is_html:
                msg.attach(MIMEText(body,"html","utf-8"))
            else:
                msg.attach(MIMEText(body,"plain","utf-8"))
            with smtplib.SMTP(
                self.email_config.get("smtp_host",""),
                self.email_config.get("smtp_port",587)
            ) as smtp:
                smtp.starttls()
                smtp.login(self.email_config.get("username",""),
                           self.email_config.get("password",""))
                smtp.send_message(msg)
        except Exception as e:
            import logging
            logging.getLogger(__name__).debug("이메일 실패: %s", e)
