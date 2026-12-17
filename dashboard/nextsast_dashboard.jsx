import { useState, useEffect, useCallback } from "react";

// ──────────────────────────────────────────────────────────────────────────────
// 데이터 (실제 NextSAST v7.1 수치)
// ──────────────────────────────────────────────────────────────────────────────
const STATS = {
  version: "7.1.0",
  ultraRules: 135, ultraPatterns: 492, languages: 22,
  solutions: 59, solutionPatterns: 574,
  mitreTechniques: 19, mitreTactics: 11,
  evtxIds: 36, sqlitePatterns: 7, urlThreatPatterns: 18,
  apiEndpoints: 47, agents: 16, browsers: 7,
  govAgencies: 8, globalFeeds: 33, kisaChannels: 16,
  tests: 196, pythonFiles: 151, codeLines: 44534,
  zipSize: "674KB", zipFiles: 278,
};

const SOLUTION_CATALOG = [
  { cat: "🛡️ AV/EDR", items: [
    { name: "Windows Defender", priority: 1, patterns: 14 },
    { name: "AhnLab V3 (안랩)", priority: 1, patterns: 12 },
    { name: "ALYac (알약)", priority: 1, patterns: 8 },
    { name: "CrowdStrike Falcon", priority: 1, patterns: 10 },
    { name: "Symantec SEP", priority: 1, patterns: 6 },
  ]},
  { cat: "🚨 IDS/IPS", items: [
    { name: "Snort IDS/IPS", priority: 1, patterns: 14 },
    { name: "Suricata IDS/IPS", priority: 1, patterns: 6 },
    { name: "OSSEC / Wazuh", priority: 1, patterns: 6 },
  ]},
  { cat: "🌐 WAF", items: [
    { name: "ModSecurity", priority: 1, patterns: 22 },
    { name: "Fail2ban", priority: 1, patterns: 8 },
    { name: "SELinux/AppArmor", priority: 1, patterns: 4 },
  ]},
  { cat: "🌍 웹서버", items: [
    { name: "Apache HTTP", priority: 1, patterns: 30 },
    { name: "Nginx", priority: 1, patterns: 18 },
    { name: "Tomcat", priority: 1, patterns: 10 },
    { name: "IIS", priority: 1, patterns: 6 },
    { name: "HAProxy", priority: 2, patterns: 4 },
  ]},
  { cat: "🗄️ 데이터베이스", items: [
    { name: "MySQL/MariaDB", priority: 1, patterns: 22 },
    { name: "PostgreSQL", priority: 1, patterns: 8 },
    { name: "Redis", priority: 1, patterns: 18 },
    { name: "Elasticsearch", priority: 1, patterns: 14 },
    { name: "MongoDB", priority: 1, patterns: 8 },
  ]},
  { cat: "🐳 컨테이너", items: [
    { name: "Docker Daemon", priority: 1, patterns: 22 },
    { name: "Kubernetes", priority: 1, patterns: 20 },
  ]},
  { cat: "🔥 방화벽", items: [
    { name: "iptables/nftables", priority: 1, patterns: 8 },
    { name: "UFW", priority: 1, patterns: 6 },
    { name: "Windows Firewall", priority: 1, patterns: 4 },
  ]},
  { cat: "☁️ 클라우드", items: [
    { name: "AWS CloudTrail", priority: 1, patterns: 26 },
    { name: "NAVER Cloud", priority: 2, patterns: 4 },
    { name: "Kakao Cloud", priority: 2, patterns: 2 },
    { name: "NHN TOAST", priority: 2, patterns: 2 },
  ]},
  { cat: "🇰🇷 국내특화", items: [
    { name: "전자정부 프레임워크", priority: 1, patterns: 8 },
    { name: "GnuBoard/영카트", priority: 2, patterns: 4 },
    { name: "더존·영림원 ERP", priority: 2, patterns: 4 },
    { name: "WordPress", priority: 2, patterns: 10 },
  ]},
];

const MITRE_TACTICS = [
  { tactic: "Initial Access", color: "#e74c3c", techniques: ["T1190","T1566","T1078"] },
  { tactic: "Execution", color: "#c0392b", techniques: ["T1059","T1203"] },
  { tactic: "Persistence", color: "#e67e22", techniques: ["T1098","T1053","T1543"] },
  { tactic: "Privilege Escalation", color: "#d35400", techniques: ["T1548"] },
  { tactic: "Defense Evasion", color: "#f39c12", techniques: ["T1070","T1562"] },
  { tactic: "Credential Access", color: "#8e44ad", techniques: ["T1110","T1003"] },
  { tactic: "Discovery", color: "#2980b9", techniques: ["T1046"] },
  { tactic: "Lateral Movement", color: "#1abc9c", techniques: ["T1021"] },
  { tactic: "Collection", color: "#27ae60", techniques: ["T1005"] },
  { tactic: "Exfiltration", color: "#16a085", techniques: ["T1041"] },
  { tactic: "Impact", color: "#c0392b", techniques: ["T1485","T1486"] },
];

const AGENTS = [
  { id:"A1~A5", name:"아키텍처·컴플라이언스·스캐너·SQL/PII·AI코드", type:"code" },
  { id:"A6", name:"Shadow AI + AIBOM", type:"code" },
  { id:"A7", name:"Auto-PoC 검증", type:"code" },
  { id:"A8", name:"플랫폼·신뢰성", type:"code" },
  { id:"A9", name:"CVE 인텔리전스", type:"code" },
  { id:"A10", name:"DAST (ZAP·Nikto·SQLMap)", type:"dast" },
  { id:"A11", name:"Multi-SAST Fusion (Bandit+Semgrep+Safety)", type:"code" },
  { id:"A12", name:"Network Guard (Nmap·Lynis·ClamAV)", type:"network" },
  { id:"A13", name:"Container Guard (Trivy·Clair·Snyk)", type:"container" },
  { id:"A14", name:"Forensic Guard ★", type:"forensic" },
  { id:"A15", name:"Cache & Temp Analyzer ★", type:"forensic" },
  { id:"A16", name:"Threat Intel Fusion ★", type:"forensic" },
];

const DEMO_FINDINGS = [
  { sev:"CRITICAL", rule:"ULTRA-SQLI-001", msg:"SQL Injection (UNION SELECT) — Apache 웹 로그", src:"Apache", cvss:9.8 },
  { sev:"CRITICAL", rule:"FORENS-BRUTE-001", msg:"185.220.101.1에서 SSH root 브루트포스 3회 → 로그인 성공", src:"OpenSSH", cvss:9.1 },
  { sev:"CRITICAL", rule:"FORENS-EXFIL-001", msg:"Redis FLUSHALL 후 config set dir /tmp — RCE 패턴", src:"Redis", cvss:10.0 },
  { sev:"CRITICAL", rule:"ULTRA-AWS-001", msg:"AWS IAM Action:* Resource:* — 완전 권한", src:"Terraform", cvss:10.0 },
  { sev:"CRITICAL", rule:"ULTRA-PII-KR-001", msg:"주민등록번호 패턴 코드 노출 (901231-1234567)", src:"pii_vuln.py", cvss:9.0 },  // nextsast:ignore — 대시보드 데모용 가짜 결과 데이터
  { sev:"CRITICAL", rule:"INTEL-KEV-CVE_2021_44228", msg:"Log4Shell jndi:ldap — CISA KEV 악용 확인", src:"AWS CloudTrail", cvss:10.0 },
  { sev:"HIGH", rule:"ULTRA-MOB-004", msg:"Android SSL Pinning 비활성화 — MITM 허용", src:"android.java", cvss:8.1 },
  { sev:"HIGH", rule:"ULTRA-ATTCK-002", msg:"T1134 Token Impersonation — AdjustTokenPrivileges", src:"malware.c", cvss:8.5 },
  { sev:"HIGH", rule:"ULTRA-OAUTH-001", msg:"OAuth State 미검증 — CSRF 계정 탈취", src:"callback.py", cvss:8.1 },  // nextsast:ignore — 대시보드 데모용 가짜 결과 데이터
  { sev:"HIGH", rule:"FORENS-SCAN-001", msg:"Masscan 스캔 도구 탐지 — 내부망 스캐닝", src:"Snort IDS", cvss:7.5 },
];

// ──────────────────────────────────────────────────────────────────────────────
// 컴포넌트
// ──────────────────────────────────────────────────────────────────────────────

const SEV_COLOR = { CRITICAL:"#ff3b5c", HIGH:"#ff6b35", MEDIUM:"#ffd700", LOW:"#00d4ff" };
const SEV_BG = { CRITICAL:"rgba(255,59,92,.15)", HIGH:"rgba(255,107,53,.15)", MEDIUM:"rgba(255,215,0,.15)", LOW:"rgba(0,212,255,.15)" };

function Badge({ sev }) {
  return (
    <span style={{
      background: SEV_BG[sev] || "rgba(100,116,139,.15)",
      color: SEV_COLOR[sev] || "#64748b",
      border: `1px solid ${SEV_COLOR[sev] || "#64748b"}44`,
      padding: "2px 8px", borderRadius: 4,
      fontSize: 10, fontWeight: 700, fontFamily: "monospace",
    }}>{sev}</span>
  );
}

function StatCard({ num, label, color = "#00d4ff", sub = "" }) {
  const [shown, setShown] = useState(0);
  useEffect(() => {
    const n = typeof num === "number" ? num : 0;
    if (n === 0) { setShown(num); return; }
    let start = 0;
    const step = Math.ceil(n / 40);
    const t = setInterval(() => {
      start = Math.min(start + step, n);
      setShown(start);
      if (start >= n) clearInterval(t);
    }, 20);
    return () => clearInterval(t);
  }, [num]);

  return (
    <div style={{
      background: "#111827", border: `1px solid ${color}44`,
      borderRadius: 10, padding: "16px 18px", textAlign: "center",
    }}>
      <div style={{ fontSize: "2rem", fontWeight: 700, color, fontFamily: "monospace" }}>
        {typeof num === "number" ? shown.toLocaleString() : num}
      </div>
      <div style={{ fontSize: 11, color: "#94a3b8", marginTop: 4 }}>{label}</div>
      {sub && <div style={{ fontSize: 10, color: "#64748b", marginTop: 2 }}>{sub}</div>}
    </div>
  );
}

function Tab({ active, onClick, children }) {
  return (
    <button onClick={onClick} style={{
      background: active ? "rgba(0,212,255,.12)" : "transparent",
      color: active ? "#00d4ff" : "#94a3b8",
      border: active ? "1px solid rgba(0,212,255,.3)" : "1px solid transparent",
      borderRadius: 6, padding: "6px 14px", cursor: "pointer",
      fontSize: 12, fontWeight: active ? 700 : 400, transition: ".15s",
    }}>{children}</button>
  );
}

export default function NextSASTDashboard() {
  const [tab, setTab] = useState("overview");
  const [catFilter, setCatFilter] = useState("전체");
  const [search, setSearch] = useState("");

  const cats = ["전체", ...SOLUTION_CATALOG.map(c => c.cat)];

  const filteredSolutions = SOLUTION_CATALOG
    .filter(g => catFilter === "전체" || g.cat === catFilter)
    .flatMap(g => g.items.map(item => ({ ...item, cat: g.cat })))
    .filter(item => !search || item.name.toLowerCase().includes(search.toLowerCase()));

  return (
    <div style={{
      background: "#05080f", color: "#e2e8f0",
      fontFamily: "'Noto Sans KR', sans-serif", minHeight: "100vh",
      fontSize: 13,
    }}>
      {/* 헤더 */}
      <div style={{
        background: "linear-gradient(135deg, #090d18 0%, #0d1220 100%)",
        borderBottom: "1px solid #1e2d45", padding: "16px 28px",
        display: "flex", alignItems: "center", justifyContent: "space-between",
        flexWrap: "wrap", gap: 10,
      }}>
        <div>
          <div style={{ display:"flex", alignItems:"center", gap:10 }}>
            <span style={{ fontSize: "1.4rem", fontWeight: 700, color: "#00d4ff" }}>
              🔬 NextSAST
            </span>
            <span style={{
              background: "rgba(0,212,255,.1)", color: "#00d4ff",
              border: "1px solid rgba(0,212,255,.3)", borderRadius: 4,
              padding: "2px 8px", fontSize: 11, fontFamily: "monospace", fontWeight: 700,
            }}>v{STATS.version}</span>
            <span style={{
              background: "rgba(0,255,136,.1)", color: "#00ff88",
              border: "1px solid rgba(0,255,136,.3)", borderRadius: 4,
              padding: "2px 8px", fontSize: 11, fontFamily: "monospace",
            }}>국가기록원 기록관리교육센터</span>
          </div>
          <div style={{ fontSize: 11, color: "#64748b", marginTop: 4 }}>
            세계 최고의 화이트해커보다 깊고, 블랙해커보다 넓게 — AI 기반 완전 자동화 보안 분석
          </div>
        </div>
        <div style={{ display:"flex", gap:8 }}>
          {["overview","forensic","solutions","timeline","agents"].map(t => (
            <Tab key={t} active={tab===t} onClick={() => setTab(t)}>
              {{overview:"📊 개요",forensic:"🔬 포렌식",solutions:"🛡️ 솔루션",timeline:"⏱️ 타임라인",agents:"🤖 에이전트"}[t]}
            </Tab>
          ))}
        </div>
      </div>

      <div style={{ padding: "24px 28px" }}>

        {/* ── 개요 탭 ── */}
        {tab === "overview" && (
          <div>
            <h2 style={{ color: "#00d4ff", marginBottom: 16, fontSize: "1.1rem" }}>
              📊 NextSAST v7.1 전체 현황
            </h2>
            <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fit,minmax(160px,1fr))", gap:12, marginBottom:24 }}>
              <StatCard num={STATS.ultraRules} label="Ultra Rules" color="#00d4ff" sub={`${STATS.ultraPatterns}패턴`} />
              <StatCard num={STATS.languages} label="지원 언어" color="#00ff88" />
              <StatCard num={STATS.solutions} label="솔루션 카탈로그" color="#a855f7" sub={`${STATS.solutionPatterns}패턴`} />
              <StatCard num={STATS.agents} label="AI 에이전트" color="#ffd700" sub="A1~A16" />
              <StatCard num={STATS.apiEndpoints} label="API 엔드포인트" color="#00d4ff" />
              <StatCard num={STATS.govAgencies} label="정부기관 피드" color="#00ff88" sub="22채널" />
              <StatCard num={STATS.globalFeeds} label="글로벌 피드" color="#a855f7" sub="33개국" />
              <StatCard num={STATS.tests} label="테스트 통과" color="#00ff88" sub="0 failed" />
            </div>

            <h3 style={{ color:"#94a3b8", marginBottom:12, fontSize:"0.9rem" }}>🚨 데모 탐지 결과 (상위 10건)</h3>
            <div style={{ background:"#111827", border:"1px solid #1e2d45", borderRadius:10, overflow:"hidden" }}>
              {DEMO_FINDINGS.map((f, i) => (
                <div key={i} style={{
                  display:"flex", gap:10, padding:"10px 14px",
                  borderBottom: i < DEMO_FINDINGS.length-1 ? "1px solid rgba(30,45,69,.4)" : "none",
                  alignItems:"flex-start",
                }}>
                  <Badge sev={f.sev} />
                  <div style={{ flex:1 }}>
                    <div style={{ fontWeight:700, fontSize:12.5, color:"#00d4ff" }}>{f.rule}</div>
                    <div style={{ fontSize:12, color:"#94a3b8", marginTop:2 }}>{f.msg}</div>
                    <div style={{ fontSize:10, color:"#64748b", fontFamily:"monospace", marginTop:3 }}>
                      📁 {f.src}
                    </div>
                  </div>
                  <div style={{ fontSize:11, color:"#00d4ff", fontFamily:"monospace", whiteSpace:"nowrap" }}>
                    CVSS {f.cvss}
                  </div>
                </div>
              ))}
            </div>

            <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:14, marginTop:20 }}>
              <div style={{ background:"#111827", border:"1px solid #1e2d45", borderRadius:10, padding:16 }}>
                <div style={{ color:"#00d4ff", fontWeight:700, marginBottom:10 }}>📦 소스 통계</div>
                {[
                  ["Python 파일", STATS.pythonFiles+"개"],
                  ["코드 줄수", STATS.codeLines.toLocaleString()+"줄"],
                  ["ZIP 크기", STATS.zipSize],
                  ["ZIP 파일 수", STATS.zipFiles+"개"],
                  ["포렌식 모듈", "16개 파일"],
                ].map(([k,v],i) => (
                  <div key={i} style={{
                    display:"flex", justifyContent:"space-between",
                    padding:"5px 0", borderBottom:"1px solid rgba(30,45,69,.3)",
                    fontSize:12,
                  }}>
                    <span style={{ color:"#94a3b8" }}>{k}</span>
                    <span style={{ color:"#00d4ff", fontFamily:"monospace" }}>{v}</span>
                  </div>
                ))}
              </div>
              <div style={{ background:"#111827", border:"1px solid #1e2d45", borderRadius:10, padding:16 }}>
                <div style={{ color:"#00d4ff", fontWeight:700, marginBottom:10 }}>🇰🇷 한국 특화 기능</div>
                {[
                  ["KISA 채널", STATS.kisaChannels+"개"],
                  ["정부기관 피드", STATS.govAgencies+"개 기관 / 22채널"],
                  ["법령 매핑", "개인정보보호법·전자정부법·정보통신망법 등"],
                  ["내장 판례", "대법원·헌법재판소 6건"],
                  ["PIPC 처분 연계", "과징금 처분사례 자동 매핑"],
                  ["KR Risk Score", "CVSS × AlertBoost + KR_Impact"],
                ].map(([k,v],i) => (
                  <div key={i} style={{
                    display:"flex", justifyContent:"space-between",
                    padding:"5px 0", borderBottom:"1px solid rgba(30,45,69,.3)",
                    fontSize:11, gap:8,
                  }}>
                    <span style={{ color:"#94a3b8", flexShrink:0 }}>{k}</span>
                    <span style={{ color:"#ffd700", textAlign:"right" }}>{v}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* ── 포렌식 탭 ── */}
        {tab === "forensic" && (
          <div>
            <h2 style={{ color:"#00d4ff", marginBottom:16, fontSize:"1.1rem" }}>
              🔬 포렌식·로그·캐시 분석 엔진
            </h2>
            <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fit,minmax(160px,1fr))", gap:12, marginBottom:20 }}>
              <StatCard num={STATS.solutions} label="솔루션 카탈로그" color="#ff3b5c" sub="59개" />
              <StatCard num={STATS.solutionPatterns} label="탐지 패턴" color="#ff6b35" sub="574개" />
              <StatCard num={STATS.browsers} label="브라우저 지원" color="#a855f7" />
              <StatCard num={STATS.urlThreatPatterns} label="URL 위협 패턴" color="#ffd700" />
              <StatCard num={STATS.evtxIds} label="EVTX 이벤트 ID" color="#00d4ff" />
              <StatCard num={STATS.sqlitePatterns} label="SQLite 민감 패턴" color="#00ff88" />
            </div>

            <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fit,minmax(300px,1fr))", gap:14 }}>
              {[
                { title:"🖥️ OS 로그·캐시", items:[
                  "Windows: Event Log(36 ID)·Prefetch·WER·PS 히스토리",
                  "Linux: syslog·auth·audit·kern·cron·dpkg·journald",
                  "macOS: unified log·quarantine DB·crash reporter",
                  "보안 키워드 자동 탐지 (CRITICAL/HIGH/MEDIUM)",
                  "증분 수집: mtime + 파일 크기 + 라인수 추적",
                ]},
                { title:"🌐 브라우저 DB·캐시", items:[
                  "Chrome·Edge·Brave·Whale·Opera: History·Cookies·Downloads·Login Data",
                  "Firefox: places.sqlite·cookies.sqlite·logins.json",
                  "Safari: History.db·Quarantine Events DB",
                  "민감 사이트 쿠키 자동 플래그 (gov.kr·bank·paypal)",
                  "URL 위협 패턴 18개: ngrok·Tor·피싱·크립토재킹",
                ]},
                { title:"🛡️ 솔루션 로그 (특히 중요)", items:[
                  "AV/EDR: AhnLab V3·ALYac·CrowdStrike·Defender·Symantec",
                  "IDS/IPS: Snort·Suricata·OSSEC·Wazuh",
                  "WAF: ModSecurity·Fail2ban·SELinux/AppArmor",
                  "웹서버: Apache·Nginx·Tomcat·IIS·HAProxy",
                  "DB: MySQL·PostgreSQL·Redis·ES·MongoDB",
                  "클라우드: AWS·NAVER·Kakao·NHN Cloud",
                  "국내: 전자정부·GnuBoard·더존ERP",
                ]},
                { title:"🔄 증분 수집 스케줄", items:[
                  "P1 [60초]: AV/EDR·WAF·감사로그·SSH",
                  "P2 [5분]: 웹서버·DB·K8s·클라우드",
                  "P3 [15분]: 브라우저·미들웨어·CI/CD",
                  "P4 [1시간]: OS 로그·캐시·VCS",
                  "변경 파일만 처리 (파일크기+mtime+라인수)",
                  "SQLite 상태 DB 영구 저장",
                ]},
              ].map((card, i) => (
                <div key={i} style={{
                  background:"#111827", border:"1px solid #1e2d45",
                  borderRadius:10, padding:16,
                }}>
                  <div style={{ color:"#00d4ff", fontWeight:700, marginBottom:10 }}>{card.title}</div>
                  <ul style={{ paddingLeft:16, margin:0 }}>
                    {card.items.map((item, j) => (
                      <li key={j} style={{ color:"#94a3b8", fontSize:11.5, marginBottom:4 }}>{item}</li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>

            <h3 style={{ color:"#94a3b8", margin:"20px 0 10px", fontSize:"0.9rem" }}>🔍 파서 3종</h3>
            <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fit,minmax(280px,1fr))", gap:12 }}>
              {[
                { name:"EVTXParser", desc:"Windows 이벤트 로그", features:[
                  `${STATS.evtxIds}개 이벤트 ID 자동 분류`, "PS 위험 키워드 탐지 (IEX·mimikatz)",
                  "감사 로그 삭제(EID 1102) → CRITICAL", "wevtutil 텍스트 fallback",
                ]},
                { name:"PCAPParser", desc:"네트워크 패킷 캡처", features:[
                  "tshark 통계: DNS·HTTP 분석", "의심 DNS: ngrok·Tor·pastebin",
                  "스캐너 UA: sqlmap·nikto·masscan", "dpkt 직접 파싱 (선택)",
                ]},
                { name:"SQLiteCacheParser", desc:"브라우저·앱 DB 분석", features:[
                  "주민등록번호 → CRITICAL", "신용카드 번호(PAN) → CRITICAL",
                  "AWS 액세스 키 → CRITICAL", "API키·비밀번호·전화·이메일 → HIGH",
                ]},
              ].map((p, i) => (
                <div key={i} style={{
                  background:"#111827", border:"1px solid #1e2d45",
                  borderRadius:10, padding:14,
                }}>
                  <div style={{ display:"flex", alignItems:"center", gap:8, marginBottom:8 }}>
                    <span style={{ color:"#00d4ff", fontWeight:700, fontSize:13 }}>{p.name}</span>
                    <span style={{ color:"#64748b", fontSize:11 }}>{p.desc}</span>
                  </div>
                  {p.features.map((f,j) => (
                    <div key={j} style={{
                      fontSize:11, color:"#94a3b8", padding:"3px 0",
                      borderBottom:"1px solid rgba(30,45,69,.3)",
                    }}>• {f}</div>
                  ))}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* ── 솔루션 탭 ── */}
        {tab === "solutions" && (
          <div>
            <h2 style={{ color:"#00d4ff", marginBottom:14, fontSize:"1.1rem" }}>
              🛡️ 솔루션 카탈로그 ({STATS.solutions}개 / {STATS.solutionPatterns}패턴)
            </h2>
            <div style={{ display:"flex", gap:8, marginBottom:14, flexWrap:"wrap" }}>
              <input
                value={search}
                onChange={e => setSearch(e.target.value)}
                placeholder="솔루션 검색..."
                style={{
                  background:"#111827", border:"1px solid #1e2d45",
                  borderRadius:6, padding:"6px 12px", color:"#e2e8f0",
                  fontSize:12, width:180,
                }}
              />
              {cats.map(c => (
                <button key={c} onClick={() => setCatFilter(c)} style={{
                  background: catFilter===c ? "rgba(0,212,255,.12)" : "transparent",
                  color: catFilter===c ? "#00d4ff" : "#94a3b8",
                  border: catFilter===c ? "1px solid rgba(0,212,255,.3)" : "1px solid rgba(30,45,69,.5)",
                  borderRadius:5, padding:"4px 10px", cursor:"pointer", fontSize:11,
                }}>{c}</button>
              ))}
            </div>
            <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fill,minmax(280px,1fr))", gap:10 }}>
              {filteredSolutions.map((item, i) => (
                <div key={i} style={{
                  background:"#111827",
                  border: `1px solid ${item.priority===1 ? "rgba(255,59,92,.3)" : item.priority===2 ? "rgba(0,212,255,.2)" : "rgba(30,45,69,.6)"}`,
                  borderRadius:8, padding:"12px 14px",
                  display:"flex", alignItems:"center", justifyContent:"space-between",
                }}>
                  <div>
                    <div style={{ fontWeight:700, fontSize:12.5, color:"#e2e8f0" }}>{item.name}</div>
                    <div style={{ fontSize:10, color:"#64748b", marginTop:3 }}>{item.cat}</div>
                  </div>
                  <div style={{ display:"flex", gap:6, alignItems:"center" }}>
                    <span style={{
                      background: item.priority===1 ? "rgba(255,59,92,.12)" : "rgba(0,212,255,.12)",
                      color: item.priority===1 ? "#ff3b5c" : "#00d4ff",
                      border: `1px solid ${item.priority===1 ? "rgba(255,59,92,.3)" : "rgba(0,212,255,.3)"}`,
                      borderRadius:4, padding:"2px 7px", fontSize:10, fontFamily:"monospace", fontWeight:700,
                    }}>P{item.priority}</span>
                    <span style={{ color:"#a855f7", fontSize:11, fontFamily:"monospace" }}>{item.patterns}패턴</span>
                  </div>
                </div>
              ))}
            </div>
            {filteredSolutions.length === 0 && (
              <div style={{ color:"#64748b", textAlign:"center", padding:40 }}>검색 결과 없음</div>
            )}
          </div>
        )}

        {/* ── 타임라인 탭 ── */}
        {tab === "timeline" && (
          <div>
            <h2 style={{ color:"#00d4ff", marginBottom:16, fontSize:"1.1rem" }}>
              ⏱️ MITRE ATT&CK 타임라인 ({STATS.mitreTechniques}기법 / {STATS.mitreTactics}전술)
            </h2>
            <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fit,minmax(240px,1fr))", gap:10, marginBottom:20 }}>
              {MITRE_TACTICS.map((t, i) => (
                <div key={i} style={{
                  background:"#111827", border:`1px solid ${t.color}33`,
                  borderLeft:`3px solid ${t.color}`, borderRadius:8, padding:"10px 14px",
                }}>
                  <div style={{ color:t.color, fontWeight:700, fontSize:12 }}>{t.tactic}</div>
                  <div style={{ display:"flex", gap:5, marginTop:6, flexWrap:"wrap" }}>
                    {t.techniques.map(tech => (
                      <span key={tech} style={{
                        background:`${t.color}18`, color:t.color,
                        border:`1px solid ${t.color}33`,
                        borderRadius:3, padding:"1px 6px", fontSize:10, fontFamily:"monospace",
                      }}>{tech}</span>
                    ))}
                  </div>
                </div>
              ))}
            </div>

            <h3 style={{ color:"#94a3b8", marginBottom:10, fontSize:"0.9rem" }}>🎯 공격 시나리오 탐지 (APT 체인)</h3>
            <div style={{ display:"flex", flexDirection:"column", gap:10 }}>
              {[
                { name:"웹 앱 침해 → 데이터 유출", chain:["Initial Access","Execution","Collection","Exfiltration"], risk:"CRITICAL", conf:"80%" },
                { name:"무차별대입 → 권한상승 → 지속성", chain:["Credential Access","Privilege Escalation","Persistence"], risk:"CRITICAL", conf:"90%" },
                { name:"랜섬웨어 공격", chain:["Initial Access","Defense Evasion","Impact"], risk:"CRITICAL", conf:"67%" },
                { name:"내부 자격증명 탈취", chain:["Credential Access","Lateral Movement"], risk:"HIGH", conf:"85%" },
                { name:"APT 지속적 위협 행위자", chain:["Initial Access","Persistence","Discovery","Lateral Movement"], risk:"CRITICAL", conf:"75%" },
              ].map((s, i) => {
                const rColor = s.risk==="CRITICAL" ? "#ff3b5c" : "#ff6b35";
                return (
                  <div key={i} style={{
                    background:"#111827", border:`1px solid ${rColor}33`,
                    borderLeft:`3px solid ${rColor}`, borderRadius:8, padding:"12px 16px",
                    display:"flex", alignItems:"center", gap:12, flexWrap:"wrap",
                  }}>
                    <span style={{
                      background:`${rColor}15`, color:rColor,
                      border:`1px solid ${rColor}33`, borderRadius:4,
                      padding:"2px 8px", fontSize:10, fontFamily:"monospace", fontWeight:700,
                    }}>{s.risk}</span>
                    <span style={{ fontWeight:700, fontSize:12.5 }}>{s.name}</span>
                    <div style={{ display:"flex", gap:6, flexWrap:"wrap", flex:1 }}>
                      {s.chain.map(tactic => {
                        const info = MITRE_TACTICS.find(t => t.tactic === tactic);
                        const c = info?.color || "#64748b";
                        return (
                          <span key={tactic} style={{
                            background:`${c}18`, color:c, border:`1px solid ${c}33`,
                            borderRadius:4, padding:"2px 8px", fontSize:10,
                          }}>{tactic}</span>
                        );
                      })}
                    </div>
                    <span style={{ color:"#64748b", fontSize:11 }}>신뢰도 {s.conf}</span>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* ── 에이전트 탭 ── */}
        {tab === "agents" && (
          <div>
            <h2 style={{ color:"#00d4ff", marginBottom:16, fontSize:"1.1rem" }}>
              🤖 AI 에이전트 A1~A16
            </h2>
            <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fill,minmax(300px,1fr))", gap:10 }}>
              {AGENTS.map((a, i) => {
                const typeColor = {
                  code:"#00d4ff", dast:"#ff6b35", network:"#a855f7",
                  container:"#00ff88", forensic:"#ff3b5c",
                }[a.type];
                const isNew = a.type === "forensic";
                return (
                  <div key={i} style={{
                    background:"#111827",
                    border:`1px solid ${isNew ? "rgba(255,59,92,.35)" : "rgba(30,45,69,.6)"}`,
                    borderRadius:8, padding:"12px 14px",
                    position:"relative",
                  }}>
                    {isNew && (
                      <span style={{
                        position:"absolute", top:-8, right:10,
                        background:"#ff3b5c", color:"#fff",
                        fontSize:9, fontWeight:700, padding:"1px 6px", borderRadius:10,
                      }}>v7.1 신규</span>
                    )}
                    <div style={{ display:"flex", alignItems:"center", gap:8 }}>
                      <span style={{
                        background:`${typeColor}18`, color:typeColor,
                        border:`1px solid ${typeColor}33`, borderRadius:4,
                        padding:"3px 8px", fontSize:11, fontFamily:"monospace", fontWeight:700,
                      }}>{a.id}</span>
                    </div>
                    <div style={{ fontSize:12, color:"#94a3b8", marginTop:6 }}>{a.name}</div>
                    <div style={{ fontSize:10, color:typeColor, marginTop:4, textTransform:"uppercase", letterSpacing:1 }}>
                      {a.type}
                    </div>
                  </div>
                );
              })}
            </div>

            <div style={{ marginTop:20, background:"#111827", border:"1px solid #1e2d45", borderRadius:10, padding:16 }}>
              <div style={{ color:"#00d4ff", fontWeight:700, marginBottom:10 }}>🔗 A14~A16 교차 검증 로직</div>
              <div style={{ display:"grid", gridTemplateColumns:"repeat(auto-fit,minmax(260px,1fr))", gap:12 }}>
                {[
                  { title:"A14 Forensic Guard", items:[
                    "OS/브라우저/솔루션 로그 통합 수집",
                    "MITRE ATT&CK 타임라인 생성",
                    "코드 취약점 ↔ 포렌식 결과 교차 검증",
                    "5가지 상관관계 규칙 (SQLi·브루트포스·유출 등)",
                    "HTML 보고서 자동 생성",
                  ]},
                  { title:"A15 Cache Analyzer", items:[
                    "임시 파일 악성 패턴 탐지 (7가지)",
                    "브라우저 SQLite DB 민감정보 (주민번호·카드)",
                    "캐시 디렉토리 파일 목록·크기 통계",
                    "Finding → 표준 형식 변환",
                  ]},
                  { title:"A16 Threat Intel Fusion", items:[
                    "글로벌 33개국 CVE 피드 증분 수집",
                    "CISA KEV 악용 확인 취약점 교차 검증",
                    "KISA 경보단계 → KR Risk Score 자동 반영",
                    "정부기관 최신 보안 공지 수집",
                    "위험도 재계산 (심각 경보 시 CVSS × 1.35)",
                  ]},
                ].map((card, i) => (
                  <div key={i} style={{
                    background:"rgba(255,59,92,.04)",
                    border:"1px solid rgba(255,59,92,.2)",
                    borderRadius:8, padding:12,
                  }}>
                    <div style={{ color:"#ff3b5c", fontWeight:700, marginBottom:8 }}>{card.title}</div>
                    {card.items.map((item, j) => (
                      <div key={j} style={{
                        fontSize:11, color:"#94a3b8", padding:"3px 0",
                        borderBottom:"1px solid rgba(30,45,69,.3)",
                      }}>• {item}</div>
                    ))}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

      </div>

      {/* 푸터 */}
      <div style={{
        borderTop:"1px solid #1e2d45", padding:"12px 28px",
        display:"flex", justifyContent:"space-between", alignItems:"center",
        fontSize:11, color:"#64748b", flexWrap:"wrap", gap:6,
      }}>
        <span>NextSAST v7.1.0 | 국가기록원 기록관리교육센터</span>
        <div style={{ display:"flex", gap:16 }}>
          {[
            [`${STATS.ultraRules}규칙/${STATS.ultraPatterns}패턴`, "#00d4ff"],
            [`${STATS.solutions}개 솔루션`, "#a855f7"],
            [`${STATS.agents}개 에이전트`, "#ffd700"],
            [`${STATS.tests} tests ✅`, "#00ff88"],
          ].map(([t,c], i) => (
            <span key={i} style={{ color:c, fontFamily:"monospace" }}>{t}</span>
          ))}
        </div>
      </div>
    </div>
  );
}
