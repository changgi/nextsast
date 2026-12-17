/*!
 * KO/EN bilingual switch — dictionary overlay, zero network requests.
 * Add:  <script src="/i18n.js" data-theme="dark" defer></script>
 * Read: ?lang=en  ·  Toggle: fixed pill (KO | EN), bottom-left.
 * Dictionary keys are the Korean strings as rendered; values are the English edition.
 * Optional inline markup (<b>, <em>) is allowed in values; everything else is plain text.
 */
(function () {
  'use strict';

  var DICT = {
"1,034 통과 · 2 스킵": "1,034 passed · 2 skipped",
"1080×1080 · 같은 편집 체계로 다시 그렸습니다.": "1080×1080, redrawn in the same editorial system.",
"154 (Ultra 135 + 멀티언어 19)": "154 (135 Ultra + 19 multilingual)",
"24개 언어 스캔": "24-language scanning",
"294개": "294",
"8개 통합": "8 integrated",
"A1부터 A21까지. A19는 Claude API Guardian으로 코드와 룰을 감시합니다.": "A1 through A21; A19 is Claude API Guardian, watching code and rules.",
"AI 에이전트": "AI agents",
"AI 에이전트 21개": "21 AI agents",
"CVE 소스": "CVE sources",
"Claude 웹세션 산출물을 정리한 공개 아카이브입니다. 원본 저장소 changgi/nextsast, GitHub Pages의 docs/로 게시합니다.": "A public archive of Claude web-session output. Source repository changgi/nextsast, published from docs/ on GitHub Pages.",
"GitHub Actions 자체 스캔": "GitHub Actions self-scan",
"GitHub 저장소": "GitHub repository",
"HTTP API": "HTTP APIs",
"ISMS-P 2023 99개 통제": "99 ISMS-P 2023 controls",
"ISMS-P 2023 통제 99개, KISA 가이드 17개, PQC 권고를 결과에 붙입니다.": "99 ISMS-P 2023 controls, 17 KISA guide items and PQC guidance attached to each result.",
"ISMS-P 매핑": "ISMS-P mapping",
"KISA 17 · PQC 권고": "17 KISA · PQC guidance",
"Linux · macOS · Windows · Docker": "Linux · macOS · Windows · Docker",
"NVD·CISA KEV·CIRCL·KISA KNVD·CVE.org·OSV·CVEDetails·Snyk, 8개 소스를 한 판정으로 모읍니다.": "Eight sources — NVD, CISA KEV, CIRCL, KISA KNVD, CVE.org, OSV, CVEDetails and Snyk — resolve into one verdict.",
"NextSAST v7.1": "NextSAST v7.1",
"NextSAST 카드 1": "NextSAST card 1",
"NextSAST 카드 2": "NextSAST card 2",
"NextSAST 카드 3": "NextSAST card 3",
"NextSAST 카드 4": "NextSAST card 4",
"NextSAST 카드 5": "NextSAST card 5",
"NextSAST 카드 6": "NextSAST card 6",
"NextSAST 카드 7": "NextSAST card 7",
"NextSAST 카드 8": "NextSAST card 8",
"NextSAST는 24개 언어를 스캔하는 정적 분석 엔진에 CVE 8개 소스와 ISMS-P 99개 통제 매핑, 포렌식·DAST·SBOM 모듈을 붙인 플랫폼입니다. Ultra 룰 154개, HTTP API 213개, AI 에이전트 21개, 테스트 1,034개가 저장소 안에서 돌아갑니다.": "NextSAST pairs a static-analysis engine for 24 languages with eight CVE sources, ISMS-P mapping for 99 controls, and forensic, DAST and SBOM modules. Inside the repository: 154 Ultra rules, 213 HTTP APIs, 21 AI agents and 1,034 passing tests.",
"OmniCVE Fusion": "OmniCVE Fusion",
"README 전문": "Full README",
"SAST 룰": "SAST rules",
"Ultra 룰 135개와 멀티언어 룰 19개. IaC·컨테이너·시크릿 룰셋을 함께 씁니다.": "135 Ultra rules plus 19 multilingual rules, together with IaC, container and secret rule sets.",
"samples/와 tests/의 키는 스캐너 자체 검증용 더미 값이며 실제 자격증명이 아닙니다. 실제 환경변수는 .env.example을 복사해 채웁니다. 이 저장소는 public입니다.": "Keys in samples/ and tests/ are dummy values for the scanner's own self-tests, not real credentials. Copy .env.example for real environment variables. This repository is public.",
"v7.1 · 송창기 아카이브": "v7.1 · Changgi archive",
"© 2026 송창기 · 공개 아카이브 저장소": "© 2026 Changgi Song · public archive repository",
"결과를 SARIF 2.1.0, CycloneDX SBOM·AI-BOM, VEX 1.6으로 남깁니다.": "Results recorded as SARIF 2.1.0, CycloneDX SBOM/AI-BOM and VEX 1.6.",
"공개 아카이브 저장소": "Public archive repository",
"공개 전 점검": "Pre-release check",
"구성요소": "Components",
"구조": "Structure",
"구조도 3장": "Architecture in three diagrams",
"구조와 규모": "Structure and scale",
"국가 가이드": "National guidance",
"규격 보기": "See the spec",
"기능": "Features",
"더미 키와 공개 범위": "Dummy keys and publication scope",
"루트킷 탐지와 바이러스토탈 연동, 네트워크·DAST 모듈까지 부가 분석을 붙입니다.": "Extra analysis on top: rootkit detection, VirusTotal integration, network and DAST modules.",
"변경 이력": "Change log",
"본문으로 건너뛰기": "Skip to content",
"설치와 첫 스캔": "Install and first scan",
"송창기 · Archive": "Changgi Song · Archive",
"쇼케이스 v2.0.0 · 최종 갱신 2026-12-11": "Showcase v2.0.0 · last updated 2026-12-11",
"수치": "Value",
"스캔 결과": "Scan results",
"실측 규모": "Measured scale",
"실행": "Run",
"실행 안내": "How to run",
"언어": "Languages",
"엔진·에이전트·증적 형식이 한 저장소에 있습니다.": "Engine, agents and evidence formats in one repository.",
"영역": "Area",
"이 페이지는 docs/의 정적 쇼케이스입니다. 저장소를 클론한 뒤 03의 명령과 README.md 절차를 그대로 따르면 됩니다.": "This page is the static showcase in docs/. Clone the repository, then follow the commands in 03 and the steps in README.md.",
"인스타그램 카드 8장": "Instagram cards · 8",
"저장소 · 문서": "Repository · Docs",
"저장소 구조": "Repository",
"정적 애플리케이션 보안 테스팅(SAST) 플랫폼": "Static application security testing (SAST) platform",
"제품군 G4 · 개발·데이터 유틸 — 소스코드 보안": "Suite G4 · Developer & data utilities — Source security",
"제품군 지도 218점": "Product map · 218 entries",
"주요 섹션": "Main sections",
"증적 형식": "Evidence formats",
"증적·표준": "Evidence · standards",
"출처 · 고지": "Source · notice",
"취약점 상태": "Vulnerability status",
"취약점을 찾는 데서,": "From finding flaws,",
"컴플라이언스": "Compliance",
"탐지에서 컴플라이언스까지": "From detection to compliance",
"터미널": "Terminal",
"테스트": "Tests",
"테스트 통과": "Tests passing",
"파일": "Files",
"파일 294개 · Python 76,231줄": "294 files · 76,231 lines of Python",
"판단과 증적으로.": "to judgment and evidence.",
"포렌식·DAST": "Forensics · DAST",
"항목": "Item",
"형식·기준": "Format · standard",
/* 2026-12-15 첫 화면·실측·처리 위치·밝은 종이 추가 */
"실측": "Measured",
"로컬 실행": "Runs locally",
"밝은 종이": "Light paper",
"어두운 화면": "Dark screen",
"소스코드를 인수하는 담당자 · 정적 분석 · v7.1": "For the people who take code over · static analysis · v7.1",
"받은 코드가 안전한지,": "Whether the code you were handed is safe,",
"어디부터 고칠지까지.": "and where to start fixing it.",
"외주든 자체 개발이든, 코드를 넘겨받으면": "Whether it was outsourced or built in house, once code is handed over",
"결함을 찾고 조치 순서를 정하는 일": "finding the flaws and deciding the order to fix them",
"이 먼저입니다. NextSAST는 소스코드를 PC 안에서 정적 분석해 결함을 찾고, KISA·OWASP·ISMS-P 기준에 매핑해 조치 순서와 증적(SARIF·SBOM·VEX·감사로그)까지 남깁니다. 24개 언어, 룰 171개(Ultra 135), 에이전트 21개가 한 저장소에서 돕니다.": "comes first. NextSAST runs a static analysis of the source on your own PC, maps every finding to KISA, OWASP and ISMS-P, and leaves the fix order with its evidence (SARIF, SBOM, VEX, audit log). 24 languages, 171 rules (135 Ultra) and 21 agents in one repository.",
"실측 보기": "See the measurements",
"지금 하는 방식과 이 도구를 쓴 뒤의 방식": "The way it is done now, and the way it goes with this tool",
"지금": "Today",
"결함 목록을 받아 엑셀로 옮기고 담당자에게 다시 물어본다": "findings arrive as a list, move into a spreadsheet, and someone has to be asked again",
"여기서는": "Here",
"결함마다 기준·조치 순서·근거가 붙어 나온다": "every finding comes with its standard, fix order and evidence",
"어떤 점검을 했는지 증적을 따로 만든다": "the evidence of what was checked is built separately",
"SARIF·SBOM·VEX·감사로그가 한 번에 남는다": "SARIF, SBOM, VEX and an audit log are written at once",
"인터넷 되는 PC에서만 도구를 돌린다": "the tool only runs on a PC that has internet",
"코드가 PC 밖으로 나가지 않고 로컬에서 끝난다": "the code never leaves the PC and the run finishes locally",
"수작업 소요 시간은 재지 않았습니다 — 위 비교는 과정 비교이고, 잰 숫자는 01 / 실측에만 적었습니다.": "Manual work time was not measured — the rows above compare steps; measured numbers live only in 01 / MEASURED.",
"샘플 검출": "Sample findings",
"01 / 실측": "01 / MEASURED",
"잰 것만 숫자로": "Only what was measured",
"표본·측정 조건·한계를 같이 적습니다. 놓친 것도 같이 적습니다.": "Sample, conditions and limits sit with every number. What was missed is written too.",
"항목 · 표본/조건": "Item · sample/conditions",
"측정값": "Measured",
"한계 · 가정": "Limit · assumption",
"샘플 스캔 검출": "Findings on the sample set",
"표본 · 저장소 samples/ 14파일(합성 취약 코드 8 · 설정 6) / 조건 · 기본 룰셋 276개, 에이전트 끔, 이 PC": "Sample · 14 files in samples/ (8 synthetic vulnerable sources, 6 config files) / conditions · 276 default rules, agents off, this PC",
"257건 · 88.1초": "257 · 88.1s",
"한계": "Limit",
"· 합성 샘플입니다. 실제 기관 코드의 성능을 보증하지 않습니다": "· synthetic samples; this does not guarantee performance on a real agency codebase",
"파일 단위 재현율": "File-level recall",
"같은 실행 · 취약한 파일 14개 중 1건 이상 검출된 파일": "Same run · files with at least one finding, out of the 14 vulnerable files",
"9/14 · 64.3%": "9/14 · 64.3%",
"미탐": "Missed",
"· Go · C# · GraphQL · Dockerfile · CI yml 5개는 규칙이 없어 놓쳤습니다": "· five files (Go, C#, GraphQL, Dockerfile, CI yml) were missed because there is no rule for them yet",
"표본 · 저장소 전체 pytest 1,036건": "Sample · the whole pytest suite, 1,036 cases",
"1,032 통과 · 2 실패": "1,032 passed · 2 failed",
"환경": "Environment",
"· 실패 2건은 외부 도구 bandit이 이 PC에 없어서 생긴 것이고, 코드 결함으로 보이지 않습니다 · 2건 건너뜀 · 113.8초": "· the two failures come from the external bandit binary missing on this PC, not from a code defect · 2 skipped · 113.8s",
"규칙 · 인터페이스": "Rules · interfaces",
"표본 · 저장소 정적 집계와 스캔 메타데이터": "Sample · static count of the repository and the scan metadata",
"룰 171 · API 213": "171 rules · 213 APIs",
"· 셈 기준은 저장소 문서고, 룰의 품질을 따로 채점하지는 않았습니다": "· counted from the repository documents; the quality of the rules was not scored separately",
"오탐(과잉 검출)": "False positives",
"표본 · 같은 14파일": "Sample · the same 14 files",
"재지 않음": "Not measured",
"· 정상 코드에서 잘못 잡는 비율은 이번에 재지 않았습니다 — 다음에 정상 샘플을 넣어 잽니다": "· how often clean code is flagged was not measured this time; clean samples go in next",
"좁은 화면 가로 넘침": "Narrow-screen overflow",
"조건 · 390×844 한 기기": "Conditions · one 390×844 device",
"· 여러 단말의 글꼴 크기·확대 설정은 재지 않았습니다": "· font sizes and zoom settings on other devices were not measured",
"측정일 2026-12-15 · 이 작업 환경(Linux, 파이썬 3.12) · 같은 저장소 커밋. 스캔은": "Measured 2026-12-15 · this work environment (Linux, Python 3.12) · the same repository commit. The scan ran with",
"에이전트와 인텔 수집을 끈 기본 룰셋": "the default rule set, agents and intel collection off,",
"으로 돌렸습니다. 같은 조건이면 같은 숫자가 나오도록 명령과 산출물(JSON 보고서)을 남겼습니다.": "so the same conditions give the same numbers; the command and its output (a JSON report) were kept.",
"02 / 로컬": "02 / LOCAL",
"코드가 PC 밖으로 나가지 않습니다": "The code does not leave the PC",
"망분리에서 무엇이 되고, 무엇이 안 되는지": "What works on an air-gapped machine, and what does not",
"PC 안에서 끝남": "Finishes on this PC",
"네트워크 없음": "No network",
"스캔": "Scan",
"규칙 엔진이 로컬에서 계산 — 스캔 경로에 외부 호출 없음": "the rule engine computes locally — no external call on the scan path",
"판단": "Judgement",
"에이전트도 규칙 기반 — 모델 호출 0건": "the agents are rule based too — zero model calls",
"증적": "Evidence",
"SARIF·SBOM·VEX·감사로그를 로컬 파일로": "SARIF, SBOM, VEX and the audit log as local files",
"결과": "Result",
"같은 입력이면 같은 결과 — 로컬 모델(Ollama·vLLM) 없이도 동작": "same input, same result — it runs without a local model (Ollama, vLLM)",
"밖으로 나가는 것": "What leaves",
"켤 때만": "Only when switched on",
"CVE 인텔": "CVE intel",
"8개 소스 수집은 intel 명령을 켤 때만": "the eight sources are collected only when the intel command is used",
"바이러스토탈": "VirusTotal",
"파일 해시 조회를 켤 때만": "hash lookups only when switched on",
"기본 스캔": "Default scan",
"위 두 가지를 빼면 전송 0바이트": "with those two off, 0 bytes are sent",
"망분리에서 쓰는 길": "The air-gap route",
"· 저장소를 반입해 install.sh 로 설치하고 scan 만 돌리면 인텔 수집 때문에 막히는 일이 없습니다. 외부 도구(bandit 등)는 미리 같이 반입해야 하며, 없으면 그 항목만 건너뜁니다 — 위 실측의 실패 2건이 그 예입니다.": "· bring the repository in, install with install.sh and run scan only — intel collection will not block you. External tools (bandit and the like) have to be brought in with it; without them only those items are skipped, as the two failures in the measurements above show.",
"이 페이지는 docs/의 정적 쇼케이스입니다. 저장소를 클론한 뒤 05의 명령과 README.md 절차를 그대로 따르면 됩니다.": "This page is the static showcase in docs/. Clone the repository and follow the commands in 05 and the steps in README.md.",
"171 (Ultra 135 + 멀티언어 19 + IaC·시크릿)": "171 (135 Ultra + 19 multi-language + IaC and secret rules)",
"1,032 통과 · 2 실패(bandit 미설치) · 2 스킵": "1,032 passed · 2 failed (bandit not installed) · 2 skipped",
};
  var RULES = [];
  var TITLE_EN = "NextSAST v7.1 — Static application security testing (SAST) platform";
  var SITE_CSS = "";

  var KO = /[\uac00-\ud7af]/;
  var script = document.currentScript || document.querySelector('script[src*="i18n.js"]');
  var theme = (script && script.dataset && script.dataset.theme) || 'dark';
  var useBlocks = !(script && script.dataset && script.dataset.blocks === 'off');
  // Server-rendered React (Next.js) hydrates on load; touching the DOM before that
  // makes React throw removeChild errors. Sites set data-when="load" to translate after it.
  var whenLoad = !!(script && script.dataset && script.dataset.when === 'load') || window.__I18N_WHEN__ === 'load';

  var params;
  try { params = new URLSearchParams(location.search); } catch (e) { params = null; }

  /* ── 접속 환경 자동 언어 (2026-12-08) ──────────────────────────────────────
     우선순위: ① ?lang=ko|en  ② KO|EN 을 직접 눌러 저장한 localStorage  ③ 자동 판별.
     시간대가 Asia/Seoul 이거나 브라우저 언어가 ko* 이면 한국어, 그 외(해외 시간대 +
     비한국어 브라우저)면 영어. 외부 네트워크 요청 없음 — Intl·localStorage 만 쓴다. */
  var LKEY = 'ls-lang:' + (location.pathname.split('/')[1] || 'root');
  var qLang = '', savedLang = '';
  try { qLang = String((params && params.get('lang')) || '').toLowerCase(); } catch (e) { qLang = ''; }
  try { savedLang = String(localStorage.getItem(LKEY) || '').toLowerCase(); } catch (e) { savedLang = ''; }

  function autoLang() {
    try {
      var tz = '';
      try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { tz = ''; }
      var nl = ((navigator.languages && navigator.languages[0]) || navigator.language || '').toLowerCase();
      if (tz === 'Asia/Seoul' || nl.indexOf('ko') === 0) return 'ko';
    } catch (e) { /* noop */ }
    return 'en';
  }

  var LANG = (qLang === 'ko' || qLang === 'en') ? qLang
           : (savedLang === 'ko' || savedLang === 'en') ? savedLang
           : autoLang();
  var isEN = LANG === 'en';

  /* 자동으로 정한 언어도 주소에 반영한다 — 일부 앱 스크립트가 ?lang= 을 직접 읽어
     데이터 라벨·영문 스냅샷을 고르기 때문(예: regional-balance-finder·semi-dashboard).
     방문 기록을 늘리지 않도록 replaceState 로만 바꾼다. */
  if (!qLang) {
    try {
      var u0 = new URL(location.href);
      u0.searchParams.set('lang', LANG);
      history.replaceState(null, '', u0.pathname + (u0.search || '') + u0.hash);
    } catch (e) { /* noop */ }
  }

  /* KO|EN 을 직접 누르면 그 선택을 저장한다 — 해외에서도 한국어로 고정되고 다음 방문에도 유지된다 */
  document.addEventListener('click', function (ev) {
    var a = ev.target && ev.target.closest ? ev.target.closest('.ls a[lang], #lang-switch a[lang]') : null;
    if (!a) return;
    var v = String(a.getAttribute('hreflang') || a.getAttribute('lang') || '').toLowerCase();
    if (v !== 'ko' && v !== 'en') return;
    try { localStorage.setItem(LKEY, v); } catch (e) { /* noop */ }
  }, true);

  function norm(s) {
    return String(s == null ? '' : s).replace(/\s+/g, ' ').trim();
  }
  function lookup(s) {
    var k = norm(s);
    if (!k || !KO.test(k)) return null;
    return Object.prototype.hasOwnProperty.call(DICT, k) ? DICT[k] : null;
  }

  /* Dynamic strings (counts, dates) — a short ordered rule list per site. */
  function ruleify(s) {
    if (!KO.test(s)) return null;
    var out = s;
    for (var i = 0; i < RULES.length; i++) {
      try { out = out.replace(new RegExp(RULES[i][0], RULES[i][1] || 'g'), RULES[i][2]); } catch (e) { /* 규칙 정규식이 깨져도 번역은 계속한다 */ }
    }
    return KO.test(out) || out === s ? null : out;
  }

  var ATTRS = ['placeholder', 'aria-label', 'title', 'alt', 'aria-description'];

  function applyAttrs(root) {
    var els = root.querySelectorAll('[placeholder],[aria-label],[title],[alt],[aria-description]');
    for (var i = 0; i < els.length; i++) {
      var el = els[i], a, v, t;
      for (var j = 0; j < ATTRS.length; j++) {
        a = ATTRS[j]; v = el.getAttribute(a);
        if (!v || !KO.test(v)) continue;
        t = lookup(v) || ruleify(v);
        if (t != null) el.setAttribute(a, t);
      }
    }
  }

  function applyTextNodes(root) {
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
    var jobs = [], n, t, r;
    while ((n = walker.nextNode())) {
      if (!n.nodeValue || !KO.test(n.nodeValue)) continue;
      t = lookup(n.nodeValue);
      if (t != null) { jobs.push([n, t, 1]); continue; }
      r = ruleify(n.nodeValue);
      if (r != null) jobs.push([n, r, 0]);
    }
    for (var i = 0; i < jobs.length; i++) {
      if (!jobs[i][2]) { jobs[i][0].nodeValue = jobs[i][1]; continue; }
      var raw = jobs[i][0].nodeValue;
      var lead = (raw.match(/^\s*/) || [''])[0];
      var trail = (raw.match(/\s*$/) || [''])[0];
      jobs[i][0].nodeValue = lead + jobs[i][1] + trail;
    }
  }

  /* Block pass: a paragraph whose Korean text is split by inline markup (<b>, <br>, <em>)
     is matched as a whole against the dictionary. Interactive or media descendants are
     never replaced, so links, buttons, images and players keep working. */
  var BLOCK_SEL = 'h1,h2,h3,h4,h5,h6,p,li,td,th,summary,figcaption,dt,dd,blockquote,caption,label,span,div,strong,em,b,small';
  var GUARD = 'a,button,input,select,textarea,img,svg,video,iframe,audio,[role="button"],[onclick]';

  function applyBlocks(root) {
    var els = root.querySelectorAll(BLOCK_SEL), i, el, t;
    for (i = 0; i < els.length; i++) {
      el = els[i];
      if (el.children.length === 0) continue;
      if (!KO.test(el.textContent)) continue;
      // Only paragraphs that are *split* by inline markup (own text + element children)
      // are block-replaced. A container whose Korean all lives in one styled child
      // (e.g. <div class="ph"><i></i><b>실측 규모</b></div>) keeps its structure and is
      // translated at the text-node level instead.
      var ownKo = false;
      for (var cn = el.firstChild; cn; cn = cn.nextSibling) {
        if (cn.nodeType === 3 && KO.test(cn.nodeValue)) { ownKo = true; break; }
      }
      if (!ownKo) continue;
      t = lookup(el.innerText) || lookup(el.textContent) || ruleify(el.innerText);
      if (t == null) continue;
      // A block that contains links or buttons is replaced only when the EN edition
      // carries its own <a> markup (interactive parts would otherwise be lost).
      if (el.querySelector(GUARD) && t.indexOf('<a ') === -1) continue;
      el.innerHTML = t;  // nextsast:ignore — 번역 사전의 정적 문구(사용자 입력 아님)
    }
  }

  function applyAll() {
    if (useBlocks) applyBlocks(document.body);
    applyTextNodes(document.body);
    applyAttrs(document.body);
    if (TITLE_EN && document.title !== TITLE_EN) document.title = TITLE_EN;
    document.documentElement.lang = 'en';
  }

  // ── Toggle pill ────────────────────────────────────────────────────────────
  var CSS = '' +
    '#lang-switch{position:fixed;left:12px;bottom:12px;z-index:2147483000;display:flex;align-items:center;' +
    'gap:2px;padding:3px;border-radius:999px;border:1px solid var(--ls-line);background:var(--ls-bg);' +
    '-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px);box-shadow:0 6px 22px rgba(0,0,0,.28);' +
    'font:700 12px/1 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Apple SD Gothic Neo","Malgun Gothic",sans-serif;' +
    'letter-spacing:.04em}' +
    '#lang-switch .ls-sep{width:1px;height:16px;background:var(--ls-line)}' +
    '#lang-switch a{display:inline-flex;align-items:center;justify-content:center;min-width:44px;height:44px;' +
    'border-radius:999px;color:var(--ls-dim);text-decoration:none;transition:background-color .18s,color .18s}' +
    '#lang-switch a:hover{color:var(--ls-ink);background:var(--ls-hover)}' +
    '#lang-switch a:focus-visible{outline:2px solid var(--ls-focus);outline-offset:2px}' +
    '#lang-switch a[aria-current="true"]{background:var(--ls-on);color:var(--ls-onink)}' +
    '#lang-switch[data-theme="dark"]{--ls-bg:rgba(16,20,30,.82);--ls-line:rgba(255,255,255,.18);--ls-ink:#f8fafc;' +
    '--ls-dim:#c8d1e0;--ls-hover:rgba(255,255,255,.10);--ls-on:#e2e8f0;--ls-onink:#0b1220;--ls-focus:#7dd3fc}' +
    '#lang-switch[data-theme="light"]{--ls-bg:rgba(255,255,255,.88);--ls-line:rgba(15,23,42,.16);--ls-ink:#0f172a;' +
    '--ls-dim:#3f4a5c;--ls-hover:rgba(15,23,42,.06);--ls-on:#0f172a;--ls-onink:#ffffff;--ls-focus:#0ea5e9}' +
    '@media print{#lang-switch{display:none}}';

  function hrefFor(lang) {
    var u;
    try { u = new URL(location.href); } catch (e) { return lang === 'en' ? '?lang=en' : '?'; }
    /* KO 도 ?lang=ko 로 남긴다 — 해외 접속자가 링크를 복사·북마크해도 한국어로 고정된다 */
    u.searchParams.set('lang', lang === 'en' ? 'en' : 'ko');
    return u.pathname + (u.search || '') + u.hash;
  }

  function buildToggle() {
    if (document.getElementById('lang-switch')) return;
    var st = document.createElement('style');
    st.textContent = CSS + SITE_CSS;
    document.head.appendChild(st);
    var box = document.createElement('div');
    box.id = 'lang-switch';
    box.setAttribute('data-theme', theme);
    box.setAttribute('role', 'group');
    box.setAttribute('aria-label', isEN ? 'Language' : '언어 / Language');
    box.innerHTML =  // nextsast:ignore — 번역 사전의 정적 문구(사용자 입력 아님)
      '<a href="' + hrefFor('ko').replace(/"/g, '%22') + '" lang="ko" hreflang="ko"' + (isEN ? '' : ' aria-current="true"') + '>KO</a>' +
      '<span class="ls-sep" aria-hidden="true"></span>' +
      '<a href="' + hrefFor('en').replace(/"/g, '%22') + '" lang="en" hreflang="en"' + (isEN ? ' aria-current="true"' : '') + '>EN</a>';
    document.body.appendChild(box);
  }

  function start() {
    buildToggle();
    if (!isEN) return;
    applyAll();
    // dynamic content (React views, hub-nav, tab panels) — re-apply as it appears
    var pending = false;
    var obs = new MutationObserver(function () {
      if (pending) return;
      pending = true;
      setTimeout(function () { pending = false; applyAll(); }, 40);
    });
    obs.observe(document.body, { childList: true, subtree: true, characterData: true });
    // Heavy dashboards stream panels in for several seconds after hydration; keep
    // sweeping for a while so no panel is left in the source language.
    var sweeps = 0;
    var timer = setInterval(function () {
      applyAll();
      if (++sweeps >= 30) clearInterval(timer);
    }, 400);
  }

  function boot() {
    var delay = Number((script && script.dataset && script.dataset.delay) || window.__I18N_DELAY__ || 0);
    if (delay > 0) setTimeout(start, delay);
    else start();
  }
  function afterLoad() {
    var d = Number((script && script.dataset && script.dataset.delay) || 150);
    setTimeout(start, d > 0 ? d : 150);
  }
  if (document.readyState === 'complete') { whenLoad ? afterLoad() : boot(); }
  else if (whenLoad) window.addEventListener('load', afterLoad);
  else if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();