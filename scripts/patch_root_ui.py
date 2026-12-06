#!/usr/bin/env python3
"""루트 / 페이지를 완전한 스캔 UI로 교체"""
import re, os

ROOT_HTML = r'''    @app.get("/", include_in_schema=False)
    async def root_home():
        import pathlib as _pl
        html = """<!DOCTYPE html>
<html lang="ko"><head>
<meta charset="UTF-8">
<title>NextSAST v7.1.0 — 보안 점검</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#05080f;--bg2:#0d1220;--bg3:#111827;--border:#1e2d45;
      --blue:#00d4ff;--green:#00ff88;--orange:#ff6b35;--red:#ff3b5c;
      --purple:#a855f7;--yellow:#ffd700;--text:#e2e8f0;--dim:#64748b}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'Segoe UI',sans-serif;padding:0;min-height:100vh}
/* 헤더 */
.header{background:var(--bg2);border-bottom:1px solid var(--border);padding:14px 28px;
  display:flex;align-items:center;gap:12px;position:sticky;top:0;z-index:100}
.logo{font-size:1.4rem;font-weight:900;color:var(--blue);font-family:monospace;letter-spacing:-1px}
.ver{background:rgba(0,212,255,.12);color:var(--blue);border:1px solid rgba(0,212,255,.3);
  padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700}
.nav{display:flex;gap:6px;margin-left:auto}
.nav a{color:var(--dim);font-size:12px;padding:5px 12px;border-radius:6px;text-decoration:none;border:1px solid transparent}
.nav a:hover{color:var(--text);background:var(--bg3);border-color:var(--border)}
/* 메인 레이아웃 */
.main{display:grid;grid-template-columns:320px 1fr;height:calc(100vh - 49px)}
/* 사이드바 */
.sidebar{background:var(--bg2);border-right:1px solid var(--border);padding:20px;overflow-y:auto}
.sidebar h3{font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px;margin-bottom:12px}
.scan-box{background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:16px}
.scan-box label{font-size:12px;color:var(--dim);display:block;margin-bottom:6px}
.path-input{width:100%;background:var(--bg2);border:1px solid var(--border);color:var(--text);
  padding:9px 12px;border-radius:6px;font-size:12px;outline:none}
.path-input:focus{border-color:var(--blue)}
.scan-options{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:10px 0}
.opt{background:var(--bg2);border:1px solid var(--border);border-radius:6px;padding:8px 10px;cursor:pointer}
.opt.active{border-color:var(--blue);background:rgba(0,212,255,.05)}
.opt label{font-size:11px;color:var(--dim);cursor:pointer}
.opt span{font-size:12px;font-weight:700;color:var(--text);display:block;margin-top:2px}
.btn-scan{width:100%;background:var(--blue);color:#000;border:none;padding:11px;border-radius:8px;
  font-size:13px;font-weight:700;cursor:pointer;transition:opacity .2s}
.btn-scan:hover{opacity:.85}
.btn-scan:disabled{opacity:.4;cursor:not-allowed}
/* 상태 표시 */
.status{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--dim);margin-top:10px;min-height:20px}
.spinner{width:14px;height:14px;border:2px solid var(--border);border-top-color:var(--blue);
  border-radius:50%;animation:spin .8s linear infinite;display:none}
@keyframes spin{to{transform:rotate(360deg)}}
/* 빠른 점검 */
.quick-btns{display:flex;flex-direction:column;gap:6px}
.qbtn{background:var(--bg3);border:1px solid var(--border);color:var(--text);padding:9px 12px;
  border-radius:6px;font-size:12px;cursor:pointer;text-align:left;transition:border-color .2s}
.qbtn:hover{border-color:var(--blue);color:var(--blue)}
.qbtn .qbtn-icon{margin-right:8px}
/* 콘텐츠 영역 */
.content{padding:24px;overflow-y:auto;background:var(--bg)}
/* 결과 없음 상태 */
.empty{display:flex;flex-direction:column;align-items:center;justify-content:center;
  height:100%;color:var(--dim);text-align:center;gap:12px}
.empty-icon{font-size:4rem;opacity:.3}
/* 요약 카드 */
.summary{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:20px}
.sum-card{background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.sum-num{font-size:2rem;font-weight:700;font-family:monospace}
.sum-label{font-size:11px;color:var(--dim);margin-top:2px}
/* 발견 목록 */
.findings-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px}
.findings-header h2{font-size:14px;font-weight:700}
.filter-tabs{display:flex;gap:6px}
.tab{padding:4px 12px;border-radius:20px;font-size:11px;cursor:pointer;border:1px solid var(--border);
  background:var(--bg3);color:var(--dim)}
.tab.active,.tab:hover{border-color:var(--blue);color:var(--blue);background:rgba(0,212,255,.05)}
.finding{background:var(--bg3);border:1px solid var(--border);border-radius:8px;
  padding:14px 16px;margin-bottom:8px;cursor:pointer;transition:border-color .2s}
.finding:hover{border-color:var(--dim)}
.finding.expanded{border-color:var(--border)}
.finding-top{display:flex;align-items:center;gap:10px}
.sev{padding:2px 8px;border-radius:3px;font-size:10px;font-weight:700;border:1px solid;white-space:nowrap}
.sev.CRITICAL{background:rgba(255,59,92,.12);color:var(--red);border-color:rgba(255,59,92,.3)}
.sev.HIGH{background:rgba(255,107,53,.12);color:var(--orange);border-color:rgba(255,107,53,.3)}
.sev.MEDIUM{background:rgba(255,215,0,.08);color:var(--yellow);border-color:rgba(255,215,0,.2)}
.sev.LOW{background:rgba(100,116,139,.1);color:var(--dim);border-color:rgba(100,116,139,.3)}
.finding-rule{font-size:12px;font-weight:700;color:var(--text)}
.finding-file{font-size:11px;color:var(--dim);margin-left:auto;font-family:monospace}
.finding-detail{margin-top:10px;padding-top:10px;border-top:1px solid var(--border);display:none}
.finding.expanded .finding-detail{display:block}
.detail-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:10px}
.detail-item{background:var(--bg2);border-radius:6px;padding:8px 10px}
.detail-key{font-size:10px;color:var(--dim);margin-bottom:3px}
.detail-val{font-size:12px;font-family:monospace;color:var(--text)}
.fix-box{background:var(--bg2);border:1px solid rgba(0,255,136,.2);border-radius:6px;padding:10px 12px}
.fix-title{font-size:11px;color:var(--green);font-weight:700;margin-bottom:6px}
.fix-text{font-size:11.5px;color:#94a3b8;line-height:1.6}
/* 스크롤바 */
::-webkit-scrollbar{width:6px}
::-webkit-scrollbar-track{background:var(--bg2)}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
</style>
</head>
<body>

<div class="header">
  <span class="logo">NextSAST</span>
  <span class="ver">v7.1.0</span>
  <div style="font-size:11px;color:var(--dim);margin-left:4px">OmniSAST Quantum Defense</div>
  <div class="nav">
    <a href="/docs">📡 API 문서</a>
    <a href="/health">💚 헬스체크</a>
    <a href="/api/v1/omnicve/cwe/top25">⚛️ CWE Top25</a>
    <a href="/api/v1/kisa/guides">🇰🇷 KISA 가이드</a>
  </div>
</div>

<div class="main">
  <!-- 사이드바 -->
  <div class="sidebar">
    <h3>🔍 취약점 점검</h3>
    <div class="scan-box">
      <label>점검할 폴더 경로</label>
      <input class="path-input" id="pathInput" type="text"
        placeholder="예: C:\\Users\\나\\프로젝트" />
      <div class="scan-options">
        <div class="opt active" id="opt-sast" onclick="toggleOpt(this,'sast')">
          <label>코드 점검</label>
          <span>SAST</span>
        </div>
        <div class="opt active" id="opt-pqc" onclick="toggleOpt(this,'pqc')">
          <label>양자암호</label>
          <span>PQC</span>
        </div>
        <div class="opt active" id="opt-supply" onclick="toggleOpt(this,'supply')">
          <label>공급망</label>
          <span>Supply</span>
        </div>
        <div class="opt active" id="opt-container" onclick="toggleOpt(this,'container')">
          <label>컨테이너</label>
          <span>Docker/K8s</span>
        </div>
      </div>
      <button class="btn-scan" id="scanBtn" onclick="startScan()">🔍 점검 시작</button>
      <div class="status" id="statusMsg">
        <div class="spinner" id="spinner"></div>
        <span id="statusText">폴더 경로를 입력하고 점검 시작을 누르세요</span>
      </div>
    </div>

    <h3>⚡ 빠른 조회</h3>
    <div class="quick-btns">
      <button class="qbtn" onclick="quickCheck('cwe')"><span class="qbtn-icon">📋</span>CWE Top 25 (2023)</button>
      <button class="qbtn" onclick="quickCheck('owasp')"><span class="qbtn-icon">🌐</span>OWASP Top 10 (2021)</button>
      <button class="qbtn" onclick="quickCheck('kisa')"><span class="qbtn-icon">🇰🇷</span>KISA 보안 가이드 17개</button>
      <button class="qbtn" onclick="quickCheck('pqc-guide')"><span class="qbtn-icon">🔐</span>PQC 마이그레이션 가이드</button>
      <button class="qbtn" onclick="quickCheck('apt')"><span class="qbtn-icon">🎯</span>KR APT 위협 프로파일</button>
    </div>
  </div>

  <!-- 메인 콘텐츠 -->
  <div class="content" id="content">
    <div class="empty" id="emptyState">
      <div class="empty-icon">🛡️</div>
      <div style="font-size:1.1rem;font-weight:700;color:var(--text)">점검 대기 중</div>
      <div style="font-size:13px">왼쪽에서 폴더 경로를 입력하고<br>점검 시작 버튼을 누르세요</div>
    </div>
    <div id="results" style="display:none"></div>
  </div>
</div>

<script>
const opts = {sast:true, pqc:true, supply:true, container:true};
let allFindings = [], currentFilter = 'ALL';

function toggleOpt(el, key) {
  opts[key] = !opts[key];
  el.classList.toggle('active', opts[key]);
}

async function startScan() {
  const path = document.getElementById('pathInput').value.trim();
  if (!path) { alert('폴더 경로를 입력하세요.\\n예: C:\\\\Users\\\\나\\\\프로젝트'); return; }

  const btn = document.getElementById('scanBtn');
  btn.disabled = true;
  document.getElementById('spinner').style.display = 'block';
  setStatus('점검 중... 잠시 기다려주세요');
  document.getElementById('emptyState').style.display = 'none';
  document.getElementById('results').style.display = 'none';

  allFindings = [];
  const promises = [];

  if (opts.sast) promises.push(
    fetch('/api/v1/scan/multilang', {method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({path, max_files:500})})
    .then(r=>r.json())
    .then(d=>{ if(d.findings) allFindings.push(...d.findings.map(f=>({...f,_cat:'SAST'}))); })
    .catch(()=>{})
  );

  if (opts.pqc) promises.push(
    fetch('/api/v1/pqc/scan', {method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({path})})
    .then(r=>r.json())
    .then(d=>{ if(d.findings) allFindings.push(...d.findings.map(f=>({...f,_cat:'PQC'}))); })
    .catch(()=>{})
  );

  if (opts.supply) promises.push(
    fetch('/api/v1/supply-chain/scan', {method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({path})})
    .then(r=>r.json())
    .then(d=>{ if(d.findings) allFindings.push(...d.findings.map(f=>({...f,_cat:'Supply'}))); })
    .catch(()=>{})
  );

  if (opts.container) promises.push(
    fetch('/api/v1/container/scan', {method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({path})})
    .then(r=>r.json())
    .then(d=>{ if(d.findings) allFindings.push(...d.findings.map(f=>({...f,_cat:'Container'}))); })
    .catch(()=>{})
  );

  await Promise.all(promises);

  btn.disabled = false;
  document.getElementById('spinner').style.display = 'none';
  renderResults();
}

function renderResults() {
  const total = allFindings.length;
  const bySev = {CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0};
  allFindings.forEach(f=>{ const s=f.severity||'MEDIUM'; bySev[s]=(bySev[s]||0)+1; });

  const filtered = currentFilter==='ALL' ? allFindings
    : allFindings.filter(f=>(f.severity||'MEDIUM')===currentFilter);

  setStatus(`점검 완료 — ${total}개 발견 (CRITICAL: ${bySev.CRITICAL}, HIGH: ${bySev.HIGH})`);

  const sevColor = {CRITICAL:'var(--red)',HIGH:'var(--orange)',MEDIUM:'var(--yellow)',LOW:'var(--dim)'};

  document.getElementById('results').style.display = 'block';
  document.getElementById('results').innerHTML = `
    <div class="summary">
      <div class="sum-card" style="border-color:${bySev.CRITICAL>0?'rgba(255,59,92,.3)':'var(--border)'}">
        <div class="sum-num" style="color:${bySev.CRITICAL>0?'var(--red)':'var(--dim)'}">${bySev.CRITICAL}</div>
        <div class="sum-label">CRITICAL</div>
      </div>
      <div class="sum-card" style="border-color:${bySev.HIGH>0?'rgba(255,107,53,.3)':'var(--border)'}">
        <div class="sum-num" style="color:${bySev.HIGH>0?'var(--orange)':'var(--dim)'}">${bySev.HIGH}</div>
        <div class="sum-label">HIGH</div>
      </div>
      <div class="sum-card">
        <div class="sum-num" style="color:var(--yellow)">${bySev.MEDIUM}</div>
        <div class="sum-label">MEDIUM</div>
      </div>
      <div class="sum-card">
        <div class="sum-num" style="color:var(--dim)">${bySev.LOW}</div>
        <div class="sum-label">LOW / INFO</div>
      </div>
    </div>
    <div class="findings-header">
      <h2>발견된 취약점 (${filtered.length}개)</h2>
      <div class="filter-tabs">
        ${['ALL','CRITICAL','HIGH','MEDIUM','LOW'].map(s=>`
          <div class="tab ${currentFilter===s?'active':''}" onclick="setFilter('${s}')">${s}</div>
        `).join('')}
      </div>
    </div>
    ${total===0 ? '<div class="empty" style="height:200px"><div class="empty-icon" style="font-size:2.5rem">✅</div><div style="color:var(--text);font-weight:700">취약점 발견 없음</div><div>입력한 폴더에서 보안 이슈를 발견하지 못했습니다</div></div>' : ''}
    ${filtered.map((f,i)=>`
      <div class="finding" id="f${i}" onclick="toggleFinding(${i})">
        <div class="finding-top">
          <span class="sev ${f.severity||'MEDIUM'}">${f.severity||'MEDIUM'}</span>
          <span style="font-size:10px;background:rgba(168,85,247,.1);color:var(--purple);border:1px solid rgba(168,85,247,.2);padding:1px 6px;border-radius:3px">${f._cat||'SAST'}</span>
          <span class="finding-rule">${f.rule_id||f.name||'취약점'}</span>
          <span class="finding-file">${(f.filepath||'').split(/[/\\\\]/).pop()}${f.line?':'+f.line:''}</span>
        </div>
        <div class="finding-detail" id="fd${i}">
          <div class="detail-grid">
            <div class="detail-item"><div class="detail-key">파일 경로</div>
              <div class="detail-val" style="word-break:break-all">${f.filepath||'-'}</div></div>
            <div class="detail-item"><div class="detail-key">CWE / 라인</div>
              <div class="detail-val">${f.cwe||'-'} / L${f.line||'-'}</div></div>
          </div>
          ${f.message||f.description ? `
          <div class="fix-box">
            <div class="fix-title">📋 설명</div>
            <div class="fix-text">${f.message||f.description||''}</div>
          </div>` : ''}
          ${f.fix||f.recommendation ? `
          <div class="fix-box" style="margin-top:8px;border-color:rgba(0,212,255,.2)">
            <div class="fix-title" style="color:var(--blue)">🔧 수정 방법</div>
            <div class="fix-text">${f.fix||f.recommendation||''}</div>
          </div>` : ''}
        </div>
      </div>
    `).join('')}
  `;
}

function toggleFinding(i) {
  const el = document.getElementById('f'+i);
  el.classList.toggle('expanded');
}

function setFilter(s) {
  currentFilter = s;
  renderResults();
}

function setStatus(msg) {
  document.getElementById('statusText').textContent = msg;
}

async function quickCheck(type) {
  const urlMap = {
    'cwe':      '/api/v1/omnicve/cwe/top25',
    'owasp':    '/api/v1/omnicve/owasp/top10',
    'kisa':     '/api/v1/kisa/guides',
    'pqc-guide':'/api/v1/pqc/migration-guide',
    'apt':      '/api/v1/apt/profiles',
  };
  const url = urlMap[type];
  if (!url) return;

  document.getElementById('emptyState').style.display = 'none';
  document.getElementById('results').style.display = 'block';
  document.getElementById('results').innerHTML = '<div style="color:var(--dim);padding:20px">불러오는 중...</div>';

  const res = await fetch(url).then(r=>r.json()).catch(e=>({error:String(e)}));
  document.getElementById('results').innerHTML = `
    <div style="background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:20px">
      <div style="font-size:13px;font-weight:700;color:var(--blue);margin-bottom:12px">
        ${url}
      </div>
      <pre style="font-size:11.5px;color:#94a3b8;overflow-x:auto;white-space:pre-wrap;line-height:1.7">
${JSON.stringify(res, null, 2)}</pre>
    </div>`;
}

// Enter 키로 스캔
document.addEventListener('DOMContentLoaded', ()=>{
  document.getElementById('pathInput').addEventListener('keydown', e=>{
    if (e.key==='Enter') startScan();
  });
});
</script>
</body></html>"""
        return _HR(content=html)
'''

with open('api/api_server.py', encoding='utf-8') as f:
    content = f.read()

start = content.find('    @app.get("/", include_in_schema=False)')
end   = content.find('\n    @app.get("/favicon', start)

if start > 0 and end > start:
    content = content[:start] + ROOT_HTML + content[end:]
    with open('api/api_server.py', 'w', encoding='utf-8') as f:
        f.write(content)
    print("✅ 루트 UI 교체 완료")
else:
    print(f"❌ 위치 못찾음 start={start} end={end}")
