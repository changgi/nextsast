#!/usr/bin/env python3
"""루트 / 페이지 전면 교체 — 폴더 브라우저 + 실시간 진행 상황"""

ROOT_HTML = r'''    @app.get("/", include_in_schema=False)
    async def root_home():
        from fastapi.responses import HTMLResponse as _HR2
        html = r"""<!DOCTYPE html>
<html lang="ko"><head>
<meta charset="UTF-8"><title>NextSAST v7.1.0 — 보안 점검</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#05080f;--bg2:#0d1220;--bg3:#111827;--border:#1e2d45;
  --blue:#00d4ff;--green:#00ff88;--orange:#ff6b35;--red:#ff3b5c;
  --purple:#a855f7;--yellow:#ffd700;--text:#e2e8f0;--dim:#64748b}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'Segoe UI',sans-serif;height:100vh;display:flex;flex-direction:column;overflow:hidden}
/* 헤더 */
.hdr{background:var(--bg2);border-bottom:1px solid var(--border);padding:11px 24px;
  display:flex;align-items:center;gap:10px;flex-shrink:0}
.logo{font-size:1.3rem;font-weight:900;color:var(--blue);font-family:monospace}
.ver{background:rgba(0,212,255,.12);color:var(--blue);border:1px solid rgba(0,212,255,.3);
  padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700}
.nav{display:flex;gap:4px;margin-left:auto}
.nav a{color:var(--dim);font-size:11px;padding:4px 10px;border-radius:5px;text-decoration:none;border:1px solid transparent}
.nav a:hover{color:var(--text);background:var(--bg3);border-color:var(--border)}
/* 레이아웃 */
.wrap{display:grid;grid-template-columns:300px 1fr;flex:1;overflow:hidden}
/* 사이드바 */
.side{background:var(--bg2);border-right:1px solid var(--border);padding:16px;overflow-y:auto;display:flex;flex-direction:column;gap:14px}
.side-title{font-size:10px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px}
/* 경로 입력 */
.path-row{display:flex;gap:6px}
.path-in{flex:1;background:var(--bg3);border:1px solid var(--border);color:var(--text);
  padding:8px 11px;border-radius:6px;font-size:12px;outline:none}
.path-in:focus{border-color:var(--blue)}
.btn-browse{background:var(--bg3);border:1px solid var(--border);color:var(--text);
  padding:8px 12px;border-radius:6px;font-size:13px;cursor:pointer;white-space:nowrap}
.btn-browse:hover{border-color:var(--blue)}
/* 점검 옵션 */
.opts{display:grid;grid-template-columns:1fr 1fr;gap:6px}
.opt{background:var(--bg3);border:1px solid var(--border);border-radius:6px;padding:8px 10px;cursor:pointer;transition:.15s}
.opt.on{border-color:var(--blue);background:rgba(0,212,255,.06)}
.opt .olabel{font-size:10px;color:var(--dim)}
.opt .oname{font-size:12px;font-weight:700;color:var(--text);margin-top:2px}
.opt.on .oname{color:var(--blue)}
/* 점검 버튼 */
.btn-scan{width:100%;background:var(--blue);color:#000;border:none;padding:10px;
  border-radius:8px;font-size:13px;font-weight:700;cursor:pointer}
.btn-scan:hover{opacity:.88}
.btn-scan:disabled{opacity:.35;cursor:not-allowed}
/* 진행 상황 패널 */
.progress-panel{background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:12px;display:none}
.prog-title{font-size:11px;font-weight:700;color:var(--text);margin-bottom:8px}
.prog-step{display:flex;align-items:center;gap:8px;font-size:11px;color:var(--dim);padding:3px 0}
.prog-step.done{color:var(--green)}
.prog-step.active{color:var(--blue)}
.prog-step.error{color:var(--red)}
.prog-icon{width:16px;text-align:center;font-size:12px;flex-shrink:0}
.prog-bar-wrap{background:var(--bg2);border-radius:4px;height:4px;margin-top:8px;overflow:hidden}
.prog-bar{height:4px;background:var(--blue);border-radius:4px;width:0%;transition:width .4s}
/* 빠른 조회 */
.qbtns{display:flex;flex-direction:column;gap:5px}
.qbtn{background:var(--bg3);border:1px solid var(--border);color:var(--dim);padding:8px 11px;
  border-radius:6px;font-size:12px;cursor:pointer;text-align:left}
.qbtn:hover{color:var(--blue);border-color:var(--blue)}
/* 메인 콘텐츠 */
.main{padding:20px;overflow-y:auto}
/* 빈 상태 */
.empty{height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;
  gap:12px;color:var(--dim)}
/* 요약 */
.summary{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:18px}
.scard{background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:12px 14px}
.snum{font-size:1.8rem;font-weight:700;font-family:monospace}
.slbl{font-size:10px;color:var(--dim);margin-top:2px}
/* 필터 탭 */
.ftabs{display:flex;gap:5px;margin-bottom:12px;flex-wrap:wrap;align-items:center}
.ftabs h2{font-size:13px;font-weight:700;margin-right:auto}
.ftab{padding:3px 11px;border-radius:20px;font-size:11px;cursor:pointer;
  border:1px solid var(--border);background:var(--bg3);color:var(--dim)}
.ftab.on,.ftab:hover{border-color:var(--blue);color:var(--blue);background:rgba(0,212,255,.05)}
/* 발견 항목 */
.fi{background:var(--bg3);border:1px solid var(--border);border-radius:8px;
  padding:12px 14px;margin-bottom:7px;cursor:pointer}
.fi:hover{border-color:var(--dim)}
.fi-top{display:flex;align-items:center;gap:8px}
.sev{padding:2px 7px;border-radius:3px;font-size:10px;font-weight:700;border:1px solid;flex-shrink:0}
.CRITICAL{background:rgba(255,59,92,.12);color:var(--red);border-color:rgba(255,59,92,.3)}
.HIGH{background:rgba(255,107,53,.12);color:var(--orange);border-color:rgba(255,107,53,.3)}
.MEDIUM{background:rgba(255,215,0,.08);color:var(--yellow);border-color:rgba(255,215,0,.2)}
.LOW{background:rgba(100,116,139,.1);color:var(--dim);border-color:rgba(100,116,139,.3)}
.fi-file{font-size:11px;color:var(--dim);margin-left:auto;font-family:monospace}
.fi-detail{display:none;margin-top:10px;padding-top:10px;border-top:1px solid var(--border)}
.fi.open .fi-detail{display:block}
.dgrid{display:grid;grid-template-columns:1fr 1fr;gap:7px;margin-bottom:8px}
.ditem{background:var(--bg2);border-radius:5px;padding:7px 9px}
.dkey{font-size:10px;color:var(--dim);margin-bottom:2px}
.dval{font-size:11.5px;font-family:monospace;word-break:break-all}
.fix-box{background:var(--bg2);border:1px solid rgba(0,255,136,.18);border-radius:6px;padding:9px 11px;margin-top:7px}
.fix-hd{font-size:11px;color:var(--green);font-weight:700;margin-bottom:5px}
/* 폴더 브라우저 모달 */
.modal-bg{position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:999;display:none;align-items:center;justify-content:center}
.modal-bg.show{display:flex}
.modal{background:var(--bg2);border:1px solid var(--border);border-radius:12px;width:520px;max-height:80vh;display:flex;flex-direction:column;overflow:hidden}
.modal-hdr{padding:14px 18px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px}
.modal-hdr h3{font-size:13px;font-weight:700;flex:1}
.modal-close{background:none;border:none;color:var(--dim);font-size:18px;cursor:pointer;padding:0 4px}
.modal-path{padding:10px 18px;background:var(--bg3);border-bottom:1px solid var(--border);font-size:11px;color:var(--dim);font-family:monospace}
.modal-list{flex:1;overflow-y:auto;padding:8px}
.fb-item{display:flex;align-items:center;gap:10px;padding:8px 12px;border-radius:6px;cursor:pointer;font-size:12.5px}
.fb-item:hover{background:var(--bg3)}
.modal-footer{padding:12px 18px;border-top:1px solid var(--border);display:flex;gap:8px;align-items:center}
.modal-cur{flex:1;font-size:11px;color:var(--dim);font-family:monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.btn-sel{background:var(--blue);color:#000;border:none;padding:8px 18px;border-radius:6px;font-size:12px;font-weight:700;cursor:pointer}
::-webkit-scrollbar{width:5px}
::-webkit-scrollbar-track{background:var(--bg2)}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
</style></head>
<body>

<!-- 헤더 -->
<div class="hdr">
  <span class="logo">NextSAST</span>
  <span class="ver">v7.1.0</span>
  <div style="font-size:11px;color:var(--dim)">OmniSAST Quantum Defense</div>
  <div class="nav">
    <a href="/docs">📡 API</a>
    <a href="/health">💚 상태</a>
    <a href="/api/v1/omnicve/cwe/top25" target="_blank">⚛️ CWE</a>
    <a href="/api/v1/kisa/guides" target="_blank">🇰🇷 KISA</a>
  </div>
</div>

<!-- 메인 -->
<div class="wrap">

  <!-- 사이드바 -->
  <div class="side">

    <div>
      <div class="side-title">🔍 취약점 점검</div>
      <div class="path-row" style="margin-bottom:8px">
        <input class="path-in" id="pathIn" placeholder="폴더 경로 입력 또는 불러오기">
        <button class="btn-browse" onclick="openBrowser()" title="폴더 선택">📂</button>
      </div>
      <div class="opts" style="margin-bottom:10px">
        <div class="opt on" id="o-sast" onclick="togOpt(this,'sast')">
          <div class="olabel">코드 SAST</div><div class="oname">🔬 정적분석</div>
        </div>
        <div class="opt on" id="o-pqc" onclick="togOpt(this,'pqc')">
          <div class="olabel">양자내성암호</div><div class="oname">🔐 PQC</div>
        </div>
        <div class="opt on" id="o-supply" onclick="togOpt(this,'supply')">
          <div class="olabel">공급망보안</div><div class="oname">📦 Supply</div>
        </div>
        <div class="opt on" id="o-container" onclick="togOpt(this,'container')">
          <div class="olabel">컨테이너</div><div class="oname">🐳 Docker/K8s</div>
        </div>
      </div>
      <button class="btn-scan" id="scanBtn" onclick="startScan()">🔍 점검 시작</button>
    </div>

    <!-- 실시간 진행 상황 -->
    <div class="progress-panel" id="progPanel">
      <div class="prog-title">📊 점검 진행 상황</div>
      <div id="progSteps"></div>
      <div class="prog-bar-wrap"><div class="prog-bar" id="progBar"></div></div>
      <div id="progSummary" style="font-size:11px;color:var(--dim);margin-top:8px"></div>
    </div>

    <div>
      <div class="side-title">⚡ 빠른 조회</div>
      <div class="qbtns">
        <button class="qbtn" onclick="quick('cwe')">📋 CWE Top 25 (2023)</button>
        <button class="qbtn" onclick="quick('owasp')">🌐 OWASP Top 10 (2021)</button>
        <button class="qbtn" onclick="quick('kisa')">🇰🇷 KISA 보안가이드 17개</button>
        <button class="qbtn" onclick="quick('pqc')">🔐 PQC 마이그레이션 가이드</button>
        <button class="qbtn" onclick="quick('apt')">🎯 KR APT 위협 프로파일</button>
        <button class="qbtn" onclick="quick('kev')">⚡ CISA KEV (최신 위협)</button>
      </div>
    </div>

  </div>

  <!-- 결과 영역 -->
  <div class="main" id="mainArea">
    <div class="empty" id="emptyState">
      <div style="font-size:4rem;opacity:.2">🛡️</div>
      <div style="font-size:1.1rem;font-weight:700;color:var(--text)">점검 대기 중</div>
      <div style="font-size:12px;line-height:1.8;text-align:center">
        📂 불러오기 버튼으로 폴더 선택<br>
        🔍 점검 시작 클릭<br>
        📊 실시간으로 진행 상황 확인
      </div>
    </div>
    <div id="results" style="display:none"></div>
  </div>
</div>

<!-- 폴더 브라우저 모달 -->
<div class="modal-bg" id="modalBg" onclick="if(event.target===this)closeBrowser()">
  <div class="modal">
    <div class="modal-hdr">
      <span style="font-size:16px">📂</span>
      <h3>폴더 선택</h3>
      <button class="modal-close" onclick="closeBrowser()">✕</button>
    </div>
    <div class="modal-path" id="modalPath">경로 로딩 중...</div>
    <div class="modal-list" id="modalList"></div>
    <div class="modal-footer">
      <span class="modal-cur" id="modalCur">-</span>
      <button class="btn-sel" onclick="selectPath()">이 폴더 선택</button>
    </div>
  </div>
</div>

<script>
// ── 상태 ──────────────────────────────────────────────────────────
const opts = {sast:true,pqc:true,supply:true,container:true};
let allFindings=[], curFilter='ALL', curBrowserPath='';

// ── 옵션 토글 ─────────────────────────────────────────────────────
function togOpt(el,k){
  opts[k]=!opts[k];
  el.classList.toggle('on',opts[k]);
}

// ── 폴더 브라우저 ─────────────────────────────────────────────────
async function openBrowser(){
  document.getElementById('modalBg').classList.add('show');
  // 드라이브/루트 로드
  const res = await fetch('/api/v1/fs/drives').then(r=>r.json()).catch(()=>({drives:[]}));
  if(res.drives && res.drives.length>0){
    curBrowserPath = res.drives[0].path;
    await loadDir(res.drives[0].path);
  }
}
function closeBrowser(){ document.getElementById('modalBg').classList.remove('show'); }

async function loadDir(path){
  document.getElementById('modalPath').textContent = path;
  document.getElementById('modalCur').textContent  = path;
  curBrowserPath = path;
  document.getElementById('modalList').innerHTML = '<div style="padding:20px;text-align:center;color:var(--dim);font-size:12px">불러오는 중...</div>';
  const res = await fetch('/api/v1/fs/list',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({path})}).then(r=>r.json()).catch(()=>({items:[],error:'연결 오류'}));

  let html='';
  if(res.parent){
    html+=`<div class="fb-item" onclick="loadDir('${esc(res.parent)}')">
      <span>⬆️</span><span style="color:var(--blue)">.. (상위 폴더)</span></div>`;
  }
  if(res.error && !res.items?.length){
    html+=`<div style="padding:16px;color:var(--red);font-size:12px">⚠️ ${res.error}</div>`;
  }
  (res.items||[]).forEach(item=>{
    html+=`<div class="fb-item" onclick="loadDir('${esc(item.path)}')">
      <span>📁</span><span>${item.name}</span></div>`;
  });
  if(!html) html='<div style="padding:16px;color:var(--dim);font-size:12px">빈 폴더입니다</div>';
  document.getElementById('modalList').innerHTML=html;
}

function esc(s){ return s.replace(/\\/g,'\\\\').replace(/'/g,"\\'"); }

function selectPath(){
  document.getElementById('pathIn').value = curBrowserPath;
  closeBrowser();
}

// ── 스캔 ─────────────────────────────────────────────────────────
const STEPS = [
  {key:'sast',    icon:'🔬', label:'SAST 코드 분석',     url:'/api/v1/scan/multilang',    body:p=>({path:p,max_files:500})},
  {key:'pqc',     icon:'🔐', label:'PQC 양자내성 감사',   url:'/api/v1/pqc/scan',          body:p=>({path:p})},
  {key:'supply',  icon:'📦', label:'공급망 보안 점검',     url:'/api/v1/supply-chain/scan', body:p=>({path:p})},
  {key:'container',icon:'🐳',label:'컨테이너 보안 점검',  url:'/api/v1/container/scan',    body:p=>({path:p})},
];

function setStep(idx, state, extra=''){
  const el = document.getElementById('step-'+idx);
  if(!el) return;
  const icons = {wait:'⬜',active:'🔄',done:'✅',error:'❌',skip:'⏭️'};
  el.className = 'prog-step '+state;
  el.querySelector('.prog-icon').textContent = icons[state]||'⬜';
  if(extra) el.querySelector('.prog-label').textContent = STEPS[idx].label+' '+extra;
}

async function startScan(){
  const path = document.getElementById('pathIn').value.trim();
  if(!path){ alert('폴더 경로를 입력하거나 📂 불러오기로 선택하세요.'); return; }

  const active = STEPS.filter(s=>opts[s.key]);
  if(!active.length){ alert('점검 항목을 하나 이상 선택하세요.'); return; }

  // UI 초기화
  document.getElementById('scanBtn').disabled = true;
  document.getElementById('emptyState').style.display='none';
  document.getElementById('results').style.display='none';
  allFindings=[];

  // 진행 패널 표시
  const panel = document.getElementById('progPanel');
  panel.style.display='block';

  // 스텝 생성
  let stepsHtml = '';
  STEPS.forEach((s,i)=>{
    const on = opts[s.key];
    stepsHtml+=`<div class="prog-step ${on?'wait':'skip'}" id="step-${i}">
      <span class="prog-icon">${on?'⬜':'⏭️'}</span>
      <span class="prog-label">${s.label}${on?'':' (건너뜀)'}</span>
    </div>`;
  });
  document.getElementById('progSteps').innerHTML=stepsHtml;
  document.getElementById('progBar').style.width='0%';
  document.getElementById('progSummary').textContent='점검 준비 중...';

  // 순차 실행
  let done=0;
  for(let i=0;i<STEPS.length;i++){
    const s=STEPS[i];
    if(!opts[s.key]) continue;
    setStep(i,'active');
    document.getElementById('progSummary').textContent=`${s.label} 중...`;
    try{
      const res = await fetch(s.url,{method:'POST',
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify(s.body(path))}).then(r=>r.json());
      const findings=(res.findings||[]).map(f=>({...f,_cat:s.key.toUpperCase()}));
      const cnt=findings.length;
      allFindings.push(...findings);
      done++;
      const pct=Math.round(done/active.length*100);
      document.getElementById('progBar').style.width=pct+'%';
      setStep(i,'done',`— ${cnt}건 발견`);
      document.getElementById('progSummary').textContent=
        `${done}/${active.length} 완료 · 누적 ${allFindings.length}건`;
    }catch(e){
      setStep(i,'error','— 오류');
    }
  }

  // 완료
  const crit=allFindings.filter(f=>f.severity==='CRITICAL').length;
  const high=allFindings.filter(f=>f.severity==='HIGH').length;
  document.getElementById('progBar').style.width='100%';
  document.getElementById('progSummary').innerHTML=
    `<strong style="color:var(--green)">✅ 점검 완료</strong> · 총 ${allFindings.length}건 (CRITICAL:${crit} HIGH:${high})`;
  document.getElementById('scanBtn').disabled=false;
  renderResults();
}

// ── 결과 렌더링 ───────────────────────────────────────────────────
function renderResults(){
  const bySev={CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0};
  allFindings.forEach(f=>{const s=f.severity||'MEDIUM';bySev[s]=(bySev[s]||0)+1;});
  const filtered=curFilter==='ALL'?allFindings:allFindings.filter(f=>(f.severity||'MEDIUM')===curFilter);

  const sevC={CRITICAL:'var(--red)',HIGH:'var(--orange)',MEDIUM:'var(--yellow)',LOW:'var(--dim)'};
  const scards=['CRITICAL','HIGH','MEDIUM','LOW'].map(s=>`
    <div class="scard" style="border-color:${bySev[s]>0&&(s==='CRITICAL'||s==='HIGH')?
      (s==='CRITICAL'?'rgba(255,59,92,.3)':'rgba(255,107,53,.3)'):'var(--border)'}">
      <div class="snum" style="color:${bySev[s]>0?sevC[s]:'var(--dim)'}">${bySev[s]}</div>
      <div class="slbl">${s}</div>
    </div>`).join('');

  const tabs=['ALL','CRITICAL','HIGH','MEDIUM','LOW'].map(s=>`
    <div class="ftab ${curFilter===s?'on':''}" onclick="setF('${s}')">${s} ${s==='ALL'?allFindings.length:bySev[s]||0}</div>`).join('');

  const findingHtml = filtered.length===0
    ? `<div class="empty" style="height:150px"><div style="font-size:2.5rem;opacity:.3">✅</div>
        <div style="color:var(--text);font-weight:700">발견 없음</div></div>`
    : filtered.map((f,i)=>`
      <div class="fi" id="fi${i}" onclick="togFi(${i})">
        <div class="fi-top">
          <span class="sev ${f.severity||'MEDIUM'}">${f.severity||'MEDIUM'}</span>
          <span style="font-size:10px;background:rgba(168,85,247,.1);color:var(--purple);
            border:1px solid rgba(168,85,247,.2);padding:1px 6px;border-radius:3px">${f._cat||'SAST'}</span>
          <span style="font-size:12px;font-weight:700">${f.rule_id||f.name||'취약점'}</span>
          <span class="fi-file">${(f.filepath||'').replace(/\\\\/g,'/').split('/').pop()}${f.line?':'+f.line:''}</span>
        </div>
        <div class="fi-detail">
          <div class="dgrid">
            <div class="ditem"><div class="dkey">파일 경로</div>
              <div class="dval" style="color:var(--dim)">${f.filepath||'-'}</div></div>
            <div class="ditem"><div class="dkey">CWE · 라인</div>
              <div class="dval">${f.cwe||'-'} · L${f.line||'-'}</div></div>
          </div>
          ${f.message||f.description?`
          <div class="fix-box" style="border-color:rgba(100,116,139,.2)">
            <div class="fix-hd" style="color:var(--dim)">📋 설명</div>
            <div style="font-size:11.5px;color:#94a3b8;line-height:1.6">${f.message||f.description}</div>
          </div>`:''}
          ${f.fix||f.recommendation?`
          <div class="fix-box">
            <div class="fix-hd">🔧 수정 방법</div>
            <div style="font-size:11.5px;color:#94a3b8;line-height:1.6">${f.fix||f.recommendation}</div>
          </div>`:''}
        </div>
      </div>`).join('');

  document.getElementById('results').style.display='block';
  document.getElementById('results').innerHTML=`
    <div class="summary">${scards}</div>
    <div class="ftabs">
      <h2>발견된 취약점 (${filtered.length}/${allFindings.length})</h2>
      ${tabs}
    </div>
    ${findingHtml}`;
}

function togFi(i){ document.getElementById('fi'+i).classList.toggle('open'); }
function setF(s){ curFilter=s; renderResults(); }

// ── 빠른 조회 ────────────────────────────────────────────────────
async function quick(type){
  const urlMap={
    cwe:'/api/v1/omnicve/cwe/top25',
    owasp:'/api/v1/omnicve/owasp/top10',
    kisa:'/api/v1/kisa/guides',
    pqc:'/api/v1/pqc/migration-guide',
    apt:'/api/v1/apt/profiles',
    kev:'/api/v1/zeroday/active',
  };
  document.getElementById('emptyState').style.display='none';
  document.getElementById('results').style.display='block';
  document.getElementById('results').innerHTML=
    '<div style="padding:20px;color:var(--dim);font-size:12px">불러오는 중...</div>';
  const data=await fetch(urlMap[type]).then(r=>r.json()).catch(e=>({error:String(e)}));
  document.getElementById('results').innerHTML=`
    <div style="background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:18px">
      <div style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:12px">${urlMap[type]}</div>
      <pre style="font-size:11px;color:#94a3b8;overflow-x:auto;white-space:pre-wrap;line-height:1.7;max-height:60vh">${
        JSON.stringify(data,null,2)}</pre>
    </div>`;
}

// Enter 키 스캔
document.addEventListener('DOMContentLoaded',()=>{
  document.getElementById('pathIn').addEventListener('keydown',e=>{
    if(e.key==='Enter') startScan();
  });
});
</script>
</body></html>"""
        return _HR2(content=html)
'''

with open('api/api_server.py', encoding='utf-8') as f:
    content = f.read()

start = content.find('    @app.get("/", include_in_schema=False)')
end   = content.find('\n    @app.get("/favicon', start)

if start > 0 and end > start:
    content = content[:start] + ROOT_HTML + content[end:]
    with open('api/api_server.py', 'w', encoding='utf-8') as f:
        f.write(content)
    print("✅ UI 교체 완료")
else:
    print(f"❌ start={start} end={end}")
