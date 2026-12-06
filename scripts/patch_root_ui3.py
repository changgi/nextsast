#!/usr/bin/env python3
"""루트 UI - scan/full 사용, 풍부한 정보 카드"""

ROOT_HTML = r'''    @app.get("/", include_in_schema=False)
    async def root_home():
        from fastapi.responses import HTMLResponse as _HR3
        html = r"""<!DOCTYPE html>
<html lang="ko"><head>
<meta charset="UTF-8"><title>NextSAST v7.1.0 — 보안 점검</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#05080f;--bg2:#0d1220;--bg3:#111827;--bg4:#0a1018;--border:#1e2d45;
  --blue:#00d4ff;--green:#00ff88;--orange:#ff6b35;--red:#ff3b5c;
  --purple:#a855f7;--yellow:#ffd700;--cyan:#06b6d4;--text:#e2e8f0;--dim:#64748b}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'Segoe UI',sans-serif;height:100vh;display:flex;flex-direction:column;overflow:hidden}
.hdr{background:var(--bg2);border-bottom:1px solid var(--border);padding:10px 22px;display:flex;align-items:center;gap:10px;flex-shrink:0}
.logo{font-size:1.25rem;font-weight:900;color:var(--blue);font-family:monospace}
.ver{background:rgba(0,212,255,.12);color:var(--blue);border:1px solid rgba(0,212,255,.3);padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700}
.nav{display:flex;gap:4px;margin-left:auto}
.nav a{color:var(--dim);font-size:11px;padding:4px 10px;border-radius:5px;text-decoration:none;border:1px solid transparent}
.nav a:hover{color:var(--text);background:var(--bg3);border-color:var(--border)}
.wrap{display:grid;grid-template-columns:290px 1fr;flex:1;overflow:hidden}
/* 사이드바 */
.side{background:var(--bg2);border-right:1px solid var(--border);padding:14px;overflow-y:auto;display:flex;flex-direction:column;gap:12px}
.stitle{font-size:10px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px;margin-bottom:5px}
.path-row{display:flex;gap:6px}
.path-in{flex:1;background:var(--bg3);border:1px solid var(--border);color:var(--text);padding:8px 10px;border-radius:6px;font-size:12px;outline:none}
.path-in:focus{border-color:var(--blue)}
.btn-browse{background:var(--bg3);border:1px solid var(--border);color:var(--text);padding:8px 11px;border-radius:6px;font-size:13px;cursor:pointer}
.btn-browse:hover{border-color:var(--blue)}
.opts{display:grid;grid-template-columns:1fr 1fr;gap:5px}
.opt{background:var(--bg3);border:1px solid var(--border);border-radius:6px;padding:7px 9px;cursor:pointer}
.opt.on{border-color:var(--blue);background:rgba(0,212,255,.05)}
.opt .ol{font-size:10px;color:var(--dim)}
.opt .on2{font-size:11.5px;font-weight:700;color:var(--text);margin-top:1px}
.opt.on .on2{color:var(--blue)}
.btn-scan{width:100%;background:var(--blue);color:#000;border:none;padding:10px;border-radius:8px;font-size:13px;font-weight:700;cursor:pointer}
.btn-scan:hover{opacity:.88}
.btn-scan:disabled{opacity:.35;cursor:not-allowed}
/* 진행 */
.prog-panel{background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:11px;display:none}
.prog-step{display:flex;align-items:center;gap:7px;font-size:11px;color:var(--dim);padding:2.5px 0}
.prog-step.done{color:var(--green)}
.prog-step.active{color:var(--blue)}
.prog-step.err{color:var(--red)}
.pbar-w{background:var(--bg2);border-radius:4px;height:4px;margin-top:7px;overflow:hidden}
.pbar{height:4px;background:var(--blue);border-radius:4px;width:0%;transition:width .35s}
/* 빠른 조회 */
.qbtns{display:flex;flex-direction:column;gap:4px}
.qbtn{background:var(--bg3);border:1px solid var(--border);color:var(--dim);padding:7px 10px;border-radius:6px;font-size:11.5px;cursor:pointer;text-align:left}
.qbtn:hover{color:var(--blue);border-color:var(--blue)}
/* 메인 */
.main{padding:18px;overflow-y:auto}
.empty{height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;color:var(--dim)}
/* 요약 */
.summary{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin-bottom:16px}
.sc{background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:10px 12px}
.sn{font-size:1.6rem;font-weight:700;font-family:monospace}
.sl{font-size:10px;color:var(--dim);margin-top:1px}
/* 필터 */
.ftabs{display:flex;gap:5px;margin-bottom:10px;align-items:center;flex-wrap:wrap}
.ftabs h2{font-size:13px;font-weight:700;margin-right:auto}
.ftab{padding:3px 10px;border-radius:20px;font-size:11px;cursor:pointer;border:1px solid var(--border);background:var(--bg3);color:var(--dim)}
.ftab.on{border-color:var(--blue);color:var(--blue);background:rgba(0,212,255,.05)}
/* 발견 카드 */
.fc{background:var(--bg3);border:1px solid var(--border);border-radius:10px;margin-bottom:10px;overflow:hidden}
.fc-head{padding:12px 14px;cursor:pointer;display:flex;align-items:center;gap:8px}
.fc-head:hover{background:rgba(255,255,255,.02)}
.sev{padding:2px 8px;border-radius:3px;font-size:10px;font-weight:700;border:1px solid;flex-shrink:0}
.CRITICAL{background:rgba(255,59,92,.12);color:var(--red);border-color:rgba(255,59,92,.3)}
.HIGH{background:rgba(255,107,53,.12);color:var(--orange);border-color:rgba(255,107,53,.3)}
.MEDIUM{background:rgba(255,215,0,.08);color:var(--yellow);border-color:rgba(255,215,0,.2)}
.LOW{background:rgba(100,116,139,.1);color:var(--dim);border-color:rgba(100,116,139,.3)}
.cat-tag{font-size:10px;padding:1px 7px;border-radius:3px;font-weight:700;border:1px solid}
.fc-rule{font-size:12.5px;font-weight:700}
.fc-file{font-size:11px;color:var(--dim);margin-left:auto;font-family:monospace;text-align:right;max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fc-chevron{color:var(--dim);font-size:12px;flex-shrink:0;transition:transform .2s}
.fc.open .fc-chevron{transform:rotate(90deg)}
/* 상세 패널 */
.fc-body{display:none;border-top:1px solid var(--border);padding:14px}
.fc.open .fc-body{display:block}
/* 탭 */
.dtabs{display:flex;gap:0;margin-bottom:12px;border-bottom:1px solid var(--border)}
.dtab{padding:7px 14px;font-size:11.5px;cursor:pointer;color:var(--dim);border-bottom:2px solid transparent;margin-bottom:-1px}
.dtab.on{color:var(--blue);border-bottom-color:var(--blue)}
.dtab:hover{color:var(--text)}
.dpanel{display:none}
.dpanel.on{display:block}
/* 정보 그리드 */
.igrid{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:10px}
.icard{background:var(--bg4);border:1px solid var(--border);border-radius:7px;padding:9px 11px}
.ik{font-size:10px;color:var(--dim);margin-bottom:3px;font-weight:600;text-transform:uppercase;letter-spacing:.3px}
.iv{font-size:12px;font-weight:700}
.iv a{color:var(--blue);text-decoration:none}
.iv a:hover{text-decoration:underline}
/* 배지 묶음 */
.badge-row{display:flex;flex-wrap:wrap;gap:5px;margin-bottom:10px}
.badge{padding:3px 9px;border-radius:4px;font-size:11px;font-weight:700;border:1px solid}
.b-red{background:rgba(255,59,92,.1);color:var(--red);border-color:rgba(255,59,92,.25)}
.b-orange{background:rgba(255,107,53,.1);color:var(--orange);border-color:rgba(255,107,53,.25)}
.b-blue{background:rgba(0,212,255,.1);color:var(--blue);border-color:rgba(0,212,255,.25)}
.b-green{background:rgba(0,255,136,.08);color:var(--green);border-color:rgba(0,255,136,.2)}
.b-purple{background:rgba(168,85,247,.1);color:var(--purple);border-color:rgba(168,85,247,.25)}
.b-yellow{background:rgba(255,215,0,.08);color:var(--yellow);border-color:rgba(255,215,0,.2)}
.b-cyan{background:rgba(6,182,212,.1);color:var(--cyan);border-color:rgba(6,182,212,.25)}
.b-gray{background:rgba(100,116,139,.1);color:var(--dim);border-color:rgba(100,116,139,.2)}
/* 설명 박스 */
.desc-box{background:var(--bg4);border:1px solid var(--border);border-radius:7px;padding:10px 12px;margin-bottom:8px}
.desc-hd{font-size:11px;font-weight:700;margin-bottom:5px}
.desc-tx{font-size:12px;color:#94a3b8;line-height:1.7}
/* 코드 박스 */
.code-box{background:#050810;border:1px solid var(--border);border-radius:7px;padding:10px 12px;margin-bottom:8px}
.code-hd{font-size:10px;color:var(--dim);margin-bottom:5px;font-weight:600}
pre{font-family:'Consolas','Courier New',monospace;font-size:11.5px;color:#a5b4fc;white-space:pre-wrap;line-height:1.6}
/* ISMS 테이블 */
.isms-table{width:100%;border-collapse:collapse;font-size:11.5px}
.isms-table th{background:var(--bg2);padding:6px 10px;text-align:left;font-size:10px;color:var(--blue);font-weight:700;text-transform:uppercase}
.isms-table td{padding:6px 10px;border-bottom:1px solid rgba(30,45,69,.3)}
.isms-table tr:last-child td{border-bottom:none}
/* 모달 */
.modal-bg{position:fixed;inset:0;background:rgba(0,0,0,.75);z-index:999;display:none;align-items:center;justify-content:center}
.modal-bg.show{display:flex}
.modal{background:var(--bg2);border:1px solid var(--border);border-radius:12px;width:500px;max-height:78vh;display:flex;flex-direction:column;overflow:hidden}
.m-hdr{padding:13px 16px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px}
.m-hdr h3{font-size:13px;font-weight:700;flex:1}
.m-close{background:none;border:none;color:var(--dim);font-size:18px;cursor:pointer;line-height:1}
.m-path{padding:8px 16px;background:var(--bg3);border-bottom:1px solid var(--border);font-size:11px;color:var(--dim);font-family:monospace}
.m-list{flex:1;overflow-y:auto;padding:6px}
.fb-item{display:flex;align-items:center;gap:9px;padding:7px 11px;border-radius:6px;cursor:pointer;font-size:12px}
.fb-item:hover{background:var(--bg3)}
.m-foot{padding:11px 16px;border-top:1px solid var(--border);display:flex;gap:8px;align-items:center}
.m-cur{flex:1;font-size:11px;color:var(--dim);font-family:monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.btn-sel{background:var(--blue);color:#000;border:none;padding:8px 16px;border-radius:6px;font-size:12px;font-weight:700;cursor:pointer}
::-webkit-scrollbar{width:5px}
::-webkit-scrollbar-track{background:var(--bg2)}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
</style></head>
<body>

<div class="hdr">
  <span class="logo">NextSAST</span>
  <span class="ver">v7.1.0</span>
  <span style="font-size:11px;color:var(--dim)">OmniSAST Quantum Defense</span>
  <div class="nav">
    <a href="/docs">📡 API</a>
    <a href="/health">💚 상태</a>
    <a href="/api/v1/omnicve/cwe/top25" target="_blank">⚛️ CWE</a>
    <a href="/api/v1/kisa/guides" target="_blank">🇰🇷 KISA</a>
  </div>
</div>

<div class="wrap">
<div class="side">

  <div>
    <div class="stitle">🔍 취약점 점검</div>
    <div class="path-row" style="margin-bottom:7px">
      <input class="path-in" id="pathIn" placeholder="폴더 경로 또는 📂 불러오기">
      <button class="btn-browse" onclick="openBrowser()" title="폴더 탐색">📂</button>
    </div>
    <div class="opts" style="margin-bottom:9px">
      <div class="opt on" id="o-sast"      onclick="togOpt(this,'sast')">     <div class="ol">코드 SAST</div><div class="on2">🔬 정적분석</div></div>
      <div class="opt on" id="o-pqc"       onclick="togOpt(this,'pqc')">      <div class="ol">양자내성암호</div><div class="on2">🔐 PQC</div></div>
      <div class="opt on" id="o-supply"    onclick="togOpt(this,'supply')">   <div class="ol">공급망보안</div><div class="on2">📦 Supply</div></div>
      <div class="opt on" id="o-container" onclick="togOpt(this,'container')"><div class="ol">컨테이너</div><div class="on2">🐳 Docker/K8s</div></div>
    </div>
    <button class="btn-scan" id="scanBtn" onclick="startScan()">🔍 점검 시작</button>
  </div>

  <div class="prog-panel" id="progPanel">
    <div style="font-size:11px;font-weight:700;color:var(--text);margin-bottom:7px">📊 점검 진행 상황</div>
    <div id="progSteps"></div>
    <div class="pbar-w"><div class="pbar" id="pbar"></div></div>
    <div id="progMsg" style="font-size:11px;color:var(--dim);margin-top:6px"></div>
  </div>

  <div>
    <div class="stitle">⚡ 빠른 조회</div>
    <div class="qbtns">
      <button class="qbtn" onclick="quick('cwe')">📋 CWE Top 25 (2023)</button>
      <button class="qbtn" onclick="quick('owasp')">🌐 OWASP Top 10 (2021)</button>
      <button class="qbtn" onclick="quick('kisa')">🇰🇷 KISA 보안가이드 17개</button>
      <button class="qbtn" onclick="quick('pqc')">🔐 PQC 마이그레이션 가이드</button>
      <button class="qbtn" onclick="quick('apt')">🎯 KR APT 위협 프로파일</button>
      <button class="qbtn" onclick="quick('kev')">⚡ CISA KEV 최신 위협</button>
    </div>
  </div>
</div>

<div class="main" id="mainArea">
  <div class="empty" id="emptyState">
    <div style="font-size:3.5rem;opacity:.15">🛡️</div>
    <div style="font-size:1.05rem;font-weight:700;color:var(--text)">점검 대기 중</div>
    <div style="font-size:12px;line-height:1.9;text-align:center;color:var(--dim)">
      📂 불러오기로 프로젝트 폴더 선택<br>
      ☑️ 점검 항목 선택 후 점검 시작<br>
      📊 각 취약점의 CWE·OWASP·ISMS-P·KISA 상세 정보 확인
    </div>
  </div>
  <div id="results" style="display:none"></div>
</div>
</div>

<!-- 폴더 브라우저 -->
<div class="modal-bg" id="mbg" onclick="if(event.target===this)closeBrowser()">
  <div class="modal">
    <div class="m-hdr"><span>📂</span><h3>폴더 선택</h3><button class="m-close" onclick="closeBrowser()">✕</button></div>
    <div class="m-path" id="mpath">로딩 중...</div>
    <div class="m-list" id="mlist"></div>
    <div class="m-foot"><span class="m-cur" id="mcur">-</span><button class="btn-sel" onclick="selPath()">이 폴더 선택</button></div>
  </div>
</div>

<script>
const opts={sast:true,pqc:true,supply:true,container:true};
let allFindings=[], curFilter='ALL', curBrPath='';

function togOpt(el,k){ opts[k]=!opts[k]; el.classList.toggle('on',opts[k]); }

// ── 폴더 브라우저 ─────────────────────────────────────────────────
async function openBrowser(){
  document.getElementById('mbg').classList.add('show');
  const res=await fetch('/api/v1/fs/drives').then(r=>r.json()).catch(()=>({drives:[]}));
  if(res.drives?.length) await loadDir(res.drives[0].path);
}
function closeBrowser(){ document.getElementById('mbg').classList.remove('show'); }

async function loadDir(path){
  document.getElementById('mpath').textContent=path;
  document.getElementById('mcur').textContent=path;
  curBrPath=path;
  document.getElementById('mlist').innerHTML='<div style="padding:16px;text-align:center;color:var(--dim);font-size:12px">불러오는 중...</div>';
  const res=await fetch('/api/v1/fs/list',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({path})}).then(r=>r.json()).catch(()=>({items:[]}));
  let h='';
  if(res.parent) h+=`<div class="fb-item" onclick="loadDir(${JSON.stringify(res.parent)})"><span>⬆️</span><span style="color:var(--blue)">.. 상위 폴더</span></div>`;
  (res.items||[]).forEach(it=>{ h+=`<div class="fb-item" onclick="loadDir(${JSON.stringify(it.path)})"><span>📁</span><span>${it.name}</span></div>`; });
  document.getElementById('mlist').innerHTML=h||'<div style="padding:12px;color:var(--dim);font-size:12px">빈 폴더</div>';
}
function selPath(){ document.getElementById('pathIn').value=curBrPath; closeBrowser(); }

// ── 스캔 ─────────────────────────────────────────────────────────
const STEPS=[
  {k:'sast',    icon:'🔬', label:'SAST 코드 분석 (CWE·KISA·ISMS-P 풍부화)',  url:'/api/v1/scan/full',          body:p=>({path:p,max_files:500})},
  {k:'pqc',     icon:'🔐', label:'PQC 양자내성 감사 (NIST FIPS 203/204/205)', url:'/api/v1/pqc/scan',           body:p=>({path:p})},
  {k:'supply',  icon:'📦', label:'공급망 보안 점검 (SLSA · 타이포스쿼팅)',     url:'/api/v1/supply-chain/scan',  body:p=>({path:p})},
  {k:'container',icon:'🐳',label:'컨테이너 보안 (CIS Docker · K8s)',          url:'/api/v1/container/scan',     body:p=>({path:p})},
];

function setStep(i,state,extra=''){
  const el=document.getElementById('ps'+i); if(!el) return;
  const icons={wait:'⬜',active:'🔄',done:'✅',err:'❌',skip:'⏭️'};
  el.className='prog-step '+state;
  el.innerHTML=`<span>${icons[state]}</span><span>${STEPS[i].label}${extra?'  <strong>'+extra+'</strong>':''}</span>`;
}

async function startScan(){
  const path=document.getElementById('pathIn').value.trim();
  if(!path){alert('폴더 경로를 입력하거나 📂 불러오기로 선택하세요.');return;}
  const active=STEPS.filter(s=>opts[s.k]);
  if(!active.length){alert('점검 항목을 하나 이상 선택하세요.');return;}

  document.getElementById('scanBtn').disabled=true;
  document.getElementById('emptyState').style.display='none';
  document.getElementById('results').style.display='none';
  allFindings=[];

  const panel=document.getElementById('progPanel');
  panel.style.display='block';
  let sh='';
  STEPS.forEach((s,i)=>{ sh+=`<div class="prog-step ${opts[s.k]?'wait':'skip'}" id="ps${i}"><span>${opts[s.k]?'⬜':'⏭️'}</span><span>${s.label}${opts[s.k]?'':' (건너뜀)'}</span></div>`; });
  document.getElementById('progSteps').innerHTML=sh;
  document.getElementById('pbar').style.width='0%';
  document.getElementById('progMsg').textContent='점검 준비 중...';

  let done=0;
  for(let i=0;i<STEPS.length;i++){
    const s=STEPS[i];
    if(!opts[s.k]) continue;
    setStep(i,'active');
    document.getElementById('progMsg').textContent=`${s.label} 진행 중...`;
    try{
      const res=await fetch(s.url,{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify(s.body(path))}).then(r=>r.json());
      const cat=s.k.toUpperCase();
      const fs=(res.findings||[]).map(f=>({...f,_cat:cat}));
      allFindings.push(...fs);
      done++;
      document.getElementById('pbar').style.width=Math.round(done/active.length*100)+'%';
      setStep(i,'done',`— ${fs.length}건 발견`);
      document.getElementById('progMsg').textContent=`${done}/${active.length} 완료 · 누적 발견 ${allFindings.length}건`;
    }catch(e){ setStep(i,'err','— 오류: '+e.message); }
  }

  const crit=allFindings.filter(f=>f.severity==='CRITICAL').length;
  const high=allFindings.filter(f=>f.severity==='HIGH').length;
  document.getElementById('pbar').style.width='100%';
  document.getElementById('progMsg').innerHTML=
    `<strong style="color:var(--green)">✅ 점검 완료</strong> — 총 ${allFindings.length}건 (CRITICAL:${crit}, HIGH:${high})`;
  document.getElementById('scanBtn').disabled=false;
  renderResults();
}

// ── 결과 렌더링 ───────────────────────────────────────────────────
function renderResults(){
  const bySev={CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0};
  allFindings.forEach(f=>{ const s=f.severity||'MEDIUM'; bySev[s]=(bySev[s]||0)+1; });
  const filtered=curFilter==='ALL'?allFindings:allFindings.filter(f=>(f.severity||'MEDIUM')===curFilter);

  // 언어 통계
  const byLang={};
  allFindings.forEach(f=>{ if(f.language){ byLang[f.language]=(byLang[f.language]||0)+1; }});
  const langBadges=Object.entries(byLang).sort((a,b)=>b[1]-a[1]).slice(0,5)
    .map(([l,c])=>`<span class="badge b-gray">${l} ${c}</span>`).join('');

  const sevColors={CRITICAL:'var(--red)',HIGH:'var(--orange)',MEDIUM:'var(--yellow)',LOW:'var(--dim)'};
  const sevBorders={CRITICAL:'rgba(255,59,92,.3)',HIGH:'rgba(255,107,53,.3)',MEDIUM:'rgba(255,215,0,.2)',LOW:'rgba(100,116,139,.2)'};

  document.getElementById('results').style.display='block';
  document.getElementById('results').innerHTML=`
<div class="summary">
  ${['CRITICAL','HIGH','MEDIUM','LOW'].map(s=>`
  <div class="sc" style="${bySev[s]>0?`border-color:${sevBorders[s]}`:''}">
    <div class="sn" style="color:${bySev[s]>0?sevColors[s]:'var(--dim)'}">${bySev[s]}</div>
    <div class="sl">${s}</div>
  </div>`).join('')}
  <div class="sc">
    <div class="sn" style="color:var(--blue)">${allFindings.length}</div>
    <div class="sl">전체 발견</div>
  </div>
</div>
${langBadges?`<div class="badge-row" style="margin-bottom:10px">${langBadges}</div>`:''}
<div class="ftabs">
  <h2>발견된 취약점 (${filtered.length}/${allFindings.length})</h2>
  ${['ALL','CRITICAL','HIGH','MEDIUM','LOW'].map(s=>`
  <div class="ftab ${curFilter===s?'on':''}" onclick="setF('${s}')">${s}${s==='ALL'?'':` <strong>${bySev[s]||0}</strong>`}</div>`).join('')}
</div>
${filtered.length===0?`<div class="empty" style="height:120px"><div>✅</div><div style="color:var(--text)">발견 없음</div></div>`:''}
${filtered.map((f,i)=>buildCard(f,i)).join('')}`;
}

function buildCard(f,i){
  const sev=f.severity||'MEDIUM';
  const catColor={SAST:'rgba(168,85,247,.1)',PQC:'rgba(255,59,92,.1)',SUPPLY:'rgba(0,212,255,.1)',CONTAINER:'rgba(6,182,212,.1)'};
  const catBorder={SAST:'rgba(168,85,247,.3)',PQC:'rgba(255,59,92,.3)',SUPPLY:'rgba(0,212,255,.3)',CONTAINER:'rgba(6,182,212,.3)'};
  const catText={SAST:'var(--purple)',PQC:'var(--red)',SUPPLY:'var(--blue)',CONTAINER:'var(--cyan)'};
  const cat=f._cat||'SAST';
  const fname=(f.filepath||'').replace(/\\\\/g,'/').split('/').pop();

  // 배지 구성
  const badges=[];
  if(f.cwe)      badges.push(`<span class="badge b-orange" title="Common Weakness Enumeration"><a href="https://cwe.mitre.org/data/definitions/${f.cwe.replace('CWE-','')}.html" target="_blank" style="color:inherit;text-decoration:none">${f.cwe}</a></span>`);
  if(f.cwe_name) badges.push(`<span class="badge b-gray">${f.cwe_name}</span>`);
  if(f.owasp)    badges.push(`<span class="badge b-blue" title="OWASP Top10"><a href="https://owasp.org/Top10/" target="_blank" style="color:inherit;text-decoration:none">${f.owasp}</a></span>`);
  if(f.kisa_sv_id) badges.push(`<span class="badge b-green" title="KISA SW보안약점"><a href="https://www.kisa.or.kr/" target="_blank" style="color:inherit;text-decoration:none">KISA ${f.kisa_sv_id}</a></span>`);
  (f.isms_p_controls||[]).forEach(c=>
    badges.push(`<span class="badge b-cyan" title="${c.name}"><a href="https://isms.kisa.or.kr/" target="_blank" style="color:inherit;text-decoration:none">ISMS-P ${c.control_id}</a></span>`)
  );
  (f.capec_ids||[]).slice(0,2).forEach(c=>
    badges.push(`<span class="badge b-purple" title="CAPEC 공격 패턴"><a href="https://capec.mitre.org/data/definitions/${c.replace('CAPEC-','')}.html" target="_blank" style="color:inherit;text-decoration:none">${c}</a></span>`)
  );
  (f.attack_ids||[]).slice(0,2).forEach(t=>
    badges.push(`<span class="badge b-red" title="MITRE ATT&CK"><a href="https://attack.mitre.org/techniques/${t.replace('.','/')}/" target="_blank" style="color:inherit;text-decoration:none">ATT&CK ${t}</a></span>`)
  );
  if(f.in_kev)   badges.push(`<span class="badge b-red" title="CISA Known Exploited Vulnerability — 즉시 패치 필요">⚡ CISA KEV</span>`);
  if(f.qrs)      badges.push(`<span class="badge b-yellow" title="Quantum Risk Score">QRS ${f.qrs}</span>`);

  // ISMS-P 테이블
  const ismsRows=(f.isms_p_controls||[]).map(c=>`
    <tr>
      <td><strong>${c.control_id}</strong></td>
      <td>${c.name}</td>
      <td style="color:var(--dim)">${c.category}</td>
      <td style="color:var(--dim);font-size:11px">${c.description}</td>
    </tr>`).join('');

  // 수정 코드 (언어별)
  const lang=(f.language||'python').toLowerCase();
  const cm=f.kisa_countermeasure||{};
  const sc=f.kisa_secure_code||{};
  const cmText=cm[lang]||cm.python||cm.java||Object.values(cm)[0]||f.fix||f.recommendation||'';
  const scText=sc[lang]||sc.python||sc.java||Object.values(sc)[0]||'';

  return `
<div class="fc" id="fc${i}">
  <div class="fc-head" onclick="togCard(${i})">
    <span class="sev ${sev}">${sev}</span>
    <span class="cat-tag" style="background:${catColor[cat]};color:${catText[cat]};border-color:${catBorder[cat]}">${cat}</span>
    <span class="fc-rule">${f.rule_id||f.name||'취약점'}</span>
    <span class="fc-file">${fname}${f.line?':'+f.line:''}</span>
    <span class="fc-chevron">▶</span>
  </div>
  <div class="fc-body">
    <!-- 배지 -->
    <div class="badge-row">${badges.join('')||'<span style="font-size:11px;color:var(--dim)">표준 매핑 정보 없음</span>'}</div>

    <!-- 탭 -->
    <div class="dtabs">
      <div class="dtab on"  onclick="setTab(${i},0)">📋 개요</div>
      <div class="dtab"     onclick="setTab(${i},1)">🔧 수정방법</div>
      <div class="dtab"     onclick="setTab(${i},2)">⚖️ ISMS-P</div>
      <div class="dtab"     onclick="setTab(${i},3)">🔗 참조</div>
    </div>

    <!-- 탭 패널 0: 개요 -->
    <div class="dpanel on" id="tp${i}_0">
      <div class="igrid">
        <div class="icard">
          <div class="ik">파일 경로</div>
          <div class="iv" style="color:var(--dim);font-family:monospace;font-size:11px;word-break:break-all">${f.filepath||'-'}</div>
        </div>
        <div class="icard">
          <div class="ik">라인 번호</div>
          <div class="iv">L${f.line||'-'} <span style="color:var(--dim)">(${f.language||'-'})</span></div>
        </div>
        <div class="icard">
          <div class="ik">QRS 위험 점수</div>
          <div class="iv" style="color:${f.qrs>=80?'var(--red)':f.qrs>=50?'var(--orange)':'var(--yellow)'}">${f.qrs||'-'}/100 <span style="font-size:10px;color:var(--dim)">${f.qrs_grade||''}</span></div>
        </div>
      </div>
      ${f.kisa_description?`
      <div class="desc-box">
        <div class="desc-hd" style="color:var(--orange)">⚠️ 취약점 설명 (KISA ${f.kisa_sv_id||''})</div>
        <div class="desc-tx">${f.kisa_description}</div>
      </div>`:''}
      ${f.kisa_cause?`
      <div class="desc-box">
        <div class="desc-hd" style="color:var(--yellow)">🔍 발생 원인</div>
        <div class="desc-tx">${f.kisa_cause}</div>
      </div>`:''}
      ${f.message||f.kr_description?`
      <div class="desc-box">
        <div class="desc-hd" style="color:var(--blue)">📝 점검 결과</div>
        <div class="desc-tx">${f.message||f.kr_description||''}</div>
      </div>`:''}
    </div>

    <!-- 탭 패널 1: 수정 방법 -->
    <div class="dpanel" id="tp${i}_1">
      ${cmText?`
      <div class="desc-box" style="border-color:rgba(0,255,136,.2)">
        <div class="desc-hd" style="color:var(--green)">🔧 조치 방법 (${lang})</div>
        <div class="desc-tx">${cmText}</div>
      </div>`:''}
      ${scText?`
      <div class="code-box">
        <div class="code-hd">✅ 안전한 코드 예시</div>
        <pre>${scText}</pre>
      </div>`:''}
      ${f.patch_guide&&!cmText?`
      <div class="desc-box" style="border-color:rgba(0,255,136,.2)">
        <div class="desc-hd" style="color:var(--green)">🔧 패치 가이드</div>
        <div class="desc-tx">${f.patch_guide}</div>
      </div>`:''}
      ${!cmText&&!scText&&!f.patch_guide?`<div style="color:var(--dim);font-size:12px;padding:12px 0">수정 가이드 정보 없음</div>`:''}
    </div>

    <!-- 탭 패널 2: ISMS-P -->
    <div class="dpanel" id="tp${i}_2">
      ${ismsRows?`
      <div style="margin-bottom:8px;font-size:11.5px;color:var(--dim)">이 취약점은 ISMS-P 아래 통제 항목에 해당합니다:</div>
      <div style="background:var(--bg4);border-radius:8px;overflow:hidden">
        <table class="isms-table">
          <tr><th>통제ID</th><th>통제명</th><th>영역</th><th>설명</th></tr>
          ${ismsRows}
        </table>
      </div>`:`<div style="color:var(--dim);font-size:12px;padding:12px 0">ISMS-P 매핑 정보 없음</div>`}
    </div>

    <!-- 탭 패널 3: 참조 -->
    <div class="dpanel" id="tp${i}_3">
      <div class="igrid">
        ${f.cwe?`<div class="icard"><div class="ik">CWE</div>
          <div class="iv"><a href="https://cwe.mitre.org/data/definitions/${f.cwe.replace('CWE-','')}.html" target="_blank">${f.cwe} ${f.cwe_name||''}</a></div></div>`:''}
        ${f.owasp?`<div class="icard"><div class="ik">OWASP</div>
          <div class="iv"><a href="https://owasp.org/Top10/" target="_blank">${f.owasp}</a></div></div>`:''}
        ${f.kisa_sv_id?`<div class="icard"><div class="ik">KISA SW보안약점</div>
          <div class="iv"><a href="https://www.kisa.or.kr/" target="_blank">SV ${f.kisa_sv_id} — ${f.kisa_name||''}</a></div></div>`:''}
        ${(f.capec_ids||[]).length?`<div class="icard"><div class="ik">CAPEC 공격 패턴</div>
          <div class="iv">${(f.capec_ids||[]).map(c=>`<a href="https://capec.mitre.org/data/definitions/${c.replace('CAPEC-','')}.html" target="_blank" style="display:block">${c}</a>`).join('')}</div></div>`:''}
        ${(f.attack_ids||[]).length?`<div class="icard"><div class="ik">MITRE ATT&amp;CK</div>
          <div class="iv">${(f.attack_ids||[]).map(t=>`<a href="https://attack.mitre.org/techniques/${t.replace('.','/')}/" target="_blank" style="display:block">${t}</a>`).join('')}</div></div>`:''}
        ${f.cvss_v3?`<div class="icard"><div class="ik">CVSS v3 점수</div>
          <div class="iv" style="color:${f.cvss_v3>=9?'var(--red)':f.cvss_v3>=7?'var(--orange)':'var(--yellow)'}">${f.cvss_v3}</div></div>`:''}
      </div>
      ${f.in_kev?`<div class="desc-box" style="border-color:rgba(255,59,92,.3);margin-top:8px">
        <div class="desc-hd" style="color:var(--red)">⚡ CISA KEV — 실제 악용 취약점</div>
        <div class="desc-tx">이 취약점은 CISA Known Exploited Vulnerabilities Catalog에 등재된 실제 공격에 사용되는 취약점입니다. <strong style="color:var(--red)">즉시 패치</strong>가 필요합니다.</div>
      </div>`:''}
    </div>
  </div>
</div>`;
}

function togCard(i){ document.getElementById('fc'+i).classList.toggle('open'); }
function setF(s){ curFilter=s; renderResults(); }
function setTab(i,t){
  for(let j=0;j<4;j++){
    const p=document.getElementById(`tp${i}_${j}`); if(p) p.className='dpanel'+(j===t?' on':'');
  }
  const tabs=document.querySelectorAll(`#fc${i} .dtab`);
  tabs.forEach((el,j)=>el.classList.toggle('on',j===t));
}

// ── 빠른 조회 ────────────────────────────────────────────────────
async function quick(type){
  const urlMap={cwe:'/api/v1/omnicve/cwe/top25',owasp:'/api/v1/omnicve/owasp/top10',
    kisa:'/api/v1/kisa/guides',pqc:'/api/v1/pqc/migration-guide',
    apt:'/api/v1/apt/profiles',kev:'/api/v1/zeroday/active'};
  document.getElementById('emptyState').style.display='none';
  document.getElementById('results').style.display='block';
  document.getElementById('results').innerHTML='<div style="padding:20px;color:var(--dim);font-size:12px">불러오는 중...</div>';
  const d=await fetch(urlMap[type]).then(r=>r.json()).catch(e=>({error:String(e)}));
  document.getElementById('results').innerHTML=`
    <div style="background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:18px">
      <div style="font-size:12px;font-weight:700;color:var(--blue);margin-bottom:12px">${urlMap[type]}</div>
      <pre style="font-size:11px;color:#94a3b8;overflow-x:auto;white-space:pre-wrap;line-height:1.7;max-height:65vh">${JSON.stringify(d,null,2)}</pre>
    </div>`;
}

document.addEventListener('DOMContentLoaded',()=>{
  document.getElementById('pathIn').addEventListener('keydown',e=>{ if(e.key==='Enter') startScan(); });
});
</script>
</body></html>"""
        return _HR3(content=html)
'''

with open('api/api_server.py', encoding='utf-8') as f:
    content = f.read()

start = content.find('    @app.get("/", include_in_schema=False)')
end   = content.find('\n    @app.get("/favicon', start)

if start > 0 and end > start:
    content = content[:start] + ROOT_HTML + content[end:]
    with open('api/api_server.py', 'w', encoding='utf-8') as f:
        f.write(content)
    print("✅ 상세 카드 UI 교체 완료")
else:
    print(f"❌ start={start} end={end}")
