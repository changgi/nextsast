"""
agents/orchestrator.py — NextSAST v7.1 AgentController
18개 AI 에이전트 통합 오케스트레이터
"""
from __future__ import annotations
import concurrent.futures, logging, time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

@dataclass
class AgentResult:
    agent_id:   str
    agent_name: str
    findings:   List[Dict] = field(default_factory=list)
    metadata:   Dict       = field(default_factory=dict)
    elapsed:    float      = 0.0
    status:     str        = "OK"
    exit_hint:  int        = 0
    error:      str        = ""

AGENT_CATALOG: Dict[int, Dict] = {
    1:  {"name": "Architecture Analyzer",     "group": "sast",      "critical": False},
    2:  {"name": "Compliance Auditor",         "group": "compliance","critical": False},
    3:  {"name": "Security Scanner",           "group": "sast",      "critical": True},
    4:  {"name": "SQL/PII Scanner",            "group": "sast",      "critical": True},
    5:  {"name": "AI Code Analyzer",           "group": "ai",        "critical": False},
    6:  {"name": "Shadow AI Controller",       "group": "ai",        "critical": False},
    7:  {"name": "Auto-PoC Validator",         "group": "vuln",      "critical": False},
    8:  {"name": "Platform Guard",             "group": "platform",  "critical": True},
    9:  {"name": "CVE Agent",                  "group": "vuln",      "critical": True},
    10: {"name": "DAST Orchestrator",          "group": "dast",      "critical": False},
    11: {"name": "Multi-SAST Fusion",          "group": "sast",      "critical": False},
    12: {"name": "Network Guard",              "group": "network",   "critical": True},
    13: {"name": "Container Guard",            "group": "container", "critical": False},
    14: {"name": "Forensic Guard",             "group": "forensic",  "critical": True},
    15: {"name": "Cache Analyzer",             "group": "forensic",  "critical": False},
    16: {"name": "Threat Intel Fusion",        "group": "intel",     "critical": True},
    17: {"name": "VirusTotal Guard",           "group": "forensic",  "critical": True},
    18: {"name": "SysmonGuard",                "group": "sysmon",    "critical": True},
    19: {"name": "AI Guardian",                "group": "ai",        "critical": False},
    20: {"name": "OmniCVE Analyst",            "group": "vuln",      "critical": True},
    21: {"name": "Asset Risk Manager",         "group": "asset",     "critical": True},
}

EXIT_CODES = {
    0:"정상", 1:"HIGH 경고", 2:"CRITICAL 차단", 3:"컴플라이언스 실패",
    4:"공급망 위험", 5:"Shadow AI 위반", 6:"플랫폼 실패",
    7:"신뢰성 실패", 8:"루트킷·악성코드", 9:"APT 공격 체인",
}

def _load_agent(agent_id: int) -> Optional[Any]:
    loaders = {
        9:  ("agents.agent9_cve",              "Agent9CVE"),
        10: ("agent_ext.agent10_dast",          "Agent10DASTOrchestrator"),
        11: ("agent_ext.agent11_sast_fusion",   "Agent11MultiSASTFusion"),
        12: ("agent_ext.agent12_network_guard", "Agent12NetworkGuard"),
        13: ("agent_ext.agent13_container_guard","Agent13ContainerGuard"),
        14: ("agent_ext.agent14_forensic_guard","Agent14ForensicGuard"),
        15: ("agent_ext.agent15_cache_analyzer","Agent15CacheAnalyzer"),
        16: ("agent_ext.agent16_threat_intel",  "Agent16ThreatIntel"),
        17: ("agent_ext.agent17_virustotal",    "Agent17VirusTotalGuard"),
        18: ("agent_ext.agent18_sysmon_guard",  "Agent18SysmonGuard"),
        19: ("agent_ext.agent19_ai_guardian",    "Agent19AIGuardian"),
        20: ("cve_pipeline.omnicve_fusion",       "OmniCVEFusion"),
        21: ("scanner.asset_risk_manager",        "AssetRiskManager"),
    }
    if agent_id not in loaders: return None
    try:
        import importlib
        mod = importlib.import_module(loaders[agent_id][0])
        return getattr(mod, loaders[agent_id][1])()
    except Exception as e:
        logger.debug("[Orch] A%d 로드실패: %s", agent_id, e)
        return None


class AgentOrchestrator:
    def __init__(self, max_workers:int=4, timeout_sec:int=120):
        self.max_workers  = max_workers
        self.timeout_sec  = timeout_sec
        self.results:     List[AgentResult] = []
        self._rig:        Dict[str,Any]     = {}

    def run_all(self, findings:List[Dict], scan_path:str=".",
                run_forensic:bool=True, run_sysmon:bool=True,
                run_vt:bool=True, run_sigma:bool=True,
                agent_ids:List[int]=None, parallel:bool=True) -> Dict:
        started = datetime.now(timezone.utc).isoformat()
        ctx = {"findings":findings,"scan_path":scan_path,
               "run_forensic":run_forensic,"scan_forensic":run_forensic,
               "check_vt":run_vt,"scan_processes":run_sysmon,
               "scan_network":run_sysmon,"scan_autoruns":run_sysmon,
               "scan_permissions":run_sysmon,"code_findings":findings,
               "scan_downloads":False}
        ids = agent_ids or list(AGENT_CATALOG.keys())
        if not run_forensic: ids = [i for i in ids if i not in (14,15)]
        if not run_sysmon:   ids = [i for i in ids if i != 18]
        if not run_vt:       ids = [i for i in ids if i != 17]

        if parallel and len(ids) > 3:
            ares = self._run_parallel(ids, ctx)
        else:
            ares = [self._run_one(i, ctx) for i in ids]
        self.results = ares
        self._rig    = self._build_rig(ares, findings)
        code         = self._exit_code(ares, self._rig)
        return {
            "started_at":started,"completed_at":datetime.now(timezone.utc).isoformat(),
            "agents_run":len(ares),"exit_code":code,
            "exit_reason":EXIT_CODES.get(code,""),
            "stats":self._stats(ares),"rig":self._rig,
            "results":[{"agent_id":r.agent_id,"agent_name":r.agent_name,
                        "status":r.status,"findings":len(r.findings),
                        "elapsed_s":r.elapsed,"error":r.error} for r in ares],
        }

    def _run_parallel(self, ids, ctx):
        out = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            fm = {ex.submit(self._run_one,i,ctx):i for i in ids}
            for f in concurrent.futures.as_completed(fm, timeout=self.timeout_sec+30):
                aid = fm[f]
                try:    out.append(f.result(timeout=self.timeout_sec))
                except: out.append(AgentResult(
                            agent_id=f"agent-{aid}",
                            agent_name=AGENT_CATALOG.get(aid,{}).get("name",""),
                            status="ERROR", error="실행 실패"))
        return out

    def _run_one(self, agent_id:int, ctx:dict) -> AgentResult:
        info  = AGENT_CATALOG.get(agent_id,{})
        name  = info.get("name","")
        start = time.time()
        agent = _load_agent(agent_id)
        if agent is None and agent_id > 8:
            return AgentResult(agent_id=f"agent-{agent_id}",
                               agent_name=name, status="SKIP")
        if agent is None:
            return self._builtin(agent_id, name, ctx, start)
        try:
            data = agent.run(ctx)
            return AgentResult(
                agent_id=f"agent-{agent_id}", agent_name=name,
                findings=data.get("findings",[])[:100], metadata=data,
                elapsed=round(time.time()-start,3),
                status="OK" if not data.get("error") else "WARN",
                error=data.get("error","")[:100])
        except Exception as e:
            return AgentResult(agent_id=f"agent-{agent_id}",
                               agent_name=name, status="ERROR",
                               elapsed=round(time.time()-start,3),
                               error=str(e)[:100])

    def _builtin(self, aid, name, ctx, start):
        f = ctx.get("findings",[])
        out = {
            1: [x for x in f if "arch" in x.get("rule_id","").lower()],
            2: (lambda: (__import__("compliance.isms_mapper",fromlist=["ISMSMapper"])
                         .ISMSMapper().map_findings(f).get("mapped",[])))()
               if False else [],
            3: [x for x in f if x.get("severity") in ("CRITICAL","HIGH")],
            4: [x for x in f if any(k in x.get("rule_id","").lower()
                                    for k in ("sql","pii","personal","주민"))],
            5: [x for x in f if "ai" in x.get("rule_id","").lower()],
            6: [x for x in f if "shadow" in x.get("rule_id","").lower()],
            7: [x for x in f if x.get("cve","")],
            8: [x for x in f if x.get("severity")=="CRITICAL"],
        }.get(aid,[])
        if aid == 2:
            try:
                from compliance.isms_mapper import ISMSMapper
                out = ISMSMapper().map_findings(f).get("mapped",[])
            except Exception:
                out = []
        return AgentResult(agent_id=f"agent-{aid}", agent_name=name,
                           findings=out[:50], elapsed=round(time.time()-start,3))

    def _build_rig(self, results, code_f):
        all_f = code_f[:]
        for r in results: all_f.extend(r.findings)
        sev = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
        for f in all_f:
            s = f.get("severity","MEDIUM")
            if s in sev: sev[s]+=1
        gr: Dict[str,float] = {}
        for r in results:
            try:
                aid   = int(r.agent_id.split("-")[-1])
                group = AGENT_CATALOG.get(aid,{}).get("group","other")
                score = (sum(1 for f in r.findings if f.get("severity")=="CRITICAL")*3 +
                         sum(1 for f in r.findings if f.get("severity")=="HIGH")*1.5)
                gr[group] = gr.get(group,0)+score
            except Exception: pass
        top = sorted([(r.agent_id,r.agent_name,
                       sum(1 for f in r.findings if f.get("severity") in ("CRITICAL","HIGH")))
                      for r in results], key=lambda x:x[2], reverse=True)[:5]
        return {
            "severity_counts":sev,"total_findings":len(all_f),"group_risk":gr,
            "top_risk_agents":[{"id":s[0],"name":s[1],"critical_high":s[2]} for s in top],
            "cve_list":list(set(f.get("cve","") for f in all_f if f.get("cve","")))[:20],
            "risk_score":min(sev["CRITICAL"]*5.0+sev["HIGH"]*2.0,100.0),
        }

    def _exit_code(self, results, rig):
        sev = rig.get("severity_counts",{})
        if sev.get("CRITICAL",0)>=1:
            for r in results:
                if r.agent_id=="agent-18" and                    r.metadata.get("analysis",{}).get("summary",{}).get("critical",0)>0:
                    return 8
            return 2
        if sev.get("HIGH",0)>=3: return 1
        for r in results:
            if r.agent_id=="agent-2" and r.status=="WARN": return 3
        return 0

    def _stats(self, results):
        return {"total":len(results),
                "ok":sum(1 for r in results if r.status=="OK"),
                "warn":sum(1 for r in results if r.status=="WARN"),
                "error":sum(1 for r in results if r.status=="ERROR"),
                "skip":sum(1 for r in results if r.status=="SKIP"),
                "total_findings":sum(len(r.findings) for r in results),
                "avg_elapsed_s":round(
                    sum(r.elapsed for r in results)/len(results) if results else 0,3)}

    def status(self) -> Dict:
        agent_status = []
        for aid, info in AGENT_CATALOG.items():
            agent = _load_agent(aid)
            agent_status.append({"id":aid,"name":info["name"],
                "group":info["group"],"critical":info["critical"],
                "available":(agent is not None) or (aid<=8)})
        return {"total":len(AGENT_CATALOG),
                "available":sum(1 for a in agent_status if a["available"]),
                "agents":agent_status,"exit_codes":EXIT_CODES,
                "groups":list(set(a["group"] for a in agent_status))}
