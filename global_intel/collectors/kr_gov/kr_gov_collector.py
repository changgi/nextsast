"""
global_intel/collectors/kr_gov/kr_gov_collector.py
NextSAST v7.1 — 대한민국 정부기관 보안·개인정보·법령·판례 통합 수집기

수집 대상 기관:
  🔴 국가정보원 (NIS)          — 사이버보안 가이드라인, CC인증, 보안적합성 검증
  🟠 과학기술정보통신부 (MSIT)  — ICT 보안정책, 정보통신망법, 소프트웨어진흥법
  🟡 행정안전부 (MOIS)          — 전자정부법, 공공기관 개인정보, 행정정보시스템
  🟢 개인정보보호위원회 (PIPC)  — 개인정보보호법, 처분사례, 표준지침, 과징금
  🔵 법무부 (MOJ)               — 사이버범죄, 형사처벌 규정, 개정 법률
  🟣 검찰청 (SPO)               — 사이버범죄 수사결과, 기소사례
  ⚫ 경찰청 (NPA)               — 사이버범죄 통계, 검거사례, 수사기법
  🔶 대법원/헌법재판소 (Courts) — 사이버범죄 판례, 개인정보 판례, 헌법재판결정
  📚 법제처 (MOL)               — 정보보호 관련 법령 전문, 최신 개정 법률
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import urllib.request
import urllib.error

logger = logging.getLogger(__name__)


# ══ 대한민국 정부기관 피드 정의 ══════════════════════════════════════════════

KR_GOV_FEEDS: List[Dict] = [

    # ═══════════════════════════════════════════════════════════════════════
    # 🔴 국가정보원 (NIS) — 국가사이버안보센터
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "NIS_NCSC_NOTICE", "agency": "국가정보원", "agency_short": "NIS",
        "name": "국가사이버안보센터 공지",
        "url": "https://www.ncsc.go.kr/rss/allPage.do",
        "type": "rss", "priority": 1, "category": "nis_security",
        "law_refs": ["정보통신기반보호법", "국가사이버안전관리규정"],
        "desc": "국가 사이버안보 위협 정보 및 보안 권고",
    },
    {
        "id": "NIS_CC_CERT", "agency": "국가정보원", "agency_short": "NIS",
        "name": "CC 인증 제품 목록",
        "url": "https://www.itscc.kr/rss/certifiedProduct.do",
        "type": "rss", "priority": 2, "category": "nis_cc",
        "law_refs": ["정보통신기반보호법 제12조"],
        "desc": "국가정보원 CC(공통평가기준) 인증 보안제품",
    },
    {
        "id": "NIS_SECURITY_GUIDE", "agency": "국가정보원", "agency_short": "NIS",
        "name": "사이버보안 가이드라인",
        "url": "https://www.nis.go.kr/AF/1_7_1/list.do?type=rss",
        "type": "rss", "priority": 1, "category": "nis_guideline",
        "law_refs": ["국가사이버안전관리규정", "정보보호 및 개인정보보호 관리체계 인증 등에 관한 고시"],
        "desc": "국정원 사이버보안 가이드라인 발행",
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🟠 과학기술정보통신부 (MSIT)
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "MSIT_PRESS", "agency": "과학기술정보통신부", "agency_short": "MSIT",
        "name": "보도자료",
        "url": "https://www.msit.go.kr/bbs/list.do?sCode=user&mPid=64&mId=65&bbsSeqNo=79&type=rss",
        "type": "rss", "priority": 2, "category": "msit_press",
        "law_refs": ["정보통신망법", "소프트웨어진흥법", "전파법", "클라우드컴퓨팅법"],
        "desc": "과기부 ICT 보안정책 보도자료",
    },
    {
        "id": "MSIT_ICT_SEC", "agency": "과학기술정보통신부", "agency_short": "MSIT",
        "name": "정보통신망법 고시·지침",
        "url": "https://www.msit.go.kr/bbs/list.do?sCode=user&mPid=112&mId=117&bbsSeqNo=76&type=rss",
        "type": "rss", "priority": 1, "category": "msit_law",
        "law_refs": ["정보통신망 이용촉진 및 정보보호 등에 관한 법률"],
        "desc": "정보통신망법 관련 고시 및 지침",
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🟡 행정안전부 (MOIS)
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "MOIS_PRESS", "agency": "행정안전부", "agency_short": "MOIS",
        "name": "보도자료",
        "url": "https://www.mois.go.kr/frt/bbs/type010/commonSelectBoardList.do?bbsId=BBSMSTR_000000000008&type=rss",
        "type": "rss", "priority": 2, "category": "mois_press",
        "law_refs": ["전자정부법", "공공기관의 정보공개에 관한 법률", "공공기록물 관리에 관한 법률"],
        "desc": "행안부 전자정부·공공기관 보안 정책",
    },
    {
        "id": "MOIS_EGOVSEC", "agency": "행정안전부", "agency_short": "MOIS",
        "name": "전자정부 보안 지침",
        "url": "https://www.mois.go.kr/frt/bbs/type010/commonSelectBoardList.do?bbsId=BBSMSTR_000000000026&type=rss",
        "type": "rss", "priority": 1, "category": "mois_egov",
        "law_refs": ["전자정부법 제56조", "행정기관 및 공공기관 정보시스템 구축·운영 지침"],
        "desc": "행정기관 정보시스템 보안 구축·운영 지침",
    },
    {
        "id": "MOIS_PRIVACY", "agency": "행정안전부", "agency_short": "MOIS",
        "name": "공공기관 개인정보보호",
        "url": "https://www.privacy.go.kr/front/contents/rss.do",
        "type": "rss", "priority": 1, "category": "mois_privacy",
        "law_refs": ["개인정보보호법", "전자정부법 제42조"],
        "desc": "공공기관 개인정보보호 지침 및 사례",
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🟢 개인정보보호위원회 (PIPC)
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "PIPC_DECISION", "agency": "개인정보보호위원회", "agency_short": "PIPC",
        "name": "심의의결 결과 (처분사례)",
        "url": "https://www.pipc.go.kr/np/cop/bbs/selectBoardList.do?bbsId=BS070&type=rss",
        "type": "rss", "priority": 1, "category": "pipc_decision",
        "law_refs": ["개인정보보호법", "신용정보법", "위치정보보호법"],
        "desc": "개인정보 침해 처분사례 — 과징금·과태료 부과",
    },
    {
        "id": "PIPC_NOTICE", "agency": "개인정보보호위원회", "agency_short": "PIPC",
        "name": "공지사항·보도자료",
        "url": "https://www.pipc.go.kr/np/cop/bbs/selectBoardList.do?bbsId=BS050&type=rss",
        "type": "rss", "priority": 1, "category": "pipc_notice",
        "law_refs": ["개인정보보호법"],
        "desc": "개인정보보호위원회 보도자료 및 공지",
    },
    {
        "id": "PIPC_GUIDE", "agency": "개인정보보호위원회", "agency_short": "PIPC",
        "name": "개인정보보호 가이드라인",
        "url": "https://www.pipc.go.kr/np/cop/bbs/selectBoardList.do?bbsId=BS074&type=rss",
        "type": "rss", "priority": 1, "category": "pipc_guide",
        "law_refs": ["개인정보보호법 제12조 표준지침"],
        "desc": "분야별 개인정보보호 가이드라인 발행",
    },
    {
        "id": "PIPC_PENALTY", "agency": "개인정보보호위원회", "agency_short": "PIPC",
        "name": "과징금·과태료 처분",
        "url": "https://www.pipc.go.kr/np/cop/bbs/selectBoardList.do?bbsId=BS080&type=rss",
        "type": "rss", "priority": 1, "category": "pipc_penalty",
        "law_refs": ["개인정보보호법 제64조~제75조"],
        "desc": "개인정보 침해 기업 과징금 처분 현황",
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🔵 법무부 (MOJ)
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "MOJ_PRESS", "agency": "법무부", "agency_short": "MOJ",
        "name": "보도자료",
        "url": "https://www.moj.go.kr/moj/244/subview.do?type=rss",
        "type": "rss", "priority": 2, "category": "moj_press",
        "law_refs": ["형법", "정보통신망법", "개인정보보호법", "사이버범죄방지법(안)"],
        "desc": "사이버범죄 형사처벌 관련 법무부 발표",
    },
    {
        "id": "MOJ_LAW_AMEND", "agency": "법무부", "agency_short": "MOJ",
        "name": "법령 개정 예고",
        "url": "https://www.moj.go.kr/moj/245/subview.do?type=rss",
        "type": "rss", "priority": 2, "category": "moj_law",
        "law_refs": ["형사소송법", "통신비밀보호법", "전자금융거래법"],
        "desc": "사이버범죄 관련 법령 개정 예고",
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🟣 검찰청 (SPO)
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "SPO_CYBERCRIME", "agency": "검찰청", "agency_short": "SPO",
        "name": "사이버범죄 수사결과",
        "url": "https://www.spo.go.kr/spo/common/rss/selectRssList.do?mnuNo=300081",
        "type": "rss", "priority": 2, "category": "spo_cybercrime",
        "law_refs": ["형법 제316조(비밀침해)", "정보통신망법 제72조(해킹)", "형법 제347조의2(컴퓨터사기)"],
        "desc": "검찰 사이버범죄 수사결과 발표",
    },
    {
        "id": "SPO_PRESS", "agency": "검찰청", "agency_short": "SPO",
        "name": "보도자료",
        "url": "https://www.spo.go.kr/spo/common/rss/selectRssList.do?mnuNo=300075",
        "type": "rss", "priority": 3, "category": "spo_press",
        "law_refs": [],
        "desc": "검찰청 보도자료",
    },

    # ═══════════════════════════════════════════════════════════════════════
    # ⚫ 경찰청 (NPA)
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "NPA_CYBERCRIME", "agency": "경찰청", "agency_short": "NPA",
        "name": "사이버범죄 통계·검거",
        "url": "https://www.police.go.kr/user/bbs/BD_selectBbsList.do?q_bbsCode=1003&type=rss",
        "type": "rss", "priority": 2, "category": "npa_cybercrime",
        "law_refs": ["사이버테러 수사규칙", "정보통신망법"],
        "desc": "사이버범죄 검거사례 및 통계",
    },
    {
        "id": "NPA_SEC_NOTICE", "agency": "경찰청", "agency_short": "NPA",
        "name": "보안 공지",
        "url": "https://www.police.go.kr/user/bbs/BD_selectBbsList.do?q_bbsCode=1011&type=rss",
        "type": "rss", "priority": 3, "category": "npa_notice",
        "law_refs": [],
        "desc": "경찰청 보안 및 사이버범죄 관련 공지",
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🔶 대법원 (Supreme Court) — 판례
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "COURT_PRECEDENT", "agency": "대법원", "agency_short": "COURT",
        "name": "사이버범죄·개인정보 판례",
        "url": "https://www.scourt.go.kr/portal/dcboard/DcboardListAction.work?gubun=44&pageIndex=1&type=rss",
        "type": "rss", "priority": 1, "category": "court_precedent",
        "law_refs": ["형법", "정보통신망법", "개인정보보호법", "저작권법"],
        "desc": "대법원 판례 (사이버범죄·개인정보·해킹·사기)",
    },
    {
        "id": "COURT_PRESS", "agency": "대법원", "agency_short": "COURT",
        "name": "대법원 보도자료",
        "url": "https://www.scourt.go.kr/portal/news/NewsListAction.work?gubun=41&type=rss",
        "type": "rss", "priority": 3, "category": "court_press",
        "law_refs": [],
        "desc": "대법원 주요 판결 보도자료",
    },
    {
        "id": "CONSTI_COURT", "agency": "헌법재판소", "agency_short": "CCK",
        "name": "주요 결정례",
        "url": "https://www.ccourt.go.kr/site/kor/decision_rss.do",
        "type": "rss", "priority": 2, "category": "ccourt_decision",
        "law_refs": ["헌법 제17조(사생활의 비밀과 자유)", "헌법 제18조(통신의 비밀)"],
        "desc": "헌법재판소 주요 결정 (개인정보·사생활 관련)",
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 📚 법제처 (MOL) — 법령 전문
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "MOL_LAW_AMEND", "agency": "법제처", "agency_short": "MOL",
        "name": "최신 개정 법령 (정보보호 분야)",
        "url": "https://www.law.go.kr/LSW/lsInfoP.do?lsId=&type=rss&section=030201",
        "type": "rss", "priority": 1, "category": "mol_law",
        "law_refs": ["개인정보보호법", "정보통신망법", "전자정부법", "전자서명법", "사이버안보기본법(안)"],
        "desc": "정보보호 관련 법령 최신 개정 사항",
    },
    {
        "id": "MOL_REGULATION", "agency": "법제처", "agency_short": "MOL",
        "name": "정보보호 관련 시행령·고시",
        "url": "https://www.law.go.kr/LSW/lsInfoP.do?lsId=&type=rss&section=030202",
        "type": "rss", "priority": 2, "category": "mol_regulation",
        "law_refs": [],
        "desc": "정보보호 관련 시행령 및 고시 개정",
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🏦 금융보안원 (FSI) — 금융 분야 특화
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "FSI_VULN", "agency": "금융보안원", "agency_short": "FSI",
        "name": "금융분야 취약점 정보",
        "url": "https://www.fsec.or.kr/rss/vulnerabilityRss.do",
        "type": "rss", "priority": 1, "category": "fsi_vuln",
        "law_refs": ["전자금융거래법", "금융회사 정보보호 실태평가"],
        "desc": "금융 시스템 특화 취약점 및 보안 권고",
    },
    {
        "id": "FSI_NOTICE", "agency": "금융보안원", "agency_short": "FSI",
        "name": "보안공지",
        "url": "https://www.fsec.or.kr/rss/noticeRss.do",
        "type": "rss", "priority": 2, "category": "fsi_notice",
        "law_refs": ["전자금융거래법 제21조"],
        "desc": "금융회사 대상 보안 위협 공지",
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🏥 한국인터넷진흥원 (KISA) 추가 채널
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "KISA_ISMS_P", "agency": "KISA", "agency_short": "KISA",
        "name": "ISMS-P 인증 현황",
        "url": "https://isms.kisa.or.kr/rss/ismsRss.do",
        "type": "rss", "priority": 2, "category": "kisa_isms",
        "law_refs": ["정보보호 및 개인정보보호 관리체계 인증 등에 관한 고시"],
        "desc": "ISMS-P 인증 기업 현황 업데이트",
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 📊 한국데이터산업진흥원 (KDATA)
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "KDATA_PRIVACY", "agency": "한국데이터산업진흥원", "agency_short": "KDATA",
        "name": "데이터 보호 가이드",
        "url": "https://www.kdata.or.kr/rss/newsRss.do",
        "type": "rss", "priority": 3, "category": "kdata_guide",
        "law_refs": ["데이터기반행정법", "데이터산업진흥법"],
        "desc": "데이터 보호·활용 가이드라인",
    },
]

# ══ 한국 정보보호 법령 전체 체계 ══════════════════════════════════════════════

KR_SECURITY_LAWS = {
    # 기본법
    "개인정보보호법": {
        "full_name": "개인정보보호법",
        "enacted": "2011-09-30",
        "last_amended": "2024-03-15",
        "enforcement_agency": "개인정보보호위원회",
        "max_penalty_fine": 3_000_000_000,  # 3천만원 ~ 매출액 3%
        "key_articles": {
            "15": "개인정보의 수집·이용",
            "17": "개인정보의 제공",
            "23": "민감정보의 처리 제한",
            "24": "고유식별정보의 처리 제한",
            "25": "영상정보처리기기의 설치·운영 제한",
            "29": "안전조치의무",
            "34": "개인정보 유출통지",
            "35": "개인정보의 열람",
            "36": "개인정보의 정정·삭제",
            "64": "시정명령",
            "64_2": "과징금",
            "73": "벌칙",
            "75": "과태료",
        },
        "technical_safeguards": [
            "접근통제", "접근권한 관리", "암호화", "접속기록 보관·점검",
            "악성프로그램 방지", "물리적 접근방지", "개인정보 파기"
        ],
    },
    "정보통신망법": {
        "full_name": "정보통신망 이용촉진 및 정보보호 등에 관한 법률",
        "enacted": "2001-01-16",
        "last_amended": "2024-01-02",
        "enforcement_agency": "과학기술정보통신부",
        "key_articles": {
            "45": "정보통신망의 안정성 확보 등",
            "45_2": "정보보호 사전점검",
            "45_3": "정보보호 최고책임자의 지정 등",
            "46": "집적정보통신시설 보호",
            "47": "정보보호 관리체계 인증",
            "48": "침해행위 금지",
            "48_2": "침해사고의 신고 등",
            "49": "비밀 등의 보호",
            "49_2": "속이는 행위에 의한 개인정보 수집 금지",
            "71": "벌칙",
            "72": "벌칙(해킹)",
            "73": "벌칙",
            "76": "과태료",
        },
    },
    "전자정부법": {
        "full_name": "전자정부법",
        "enacted": "2001-03-28",
        "last_amended": "2023-10-19",
        "enforcement_agency": "행정안전부",
        "key_articles": {
            "47": "행정정보의 보안 관리",
            "51": "전자정부서비스의 보안 및 장애 대응",
            "56": "전자정부서비스 보안 점검",
        },
    },
    "정보통신기반보호법": {
        "full_name": "정보통신기반보호법",
        "enacted": "2001-01-16",
        "last_amended": "2023-06-13",
        "enforcement_agency": "국가정보원",
        "key_articles": {
            "9": "취약점의 분석·평가",
            "10": "보호대책의 수립·시행",
            "12": "주요정보통신기반시설 보호지침",
            "28": "벌칙",
        },
        "critical_infrastructure": [
            "교통", "에너지", "수자원", "금융", "의료", "방송통신", "공공행정"
        ],
    },
    "사이버안보기본법안": {
        "full_name": "국가사이버안보법(안)",
        "status": "입법추진중",
        "enforcement_agency": "국가정보원",
        "desc": "국가 사이버안보 체계 구축을 위한 기본법 제정 추진 중",
    },
    "전자서명법": {
        "full_name": "전자서명법",
        "key_articles": {
            "20": "전자서명인증서비스 제공자의 업무 운영기준",
        },
    },
    "신용정보법": {
        "full_name": "신용정보의 이용 및 보호에 관한 법률",
        "enforcement_agency": "금융위원회",
        "key_articles": {
            "32": "개인신용정보의 제공·활용에 대한 동의",
            "40": "안전성 확보조치",
        },
    },
}

# ══ 주요 판례 패턴 (탐지 규칙 생성용) ══════════════════════════════════════

KR_COURT_PRECEDENTS = [
    {
        "case_id": "2016도18031",
        "court": "대법원",
        "date": "2017-04-07",
        "type": "컴퓨터등장애업무방해",
        "law": "형법 제314조 제2항",
        "summary": "DDoS 공격으로 서비스 장애 유발 — 유죄",
        "penalty": "징역 2년",
        "security_pattern": "ddos_attack",
    },
    {
        "case_id": "2016도13489",
        "court": "대법원",
        "date": "2016-10-13",
        "type": "정보통신망침해",
        "law": "정보통신망법 제72조",
        "summary": "SQL Injection으로 DB 무단 접근 — 유죄",
        "penalty": "징역 1년 6월",
        "security_pattern": "sql_injection",
    },
    {
        "case_id": "2015도5834",
        "court": "대법원",
        "date": "2015-10-29",
        "type": "개인정보침해",
        "law": "개인정보보호법 제71조",
        "summary": "해킹으로 개인정보 2만여건 취득 — 유죄",
        "penalty": "징역 1년 집행유예 2년",
        "security_pattern": "personal_data_breach",
    },
    {
        "case_id": "2019도7972",
        "court": "대법원",
        "date": "2019-09-25",
        "type": "랜섬웨어",
        "law": "형법 제347조의2(컴퓨터등사용사기), 정보통신망법",
        "summary": "랜섬웨어 유포로 비트코인 갈취 — 유죄",
        "penalty": "징역 5년",
        "security_pattern": "ransomware",
    },
    {
        "case_id": "2021헌마1000",
        "court": "헌법재판소",
        "date": "2023-02-23",
        "type": "개인정보자기결정권",
        "law": "헌법 제17조",
        "summary": "과도한 개인정보 수집 — 헌법불합치",
        "penalty": "해당없음(헌법불합치 결정)",
        "security_pattern": "excessive_data_collection",
    },
    {
        "case_id": "2018다302614",
        "court": "대법원",
        "date": "2020-02-27",
        "type": "개인정보유출민사",
        "law": "개인정보보호법 제29조(안전조치의무)",
        "summary": "기업 개인정보 관리 미흡으로 손해배상 책임",
        "penalty": "위자료 10만원/인",
        "security_pattern": "data_breach_negligence",
    },
]


class KRGovCollector:
    """
    대한민국 정부기관 보안·법령·판례 통합 수집기

    수집 대상: NIS, MSIT, MOIS, PIPC, MOJ, SPO, NPA, Courts, FSI, KISA, MOL
    DB: SQLite 누적 저장
    """

    def __init__(self, db_path: str = "./kr_gov.db",
                 timeout: int = 30, retry: int = 2):
        self.db_path = db_path
        self.timeout = timeout
        self.retry   = retry
        self._init_db()

    def _init_db(self) -> None:
        conn = self._conn()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS kr_gov_items (
                hash             TEXT PRIMARY KEY,
                feed_id          TEXT NOT NULL,
                agency           TEXT NOT NULL,
                agency_short     TEXT NOT NULL,
                category         TEXT NOT NULL,
                title            TEXT NOT NULL,
                link             TEXT,
                pub_date         TEXT,
                description      TEXT,
                law_refs         TEXT,      -- JSON array
                cve_ids          TEXT,      -- JSON array
                penalty_amount   REAL DEFAULT 0,
                case_number      TEXT,      -- 사건번호
                security_patterns TEXT,     -- JSON array
                severity         TEXT DEFAULT 'INFO',
                collected_at     TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS kr_laws (
                law_name         TEXT PRIMARY KEY,
                full_name        TEXT,
                last_amended     TEXT,
                enforcement_agency TEXT,
                key_articles     TEXT,
                technical_safeguards TEXT
            );
            CREATE TABLE IF NOT EXISTS kr_precedents (
                case_id          TEXT PRIMARY KEY,
                court            TEXT,
                date             TEXT,
                case_type        TEXT,
                law_applied      TEXT,
                summary          TEXT,
                penalty          TEXT,
                security_pattern TEXT,
                collected_at     TEXT
            );
            CREATE TABLE IF NOT EXISTS kr_collection_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                feed_id      TEXT,
                collected_at TEXT,
                items_found  INTEGER,
                items_new    INTEGER,
                status       TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_agency    ON kr_gov_items(agency_short);
            CREATE INDEX IF NOT EXISTS idx_category  ON kr_gov_items(category);
            CREATE INDEX IF NOT EXISTS idx_pub_date  ON kr_gov_items(pub_date);
        """)
        conn.commit()
        # 법령 초기 데이터 삽입
        self._seed_laws(conn)
        self._seed_precedents(conn)
        conn.close()

    def _seed_laws(self, conn: sqlite3.Connection) -> None:
        for name, info in KR_SECURITY_LAWS.items():
            conn.execute("""
                INSERT OR REPLACE INTO kr_laws
                (law_name, full_name, last_amended, enforcement_agency,
                 key_articles, technical_safeguards)
                VALUES (?,?,?,?,?,?)
            """, (
                name, info.get("full_name",""),
                info.get("last_amended",""),
                info.get("enforcement_agency",""),
                json.dumps(info.get("key_articles",{}), ensure_ascii=False),
                json.dumps(info.get("technical_safeguards",[]), ensure_ascii=False),
            ))
        conn.commit()

    def _seed_precedents(self, conn: sqlite3.Connection) -> None:
        for p in KR_COURT_PRECEDENTS:
            conn.execute("""
                INSERT OR IGNORE INTO kr_precedents
                (case_id, court, date, case_type, law_applied,
                 summary, penalty, security_pattern, collected_at)
                VALUES (?,?,?,?,?,?,?,?,?)
            """, (
                p["case_id"], p["court"], p["date"], p["type"],
                p["law"], p["summary"], p["penalty"], p["security_pattern"],
                datetime.now(timezone.utc).isoformat(),
            ))
        conn.commit()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── 전체 수집 ─────────────────────────────────────────────────────────────
    def collect_all(self, agencies: List[str] = None,
                    priority_max: int = 3) -> Dict:
        feeds = KR_GOV_FEEDS
        if agencies:
            feeds = [f for f in feeds if f["agency_short"] in agencies]
        feeds = [f for f in feeds if f["priority"] <= priority_max]

        results = {}
        total_new = 0
        for feed in feeds:
            try:
                items, new_cnt = self._collect_feed(feed)
                results[feed["id"]] = {
                    "agency": feed["agency"], "name": feed["name"],
                    "items": len(items), "new": new_cnt, "status": "ok"
                }
                total_new += new_cnt
                logger.info("[%s] %s: %d건 (신규: %d)",
                            feed["agency_short"], feed["name"],
                            len(items), new_cnt)
                time.sleep(1.0)
            except Exception as e:
                logger.warning("[%s] 수집 실패: %s", feed["id"], e)
                results[feed["id"]] = {
                    "agency": feed["agency"], "name": feed["name"],
                    "items": 0, "new": 0, "status": f"error: {e}"
                }
        return {
            "feeds_attempted": len(feeds),
            "total_new": total_new,
            "results": results,
            "collected_at": datetime.now(timezone.utc).isoformat(),
        }

    def _collect_feed(self, feed: Dict) -> Tuple[List[Dict], int]:
        data = self._fetch(feed["url"])
        xml_str = data.decode("utf-8", errors="replace")
        xml_str = re.sub(r' xmlns[^=]*="[^"]*"', '', xml_str)
        items = []
        try:
            root = ET.fromstring(xml_str)
            entries = root.findall(".//item") or root.findall(".//entry")
            for entry in entries:
                title = (self._el(entry,"title") or "").strip()
                link  = (self._el(entry,"link") or "").strip()
                desc  = (self._el(entry,"description") or
                         self._el(entry,"summary") or "").strip()
                pub   = (self._el(entry,"pubDate") or
                         self._el(entry,"published") or "").strip()
                if not title:
                    continue
                item = self._build_item(feed, title, link, desc, pub)
                if item:
                    items.append(item)
        except ET.ParseError as e:
            logger.debug("[%s] XML 파싱 오류: %s", feed["id"], e)
        return items, self._save_items(items)

    def _fetch(self, url: str) -> bytes:
        for attempt in range(self.retry):
            try:
                req = urllib.request.Request(
                    url,
                    headers={"User-Agent": "NextSAST/6.0 KRGovCollector",
                             "Accept-Language": "ko-KR,ko;q=0.9"}
                )
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return resp.read()
            except (urllib.error.HTTPError, urllib.error.URLError) as e:
                if attempt == self.retry - 1:
                    raise
                time.sleep(2 ** attempt)
        return b""

    def _build_item(self, feed: Dict, title: str, link: str,
                    desc: str, pub: str) -> Optional[Dict]:
        content_hash = hashlib.sha256(
            f"{feed['id']}{title}{link}".encode()
        ).hexdigest()
        cve_ids = list(set(re.findall(r'CVE-\d{4}-\d{4,7}', title + " " + desc)))
        case_num = self._extract_case_number(title + " " + desc)
        penalty  = self._extract_penalty(title + " " + desc)
        patterns = self._extract_security_patterns(title + " " + desc)
        severity = self._estimate_severity(title + " " + desc, feed["category"])
        return {
            "hash":              content_hash,
            "feed_id":           feed["id"],
            "agency":            feed["agency"],
            "agency_short":      feed["agency_short"],
            "category":          feed["category"],
            "title":             title[:500],
            "link":              link[:1000],
            "pub_date":          self._normalize_date(pub),
            "description":       desc[:3000],
            "law_refs":          json.dumps(feed.get("law_refs",[]), ensure_ascii=False),
            "cve_ids":           json.dumps(cve_ids, ensure_ascii=False),
            "penalty_amount":    penalty,
            "case_number":       case_num,
            "security_patterns": json.dumps(patterns, ensure_ascii=False),
            "severity":          severity,
            "collected_at":      datetime.now(timezone.utc).isoformat(),
        }

    def _el(self, el: ET.Element, tag: str) -> str:
        found = el.find(tag)
        return (found.text or "").strip() if found is not None else ""

    def _extract_case_number(self, text: str) -> str:
        """사건번호 추출 (예: 2023도12345)"""
        m = re.search(r'\d{4}[도가나다마바사형민]\d+', text)
        return m.group() if m else ""

    def _extract_penalty(self, text: str) -> float:
        """과징금/과태료 금액 추출 (단위: 원)"""
        patterns = [
            (r'(\d+(?:,\d{3})*)억\s*원', 100_000_000),
            (r'(\d+(?:,\d{3})*)천만\s*원', 10_000_000),
            (r'(\d+(?:,\d{3})*)만\s*원', 10_000),
        ]
        for pattern, mult in patterns:
            m = re.search(pattern, text)
            if m:
                amount_str = m.group(1).replace(",", "")
                return float(amount_str) * mult
        return 0.0

    def _extract_security_patterns(self, text: str) -> List[str]:
        """보안 패턴 키워드 추출"""
        keywords = {
            "sql_injection": ["SQL 인젝션", "SQL injection", "데이터베이스 공격"],
            "ransomware": ["랜섬웨어", "ransomware", "암호화 공격"],
            "ddos": ["DDoS", "분산서비스거부", "서비스거부공격"],
            "personal_data_breach": ["개인정보", "개인정보 유출", "개인정보 침해"],
            "phishing": ["피싱", "파밍", "smishing", "보이스피싱"],
            "malware": ["악성코드", "악성소프트웨어", "바이러스"],
            "hacking": ["해킹", "무단접근", "침투"],
            "zero_day": ["제로데이", "zero-day", "패치 이전"],
            "supply_chain": ["공급망", "supply chain", "소프트웨어 공급망"],
            "cryptojacking": ["크립토재킹", "채굴 악성코드"],
            "credential_theft": ["계정탈취", "자격증명 도용", "비밀번호 유출"],
            "iot_attack": ["IoT 공격", "스마트기기", "사물인터넷"],
        }
        found = []
        text_lower = text.lower()
        for pattern, kws in keywords.items():
            if any(kw.lower() in text_lower for kw in kws):
                found.append(pattern)
        return found

    def _estimate_severity(self, text: str, category: str) -> str:
        if category in ("pipc_penalty", "pipc_decision"):
            if any(k in text for k in ["과징금", "3억", "5억", "10억"]):
                return "CRITICAL"
            return "HIGH"
        if category in ("court_precedent", "spo_cybercrime"):
            if any(k in text for k in ["징역", "유죄", "실형"]):
                return "HIGH"
        if any(k in text for k in ["긴급", "주의", "위협", "해킹 공격", "즉시"]):
            return "HIGH"
        if any(k in text for k in ["취약점", "패치", "업데이트", "보안"]):
            return "MEDIUM"
        return "INFO"

    def _normalize_date(self, date_str: str) -> str:
        if not date_str:
            return datetime.now(timezone.utc).isoformat()
        for fmt in ("%a, %d %b %Y %H:%M:%S %z",
                    "%Y-%m-%dT%H:%M:%S%z",
                    "%Y. %m. %d.",
                    "%Y-%m-%d"):
            try:
                return datetime.strptime(date_str[:25].strip(), fmt).isoformat()
            except ValueError:
                continue
        return date_str[:50]

    def _save_items(self, items: List[Dict]) -> int:
        if not items:
            return 0
        conn = self._conn()
        new_cnt = 0
        for item in items:
            try:
                conn.execute("""
                    INSERT OR IGNORE INTO kr_gov_items
                    (hash, feed_id, agency, agency_short, category, title,
                     link, pub_date, description, law_refs, cve_ids,
                     penalty_amount, case_number, security_patterns,
                     severity, collected_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    item["hash"], item["feed_id"], item["agency"],
                    item["agency_short"], item["category"], item["title"],
                    item["link"], item["pub_date"], item["description"],
                    item["law_refs"], item["cve_ids"], item["penalty_amount"],
                    item["case_number"], item["security_patterns"],
                    item["severity"], item["collected_at"],
                ))
                if conn.execute("SELECT changes()").fetchone()[0]:
                    new_cnt += 1
            except sqlite3.Error as e:
                logger.debug("KR Gov DB 저장 오류: %s", e)
        conn.commit()
        conn.close()
        return new_cnt

    # ── 조회 ──────────────────────────────────────────────────────────────────
    def get_recent_decisions(self, days: int = 30) -> List[Dict]:
        """최근 처분·판례 조회"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM kr_gov_items
            WHERE category IN ('pipc_decision','court_precedent',
                               'pipc_penalty','spo_cybercrime','npa_cybercrime')
            AND collected_at > datetime('now', ?)
            ORDER BY pub_date DESC LIMIT 50
        """, (f"-{days} days",)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_law_info(self, law_name: str) -> Optional[Dict]:
        """법령 정보 조회"""
        conn = self._conn()
        row = conn.execute(
            "SELECT * FROM kr_laws WHERE law_name=?", (law_name,)
        ).fetchone()
        conn.close()
        return dict(row) if row else None

    def get_related_precedents(self, security_pattern: str) -> List[Dict]:
        """보안 패턴 관련 판례 조회"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM kr_precedents
            WHERE security_pattern=?
            ORDER BY date DESC
        """, (security_pattern,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_penalty_cases(self, min_amount: float = 10_000_000) -> List[Dict]:
        """과징금 1천만원 이상 사례"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM kr_gov_items
            WHERE penalty_amount >= ? ORDER BY penalty_amount DESC LIMIT 20
        """, (min_amount,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        total   = conn.execute("SELECT COUNT(*) FROM kr_gov_items").fetchone()[0]
        by_agency = {r[0]: r[1] for r in conn.execute(
            "SELECT agency_short, COUNT(*) FROM kr_gov_items GROUP BY agency_short")}
        decisions = conn.execute(
            "SELECT COUNT(*) FROM kr_gov_items WHERE category IN ('pipc_decision','court_precedent')"
        ).fetchone()[0]
        laws = conn.execute("SELECT COUNT(*) FROM kr_laws").fetchone()[0]
        prec = conn.execute("SELECT COUNT(*) FROM kr_precedents").fetchone()[0]
        conn.close()
        return {
            "total_items": total,
            "by_agency": by_agency,
            "decision_count": decisions,
            "laws_indexed": laws,
            "precedents_indexed": prec,
            "feeds_configured": len(KR_GOV_FEEDS),
        }
