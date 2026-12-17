"""
scanner/quantum_safe_auditor.py
NextSAST v7.1 — Quantum-Safe 암호화 감사기 (Post-Quantum Cryptography)

양자컴퓨터 시대에 취약한 암호화 알고리즘을 식별하고
NIST PQC 표준 알고리즘으로의 전환을 권고합니다.

[NIST PQC 표준 (2024.08 최종 확정)]
  - ML-KEM (Kyber)    : 키 교환 (FIPS 203)
  - ML-DSA (Dilithium): 디지털 서명 (FIPS 204)
  - SLH-DSA (SPHINCS+): 디지털 서명 (FIPS 205)
  - BIKE·HQC·McEliece : 후보 (Round 4)

[양자 취약 알고리즘]
  - RSA (모든 키 길이) — Shor 알고리즘으로 파괴
  - ECDSA·ECDH — Shor 알고리즘으로 파괴
  - DH (Diffie-Hellman) — Shor 알고리즘으로 파괴
  - 대칭키는 안전 (AES-256 → 그로버 알고리즘으로 128비트 수준으로 약화)

참조:
  NIST FIPS 203/204/205 (2024.08)
  KISA 양자내성암호 전환 로드맵 (2023)
  NSA CNSA 2.0 (2022)
"""
from __future__ import annotations
import re
from pathlib import Path
from typing import Dict, List, Optional

# 양자 취약 알고리즘 패턴
QUANTUM_VULNERABLE = {
    # 공개키 암호 (완전 파괴)
    "RSA":       {"type":"public_key","threat":"shor","severity":"CRITICAL",
                  "reason":"양자컴퓨터 Shor 알고리즘으로 RSA 키 인수분해 가능",
                  "timeline":"~2030년 예상 위협"},
    "ECDSA":     {"type":"public_key","threat":"shor","severity":"CRITICAL",
                  "reason":"타원곡선 이산대수 문제가 Shor 알고리즘으로 해결 가능",
                  "timeline":"~2030년 예상 위협"},
    "ECDH":      {"type":"key_exchange","threat":"shor","severity":"CRITICAL",
                  "reason":"ECDH 키 교환이 양자 공격에 취약",
                  "timeline":"~2030년 예상 위협"},
    "DH":        {"type":"key_exchange","threat":"shor","severity":"CRITICAL",
                  "reason":"Diffie-Hellman 이산대수 문제 파괴",
                  "timeline":"~2030년 예상 위협"},
    "DSA":       {"type":"signature","threat":"shor","severity":"CRITICAL",
                  "reason":"DSA 이산대수 문제 파괴",
                  "timeline":"~2030년 예상 위협"},
    # 대칭키 (약화 — 교체 권고)
    "AES-128":   {"type":"symmetric","threat":"grover","severity":"HIGH",
                  "reason":"그로버 알고리즘으로 보안 강도 절반(64비트) 수준으로 약화",
                  "timeline":"AES-256으로 교체 권고"},
    "3DES":      {"type":"symmetric","threat":"grover","severity":"CRITICAL",  # nextsast:ignore — 알고리즘 분류 표
                  "reason":"이미 취약 + 양자 공격까지 추가",
                  "timeline":"즉시 AES-256으로 교체"},
    "MD5":       {"type":"hash","threat":"classical","severity":"CRITICAL",
                  "reason":"충돌 공격 이미 실용적 + 양자 가속",
                  "timeline":"즉시 SHA-256/SHA-3으로 교체"},
    "SHA-1":     {"type":"hash","threat":"classical","severity":"CRITICAL",
                  "reason":"SHAttered 공격 실용적 + 양자 가속",
                  "timeline":"즉시 SHA-256/SHA-3으로 교체"},
}

# NIST PQC 권장 알고리즘 (2024 확정)
NIST_PQC_RECOMMENDED = {
    "ML-KEM":    {"fips":"FIPS 203","type":"key_encapsulation","basis":"lattice",
                  "usage":"TLS 키 교환, 세션 키 생성",
                  "note":"이전 명칭: Kyber"},
    "ML-DSA":    {"fips":"FIPS 204","type":"signature","basis":"lattice",
                  "usage":"코드 서명, 인증서",
                  "note":"이전 명칭: CRYSTALS-Dilithium"},
    "SLH-DSA":   {"fips":"FIPS 205","type":"signature","basis":"hash",
                  "usage":"장기 보존 서명, 소프트웨어 서명",
                  "note":"이전 명칭: SPHINCS+"},
    "AES-256":   {"fips":"FIPS 197","type":"symmetric","basis":"block_cipher",
                  "usage":"데이터 암호화 (그로버 공격에도 128비트 안전성 유지)",
                  "note":"GCM 모드 권장"},
    "SHA-3":     {"fips":"FIPS 202","type":"hash","basis":"sponge",
                  "usage":"해시, HMAC",
                  "note":"SHA-3-256/384/512"},
    "SHA-256":   {"fips":"FIPS 180-4","type":"hash","basis":"merkle-damgard",
                  "usage":"일반 해시 (단기)","note":"중기적으로 SHA-3로 전환 권고"},
    "ARIA":      {"fips":None,"type":"symmetric","basis":"block_cipher",
                  "usage":"한국 표준 (ISO/IEC 18033-3)","note":"국산 블록암호 국제표준"},
}

# 코드 패턴 탐지
QUANTUM_CODE_PATTERNS = [
    # RSA
    {"pattern": r"RSA|rsa_key|RSAKey|generateKeyPair.*RSA",  "algo":"RSA",    "severity":"CRITICAL"},
    {"pattern": r"getKeyPair\(.*2048\)|RSA.*1024|RSA.*2048", "algo":"RSA",    "severity":"CRITICAL"},
    # ECDSA/ECDH
    {"pattern": r"ECDSA|ECDSAKey|ec\.generate|secp256|P-256","algo":"ECDSA",  "severity":"CRITICAL"},  # nextsast:ignore — 알고리즘 분류 표
    {"pattern": r"ECDH|ECDHKey|ecdh\.generateKeys",          "algo":"ECDH",   "severity":"CRITICAL"},
    # DH
    {"pattern": r"DiffieHellman|dhparam|dh\.generateKeys",   "algo":"DH",     "severity":"CRITICAL"},
    # 취약 해시
    {"pattern": r"MD5|hashlib\.md5|MessageDigest\.MD5",      "algo":"MD5",    "severity":"CRITICAL"},
    {"pattern": r"SHA-1|sha1|hashlib\.sha1|SHA1",            "algo":"SHA-1",  "severity":"CRITICAL"},
    # AES-128
    {"pattern": r'AES.*128|aes-128|Cipher.*AES.*128',        "algo":"AES-128","severity":"HIGH"},
    # 3DES
    {"pattern": r"3DES|TripleDES|DESede|des3",               "algo":"3DES",   "severity":"CRITICAL"},  # nextsast:ignore — 알고리즘 분류 표
]


class QuantumSafeAuditor:
    """Post-Quantum Cryptography 감사기"""

    def scan_file(self, filepath: str) -> List[Dict]:
        """단일 파일 양자 취약 암호화 탐지"""
        findings = []
        try:
            content = Path(filepath).read_text(encoding="utf-8", errors="replace")
            lines   = content.split("\n")
        except Exception:
            return []

        for rule in QUANTUM_CODE_PATTERNS:
            pattern = rule["pattern"]
            algo    = rule["algo"]
            try:
                for ln, line in enumerate(lines, 1):
                    if re.search(pattern, line, re.I):
                        info = QUANTUM_VULNERABLE.get(algo, {})
                        finding = {
                            "rule_id":   f"ULTRA-PQC-{algo.replace('-','')}-001",
                            "severity":  rule["severity"],
                            "category":  "quantum_unsafe",
                            "algorithm": algo,
                            "filepath":  filepath,
                            "line":      ln,
                            "code_line": line.strip()[:100],
                            "reason":    info.get("reason",""),
                            "timeline":  info.get("timeline",""),
                            "threat":    info.get("threat",""),
                            "migration": self._get_migration(algo),
                            "nist_ref":  self._get_nist_ref(algo),
                        }
                        findings.append(finding)
                        break  # 파일당 1개 탐지
            except re.error:
                pass

        return findings

    def scan_directory(self, directory: str,
                        extensions: List[str] = None) -> Dict:
        """디렉토리 전체 PQC 감사"""
        extensions = extensions or [
            ".py",".java",".js",".ts",".go",".rs",".kt",".swift",".rb",".php"
        ]
        base     = Path(directory)
        findings = []
        scanned  = 0

        for ext in extensions:
            for f in base.rglob(f"*{ext}"):
                if "__pycache__" in str(f) or ".git" in str(f):
                    continue
                result = self.scan_file(str(f))
                findings.extend(result)
                scanned += 1

        # 알고리즘별 집계
        by_algo = {}
        for f in findings:
            algo = f["algorithm"]
            by_algo[algo] = by_algo.get(algo, 0) + 1

        return {
            "directory":  directory,
            "scanned_files": scanned,
            "findings":   findings,
            "total":      len(findings),
            "critical":   sum(1 for f in findings if f["severity"]=="CRITICAL"),
            "by_algorithm": by_algo,
            "nist_pqc":   list(NIST_PQC_RECOMMENDED.keys()),
            "migration_guide": self.get_migration_guide(),
        }

    def _get_migration(self, algo: str) -> str:
        """알고리즘별 전환 가이드"""
        migration_map = {
            "RSA":    "ML-KEM (키 교환) + ML-DSA (서명) — FIPS 203/204",
            "ECDSA":  "ML-DSA (FIPS 204) 또는 SLH-DSA (FIPS 205)",
            "ECDH":   "ML-KEM (FIPS 203) — Kyber 기반",
            "DH":     "ML-KEM (FIPS 203)",
            "DSA":    "ML-DSA (FIPS 204)",
            "MD5":    "SHA-3-256 또는 SHA-256",
            "SHA-1":  "SHA-3-256 또는 SHA-256",
            "AES-128":"AES-256-GCM (그로버 공격 대비)",
            "3DES":   "AES-256-GCM (즉시 교체 필수)",  # nextsast:ignore — 알고리즘 분류 표
        }
        return migration_map.get(algo, "NIST PQC 가이드라인 참조")

    def _get_nist_ref(self, algo: str) -> str:
        """NIST 참조"""
        refs = {
            "RSA":    "NIST FIPS 203/204 (ML-KEM/ML-DSA)",
            "ECDSA":  "NIST FIPS 204 (ML-DSA)",
            "ECDH":   "NIST FIPS 203 (ML-KEM)",
            "MD5":    "NIST FIPS 202 (SHA-3)",
            "SHA-1":  "NIST FIPS 202 (SHA-3)",
            "AES-128":"NIST FIPS 197 (AES-256)",
        }
        return refs.get(algo, "https://csrc.nist.gov/Projects/post-quantum-cryptography")

    def get_migration_guide(self) -> Dict:
        """PQC 전환 로드맵"""
        return {
            "phases": [
                {"phase": 1, "timeline":"즉시", "action":
                 "MD5·SHA-1·3DES·RC4 즉시 제거, AES-256·SHA-256으로 교체"},  # nextsast:ignore — 알고리즘 분류 표
                {"phase": 2, "timeline":"2025~2027", "action":
                 "RSA·ECDSA·ECDH를 하이브리드(RSA+ML-KEM)로 전환"},
                {"phase": 3, "timeline":"2027~2030", "action":
                 "완전 PQC 전환: ML-KEM+ML-DSA 단독 사용"},
                {"phase": 4, "timeline":"2030+", "action":
                 "레거시 고전 암호 완전 퇴역"},
            ],
            "nist_standards": {
                "FIPS 203":"ML-KEM (키 교환) — 2024.08 확정",
                "FIPS 204":"ML-DSA (서명) — 2024.08 확정",
                "FIPS 205":"SLH-DSA (서명) — 2024.08 확정",
            },
            "kisa_guidance": "KISA 양자내성암호 전환 로드맵 (2023)",
            "recommended":   list(NIST_PQC_RECOMMENDED.keys()),
        }

    def check_algorithm_safety(self, algorithm: str) -> Dict:
        """알고리즘 양자 안전성 확인"""
        algo_upper = algorithm.upper().replace("-","")
        # 취약 확인
        for algo_name, info in QUANTUM_VULNERABLE.items():
            if algo_name.replace("-","").upper() in algo_upper:
                return {
                    "algorithm": algorithm,
                    "quantum_safe": False,
                    "severity":    info["severity"],
                    "threat":      info["threat"],
                    "reason":      info["reason"],
                    "migration":   self._get_migration(algo_name),
                    "nist_ref":    self._get_nist_ref(algo_name),
                }
        # 권장 확인
        for pqc_name in NIST_PQC_RECOMMENDED:
            if pqc_name.replace("-","").upper() in algo_upper:
                return {
                    "algorithm":   algorithm,
                    "quantum_safe":True,
                    "nist_standard":NIST_PQC_RECOMMENDED[pqc_name]["fips"],
                }
        return {"algorithm":algorithm,"quantum_safe":None,"status":"unknown"}

    def stats(self) -> Dict:
        return {
            "quantum_vulnerable_algos": len(QUANTUM_VULNERABLE),
            "nist_pqc_standards":       len(NIST_PQC_RECOMMENDED),
            "detection_patterns":       len(QUANTUM_CODE_PATTERNS),
            "nist_finalized":           ["FIPS 203","FIPS 204","FIPS 205"],
            "kisa_guidance":            "양자내성암호 전환 로드맵",
        }
