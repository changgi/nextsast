# NextSAST v6.0 외부 도구 통합 가이드

## 개요

NextSAST v6.0은 4개 보안 기사에서 소개된 **17개 오픈소스 도구**를 완전 통합합니다.

---

## 통합 도구 전체 목록

### 📌 출처: nowidol.com (개발자가 선택한 5가지)
| 도구 | 카테고리 | 통합 에이전트 |
|------|---------|-------------|
| OWASP Dependency-Check | SCA | Agent-13 |
| Trivy | SCA/Container | Agent-13 |
| Clair | Container | Agent-13 |
| OpenVAS (Greenbone) | Network | Agent-12 |
| Snyk | SCA | Agent-13 |

### 📌 출처: bestmagazine.tistory.com (취약점 관리 도구)
| 도구 | 카테고리 | 통합 에이전트 |
|------|---------|-------------|
| Bandit | SAST (Python) | Agent-11 |
| Semgrep | SAST (다국어) | Agent-11 |
| Safety | SCA (Python) | Agent-11 |

### 📌 출처: guru99.com (오픈소스 보안 테스트 9개)
| 도구 | 카테고리 | 통합 에이전트 |
|------|---------|-------------|
| OWASP ZAP | DAST | Agent-10 |
| Wireshark/tshark | Network | Agent-12 |
| w3af | DAST | Agent-10 |
| Metasploit | Pentest | Agent-7 (PoC) |
| Nikto | DAST | Agent-10 |
| SQLMap | DAST | Agent-10 |
| Nmap | Network | Agent-12 |

### 📌 출처: tuxcare.com (오픈소스 보안 도구 11선)
| 도구 | 카테고리 | 통합 에이전트 |
|------|---------|-------------|
| Lynis | System | Agent-12 |
| ClamAV | System | Agent-12 |
| OSSEC/Wazuh | System | Agent-12 |
| Snort/Suricata | Network IDS | Agent-12 |

---

## 빠른 설치

```bash
# SAST 도구 (즉시 사용 가능)
pip install bandit semgrep safety

# 컨테이너 도구
apt install trivy
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh

# 네트워크 도구
apt install nmap nikto tshark lynis clamav

# DAST 도구
apt install sqlmap
# ZAP: https://www.zaproxy.org/download
```

---

## 도구 현황 확인

```bash
make tool-status
```

출력 예시:
```
총 도구: 17개
설치됨: 5개
미설치: 12개

  [container ] 0/5
  [dast      ] 0/4
  [network   ] 2/3   ← nmap, tshark 설치됨
  [sast      ] 3/3   ← bandit, semgrep, safety 모두 설치됨
  [sca       ] 1/5
  [system    ] 0/3

설치된 도구: bandit, semgrep, safety, nmap, tshark
```

---

## 실행 방법

### 1. Multi-SAST Fusion (Bandit + Semgrep + Safety)
```bash
# 코드 경로 지정
make scan-sast TARGET=./src

# Python API
from agent_ext.agent11_sast_fusion import SASTFusionEngine
engine = SASTFusionEngine()
result = engine.scan("./src", lang="python")
print(engine.format_report(result))
```

### 2. DAST 스캔 (ZAP + Nikto + SQLMap)
```bash
make scan-dast URL=https://your-app.example.com
```

### 3. 네트워크 스캔 (Nmap)
```bash
make scan-network TARGET=192.168.1.0/24
```

### 4. 컨테이너 스캔 (Trivy + Snyk + Dependency-Check)
```python
from agent_ext.agent13_container_guard import ContainerSecurityGuard
guard = ContainerSecurityGuard()
result = guard.run_all(image="myapp:latest", path="./")
```

---

## Agent-11: Multi-SAST Fusion 심각도 부스팅

여러 도구가 동일 위치에서 같은 취약점을 탐지하면 심각도를 자동으로 업그레이드합니다:

| 탐지 도구 조합 | 원래 심각도 → 업그레이드 |
|-------------|---------------------|
| Bandit + Semgrep | MEDIUM → HIGH |
| Bandit + NextSAST | LOW → MEDIUM |
| Semgrep + NextSAST | MEDIUM → HIGH |
| **Bandit + Semgrep + NextSAST** | MEDIUM → **CRITICAL** |

---

## ISMS-P 통제 항목 자동 매핑

모든 외부 도구 결과는 ISMS-P 인증 통제 항목에 자동 매핑됩니다:

| CWE | ISMS-P 통제 | 설명 |
|-----|-----------|------|
| CWE-89 (SQLi) | 2.10.1 | 시큐어코딩 |
| CWE-259 (하드코딩) | 2.10.3 | 접근통제 |
| CWE-327 (약한 암호화) | 2.7.2 | 암호화 |
| CWE-502 (역직렬화) | 2.10.1 | 시큐어코딩 |
| CWE-284 (접근제어) | 2.6.1 | 네트워크 접근통제 |
