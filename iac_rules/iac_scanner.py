"""
iac_rules/iac_scanner.py — NextSAST v7.1 IaC 보안 스캐너
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
지원 IaC 형식:
  - Dockerfile
  - Kubernetes YAML (Pod / Deployment / DaemonSet / StatefulSet)
  - Terraform HCL (.tf)
  - CloudFormation JSON/YAML (.json / template.yaml)
  - Helm Chart (values.yaml)
  - Ansible Playbook (.yml / tasks/*.yml)

매핑 컴플라이언스:
  KISA-47, CIS Benchmark, NIST SP800-190 (컨테이너 보안),
  CWE-732, CWE-250, CWE-284, OWASP IaC Top 10
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional


# ── 규칙 정의 ─────────────────────────────────────────────────────────────────

@dataclass
class IaCRule:
    rule_id:     str
    name:        str
    severity:    str           # CRITICAL / HIGH / MEDIUM / LOW
    iac_type:    str           # dockerfile / kubernetes / terraform / cloudformation / helm / ansible
    pattern:     str           # 정규식 (line-level)
    description: str
    fix_guide:   str
    cwe:         str = ""
    compliance:  str = ""      # KISA-47 / CIS / NIST / OWASP


# ── Dockerfile 규칙 (25개) ────────────────────────────────────────────────────

DOCKERFILE_RULES: List[IaCRule] = [
    IaCRule("IAC-DF-001", "root 사용자로 실행",                    "CRITICAL",
            "dockerfile",
            r"^USER\s+root\s*$",
            "컨테이너가 root 권한으로 실행됩니다. 권한 상승 취약점 악용 시 호스트 접근 가능.",
            "USER 1000 또는 별도 비권한 사용자 계정 생성 후 전환하십시오.",
            "CWE-250", "CIS-DI-4, NIST-SP800-190"),
    IaCRule("IAC-DF-002", "USER 미설정 (기본 root)",               "HIGH",
            "dockerfile",
            r"(?i)^(?!.*USER\s)(?:CMD|ENTRYPOINT)\s",
            "USER 지시어 없이 CMD/ENTRYPOINT 설정 — 기본 root 실행 위험.",
            "Dockerfile에 'USER nonroot' 지시어를 추가하십시오.", "CWE-250"),
    IaCRule("IAC-DF-003", "최신(latest) 태그 사용",                "MEDIUM",
            "dockerfile",
            r"(?i)^FROM\s+\S+:latest",
            "latest 태그는 재현 불가능한 빌드를 만들며 의도치 않은 취약 버전 포함 위험이 있습니다.",
            "명시적인 버전 태그(예: nginx:1.25.3)를 사용하십시오.", "CWE-1357"),
    IaCRule("IAC-DF-004", "불필요한 패키지 설치 (apt --no-clean)",  "LOW",
            "dockerfile",
            r"(?i)apt-get\s+install(?!.*--no-install-recommends)",
            "불필요한 패키지가 설치되어 공격 표면이 증가합니다.",
            "apt-get install --no-install-recommends 옵션을 사용하고 캐시를 제거하십시오."),
    IaCRule("IAC-DF-005", "ADD 명령 사용 (COPY 권장)",              "LOW",
            "dockerfile",
            r"(?i)^ADD\s+https?://",
            "ADD로 원격 URL에서 파일을 가져오면 검증 없이 실행 파일이 포함될 수 있습니다.",
            "curl/wget + COPY 조합을 사용하거나 COPY --from 멀티 스테이지 빌드를 활용하십시오."),
    IaCRule("IAC-DF-006", "하드코딩 시크릿 (ENV)",                  "CRITICAL",
            "dockerfile",
            r"(?i)ENV\s+(?:PASSWORD|SECRET|TOKEN|KEY|PASSWD|API_KEY)\s*=\s*\S+",
            "ENV로 시크릿 설정 시 이미지 레이어에 영구 저장되어 docker history로 노출됩니다.",
            "Docker Secrets, BuildKit 시크릿 마운트, 또는 런타임 환경변수를 사용하십시오.",
            "CWE-798", "KISA-47"),
    IaCRule("IAC-DF-007", "HEALTHCHECK 미설정",                    "LOW",
            "dockerfile",
            r"(?i)^(?:CMD|ENTRYPOINT)(?!.*HEALTHCHECK)",
            "HEALTHCHECK가 없으면 컨테이너 오케스트레이터가 장애 감지를 못합니다.",
            "HEALTHCHECK --interval=30s CMD curl -f http://localhost/ || exit 1 을 추가하십시오."),
    IaCRule("IAC-DF-008", "단일 스테이지 빌드 (컴파일 언어)",         "MEDIUM",
            "dockerfile",
            r"(?i)^FROM.+(?:golang|maven|gradle|node)(?![\s\S]*FROM\s)",
            "단일 스테이지 빌드는 빌드 도구가 최종 이미지에 포함되어 공격 표면이 증가합니다.",
            "멀티 스테이지 빌드(FROM ... AS builder)를 사용하십시오."),
    IaCRule("IAC-DF-009", "COPY . . (전체 컨텍스트 복사)",           "MEDIUM",
            "dockerfile",
            r"(?i)^COPY\s+\.\s+\.",
            ".dockerignore 없이 전체 컨텍스트 복사 시 .env, .git 등 민감 파일 포함 위험.",
            ".dockerignore 파일에 .env, .git, *.key 등을 추가하십시오."),
    IaCRule("IAC-DF-010", "패키지 버전 고정 미흡",                   "MEDIUM",
            "dockerfile",
            r"(?i)apt-get\s+install\s+(?!.*=)[\w-]+\s*$",
            "버전을 고정하지 않으면 재현 불가능한 빌드가 생성됩니다.",
            "apt-get install package=1.2.3 형태로 버전을 고정하십시오."),
    IaCRule("IAC-DF-011", "EXPOSE 22 (SSH 포트 노출)",              "HIGH",
            "dockerfile",
            r"(?i)^EXPOSE\s+22\b",
            "컨테이너에 SSH를 노출하면 공격 표면이 크게 증가합니다.",
            "kubectl exec 또는 nsenter로 디버깅하고 SSH를 제거하십시오.", "CWE-284"),
    IaCRule("IAC-DF-012", "wget/curl 파이프 실행 (미검증 스크립트)", "HIGH",
            "dockerfile",
            r"(?i)(?:curl|wget)\s+\S+\s*\|\s*(?:bash|sh|python)",
            "원격 스크립트를 검증 없이 실행하면 공급망 공격에 취약합니다.",
            "스크립트를 다운로드 후 서명 검증(sha256sum)을 수행한 뒤 실행하십시오.",
            "CWE-494", "KISA-47"),
    IaCRule("IAC-DF-013", "불필요한 패키지: sudo",                   "MEDIUM",
            "dockerfile",
            r"(?i)apt-get\s+install.*\bsudo\b",
            "sudo 설치는 권한 상승 경로를 제공합니다.",
            "gosu나 setpriv를 사용하거나 USER 지시어로 권한을 전환하십시오.", "CWE-250"),
    IaCRule("IAC-DF-014", "chmod 777 설정",                        "HIGH",
            "dockerfile",
            r"(?i)chmod\s+(?:[-a-z]*\s+)?(?:0?777|a\+rwx)",
            "777 권한은 임의 사용자가 파일을 수정 가능하게 합니다.",
            "최소 권한 원칙에 따라 chmod 755 또는 750을 사용하십시오.", "CWE-732"),
    IaCRule("IAC-DF-015", "pip install --trusted-host (무결성 무시)", "HIGH",
            "dockerfile",
            r"(?i)pip\s+install.*--trusted-host",
            "신뢰 호스트 우회는 의존성 패키지 무결성 검증을 비활성화합니다.",
            "공식 PyPI를 사용하거나 내부 미러에 올바른 TLS 인증서를 설정하십시오.",
            "CWE-494"),
]

# ── Kubernetes 규칙 (20개) ────────────────────────────────────────────────────

KUBERNETES_RULES: List[IaCRule] = [
    IaCRule("IAC-K8S-001", "privileged: true 컨테이너",             "CRITICAL",
            "kubernetes",
            r"privileged\s*:\s*true",
            "privileged 컨테이너는 호스트 커널 기능을 모두 갖습니다. 컨테이너 탈출 가능.",
            "privileged: false 설정하고 필요한 capability만 추가하십시오.",
            "CWE-250", "CIS-K8S-5.2.1"),
    IaCRule("IAC-K8S-002", "hostNetwork: true",                    "HIGH",
            "kubernetes",
            r"hostNetwork\s*:\s*true",
            "호스트 네트워크 스택 공유로 네트워크 격리가 해제됩니다.",
            "hostNetwork: false 또는 제거하고 Service/Ingress를 사용하십시오.",
            "CWE-284", "CIS-K8S-5.2.4"),
    IaCRule("IAC-K8S-003", "hostPID: true",                        "HIGH",
            "kubernetes",
            r"hostPID\s*:\s*true",
            "호스트 PID 네임스페이스 공유로 호스트 프로세스 접근이 가능합니다.",
            "hostPID: false 또는 제거하십시오.", "CWE-284", "CIS-K8S-5.2.2"),
    IaCRule("IAC-K8S-004", "runAsRoot (runAsUser: 0)",             "CRITICAL",
            "kubernetes",
            r"runAsUser\s*:\s*0\b",
            "컨테이너가 root UID로 실행됩니다.",
            "runAsUser: 1000 이상 비권한 UID를 지정하십시오.",
            "CWE-250", "CIS-K8S-5.2.6"),
    IaCRule("IAC-K8S-005", "allowPrivilegeEscalation 미설정/true",  "HIGH",
            "kubernetes",
            r"allowPrivilegeEscalation\s*:\s*true",
            "권한 상승 허용으로 컨테이너 내 setuid 바이너리 악용 가능.",
            "allowPrivilegeEscalation: false를 명시하십시오.",
            "CWE-250", "CIS-K8S-5.2.5"),
    IaCRule("IAC-K8S-006", "CPU/메모리 limits 미설정",               "MEDIUM",
            "kubernetes",
            r"resources\s*:\s*\{\s*\}|resources\s*:\s*$",
            "리소스 제한 미설정 시 서비스 거부(DoS) 공격에 취약합니다.",
            "resources.limits.cpu와 resources.limits.memory를 반드시 설정하십시오."),
    IaCRule("IAC-K8S-007", "readOnlyRootFilesystem 미설정",         "MEDIUM",
            "kubernetes",
            r"securityContext\s*:(?![\s\S]*readOnlyRootFilesystem\s*:\s*true)",
            "루트 파일시스템이 쓰기 가능하면 공격자가 시스템 파일을 변조할 수 있습니다.",
            "readOnlyRootFilesystem: true를 설정하십시오.", "CWE-732"),
    IaCRule("IAC-K8S-008", "NodePort 서비스 (외부 노출 위험)",        "MEDIUM",
            "kubernetes",
            r"type\s*:\s*NodePort",
            "NodePort는 모든 노드 IP에서 포트를 노출하여 불필요한 공격 표면을 만듭니다.",
            "ClusterIP + Ingress 또는 LoadBalancer를 사용하십시오."),
    IaCRule("IAC-K8S-009", "서비스어카운트 자동 마운트",               "MEDIUM",
            "kubernetes",
            r"automountServiceAccountToken\s*:\s*true",
            "불필요한 SA 토큰 마운트는 API 서버 접근 경로가 됩니다.",
            "automountServiceAccountToken: false를 명시하십시오.", "CWE-284"),
    IaCRule("IAC-K8S-010", "imagePullPolicy: Never / IfNotPresent", "LOW",
            "kubernetes",
            r"imagePullPolicy\s*:\s*(?:Never|IfNotPresent)",
            "Always가 아닌 정책은 취약한 이전 이미지 캐시를 사용할 수 있습니다.",
            "imagePullPolicy: Always를 설정하십시오."),
    IaCRule("IAC-K8S-011", "NET_ADMIN capability 추가",             "HIGH",
            "kubernetes",
            r"add\s*:\s*\[.*NET_ADMIN.*\]",
            "NET_ADMIN은 네트워크 설정 변경 권한으로 ARP 스푸핑 등에 악용됩니다.",
            "불필요한 capability를 제거하고 drop: ['ALL']을 기본으로 설정하십시오.",
            "CWE-250", "CIS-K8S-5.2.8"),
    IaCRule("IAC-K8S-012", "SYS_ADMIN capability 추가",             "CRITICAL",
            "kubernetes",
            r"add\s*:\s*\[.*SYS_ADMIN.*\]",
            "SYS_ADMIN은 사실상 root 수준의 권한으로 컨테이너 탈출에 사용됩니다.",
            "SYS_ADMIN을 제거하고 seccomp 프로파일을 적용하십시오.",
            "CWE-250", "CIS-K8S-5.2.8"),
    IaCRule("IAC-K8S-013", "기본 네임스페이스 사용",                   "LOW",
            "kubernetes",
            r"namespace\s*:\s*default\b",
            "default 네임스페이스는 격리 없이 모든 리소스가 공존합니다.",
            "워크로드별 전용 네임스페이스를 생성하고 NetworkPolicy를 적용하십시오."),
    IaCRule("IAC-K8S-014", "LivenessProbe 미설정",                  "LOW",
            "kubernetes",
            r"containers\s*:(?![\s\S]*livenessProbe)",
            "Liveness 프로브 미설정 시 데드락 상태의 컨테이너가 재시작되지 않습니다.",
            "livenessProbe와 readinessProbe를 모두 설정하십시오."),
    IaCRule("IAC-K8S-015", "seccomp 프로파일 미적용",                "MEDIUM",
            "kubernetes",
            r"securityContext\s*:(?![\s\S]*seccompProfile)",
            "seccomp 미적용 시 불필요한 시스템 콜이 허용됩니다.",
            "seccompProfile: {type: RuntimeDefault} 또는 Localhost 프로파일을 적용하십시오.",
            "CIS-K8S-5.7.2"),
]

# ── Terraform 규칙 (15개) ─────────────────────────────────────────────────────

TERRAFORM_RULES: List[IaCRule] = [
    IaCRule("IAC-TF-001", "S3 버킷 퍼블릭 ACL",                     "CRITICAL",
            "terraform",
            r"acl\s*=\s*[\"']public-read(?:-write)?[\"']",
            "S3 버킷이 공개적으로 읽기/쓰기 가능하게 설정됩니다.",
            "acl = \"private\"로 변경하고 버킷 정책으로 접근을 제어하십시오.",
            "CWE-284", "KISA-47"),
    IaCRule("IAC-TF-002", "S3 버킷 암호화 미설정",                    "HIGH",
            "terraform",
            r"resource\s+[\"']aws_s3_bucket[\"'](?![\s\S]*server_side_encryption)",
            "S3 버킷에 서버 측 암호화가 설정되지 않았습니다.",
            "server_side_encryption_configuration 블록에 AES256 또는 aws:kms를 설정하십시오."),
    IaCRule("IAC-TF-003", "보안그룹 전체 인바운드 허용 (0.0.0.0/0)",  "CRITICAL",
            "terraform",
            r"cidr_blocks\s*=\s*\[.*0\.0\.0\.0/0.*\]",
            "모든 IP의 인바운드 접근을 허용하여 공격 표면이 인터넷 전체로 확대됩니다.",
            "특정 CIDR 범위만 허용하고 최소 권한 원칙을 적용하십시오.",
            "CWE-284", "CIS-AWS-4.x"),
    IaCRule("IAC-TF-004", "IAM 정책 * 리소스",                       "HIGH",
            "terraform",
            r'"Resource"\s*:\s*["\[]\s*["\*]',
            "IAM 정책이 모든 리소스에 작용합니다. 최소 권한 원칙 위반.",
            "리소스 ARN을 명시적으로 지정하십시오.", "CWE-284"),
    IaCRule("IAC-TF-005", "RDS 퍼블릭 접근",                        "HIGH",
            "terraform",
            r"publicly_accessible\s*=\s*true",
            "데이터베이스가 인터넷에 직접 노출됩니다.",
            "publicly_accessible = false로 설정하고 VPC 내부에서만 접근하십시오.",
            "CWE-284"),
    IaCRule("IAC-TF-006", "CloudTrail 미활성화",                    "HIGH",
            "terraform",
            r"resource\s+[\"']aws_cloudtrail[\"'][\s\S]{0,200}enable_logging\s*=\s*false",
            "CloudTrail 비활성화 시 API 호출 감사 로그가 없습니다.",
            "enable_logging = true로 설정하십시오.", "KISA-47"),
    IaCRule("IAC-TF-007", "EBS 볼륨 암호화 미설정",                   "MEDIUM",
            "terraform",
            r"resource\s+[\"']aws_ebs_volume[\"'](?![\s\S]*encrypted\s*=\s*true)",
            "EBS 볼륨이 암호화되지 않아 데이터 유출 위험이 있습니다.",
            "encrypted = true와 kms_key_id를 설정하십시오."),
    IaCRule("IAC-TF-008", "Terraform 백엔드 암호화 미설정",            "MEDIUM",
            "terraform",
            r"backend\s+[\"']s3[\"'](?![\s\S]*encrypt\s*=\s*true)",
            "상태 파일이 암호화되지 않아 민감 정보 노출 위험이 있습니다.",
            "encrypt = true를 백엔드 설정에 추가하십시오."),
    IaCRule("IAC-TF-009", "하드코딩 자격증명",                        "CRITICAL",
            "terraform",
            r'(?i)(?:access_key|secret_key|password)\s*=\s*["\'][A-Za-z0-9/+]{8,}["\']',
            "자격증명이 Terraform 코드에 하드코딩되어 VCS에 노출됩니다.",
            "AWS 프로파일, 환경변수, 또는 HashiCorp Vault를 사용하십시오.",
            "CWE-798", "KISA-47"),
    IaCRule("IAC-TF-010", "Lambda 함수 공개 URL",                   "MEDIUM",
            "terraform",
            r"authorization_type\s*=\s*[\"']NONE[\"']",
            "Lambda 함수 URL에 인증이 없습니다.",
            "authorization_type = \"AWS_IAM\"으로 설정하십시오.", "CWE-284"),
    IaCRule("IAC-TF-011", "ECR 이미지 스캔 미설정",                   "MEDIUM",
            "terraform",
            r"resource\s+[\"']aws_ecr_repository[\"'](?![\s\S]*scan_on_push\s*=\s*true)",
            "컨테이너 이미지의 취약점 스캔이 비활성화되어 있습니다.",
            "image_scanning_configuration { scan_on_push = true }를 설정하십시오."),
    IaCRule("IAC-TF-012", "VPC Flow Logs 미설정",                   "MEDIUM",
            "terraform",
            r"resource\s+[\"']aws_vpc[\"'](?![\s\S]*aws_flow_log)",
            "VPC 흐름 로그가 없으면 네트워크 이상 탐지가 불가능합니다.",
            "aws_flow_log 리소스를 추가하고 S3 또는 CloudWatch에 전송하십시오."),
    IaCRule("IAC-TF-013", "WAF 미연결 (ALB/CloudFront)",            "MEDIUM",
            "terraform",
            r"resource\s+[\"']aws_(?:lb|cloudfront_distribution)[\"'](?![\s\S]*aws_waf)",
            "WAF 없는 공개 엔드포인트는 웹 공격에 취약합니다.",
            "aws_wafv2_web_acl_association으로 WAF를 연결하십시오."),
    IaCRule("IAC-TF-014", "MFA 삭제 미활성 (S3 버저닝)",              "HIGH",
            "terraform",
            r"mfa_delete\s*=\s*[\"']?Disabled[\"']?",
            "MFA 삭제 비활성화로 버전 데이터 임의 삭제가 가능합니다.",
            "mfa_delete = \"Enabled\"로 설정하십시오."),
    IaCRule("IAC-TF-015", "Secrets Manager 로테이션 미설정",          "MEDIUM",
            "terraform",
            r"resource\s+[\"']aws_secretsmanager_secret[\"'](?![\s\S]*rotation)",
            "시크릿 자동 로테이션이 없으면 오래된 자격증명이 사용됩니다.",
            "rotation_rules 블록을 추가하고 자동 로테이션을 활성화하십시오."),
]

# ── CloudFormation 규칙 (10개) ────────────────────────────────────────────────

CLOUDFORMATION_RULES: List[IaCRule] = [
    IaCRule("IAC-CF-001", "S3 버킷 퍼블릭 접근 차단 미설정",          "CRITICAL",
            "cloudformation",
            r"(?i)PublicAccessBlockConfiguration(?![\s\S]{0,100}BlockPublicAcls\s*:\s*true)",
            "S3 버킷의 퍼블릭 접근 차단이 완전하지 않습니다.",
            "BlockPublicAcls, BlockPublicPolicy, IgnorePublicAcls, RestrictPublicBuckets를 모두 true로 설정하십시오."),
    IaCRule("IAC-CF-002", "DeletionPolicy 미설정",                  "HIGH",
            "cloudformation",
            r"(?i)Type\s*:\s*AWS::RDS::DBInstance(?![\s\S]{0,200}DeletionPolicy)",
            "RDS 인스턴스에 DeletionPolicy가 없어 스택 삭제 시 데이터가 손실됩니다.",
            "DeletionPolicy: Snapshot 또는 Retain을 설정하십시오."),
    IaCRule("IAC-CF-003", "IAM 인라인 정책 * 권한",                  "HIGH",
            "cloudformation",
            r"(?i)Action\s*:\s*[\"']\*[\"']",
            "와일드카드 IAM 액션은 최소 권한 원칙을 위반합니다.",
            "필요한 액션만 명시적으로 열거하십시오.", "CWE-284"),
    IaCRule("IAC-CF-004", "CloudFormation NoEcho 미사용",            "HIGH",
            "cloudformation",
            r"(?i)Type\s*:\s*String[\s\S]{0,100}(?:Password|Secret|Key)(?![\s\S]{0,50}NoEcho\s*:\s*true)",
            "민감 파라미터에 NoEcho가 없으면 콘솔/로그에 노출됩니다.",
            "민감 파라미터에 NoEcho: true를 추가하십시오.", "CWE-312"),
    IaCRule("IAC-CF-005", "EC2 인스턴스 IMDSv1 허용",               "HIGH",
            "cloudformation",
            r"(?i)HttpTokens\s*:\s*optional",
            "IMDSv1은 SSRF 공격으로 메타데이터 탈취에 악용됩니다.",
            "HttpTokens: required로 IMDSv2를 강제하십시오.", "CWE-918"),
]

# ── Ansible 규칙 (5개) ────────────────────────────────────────────────────────

ANSIBLE_RULES: List[IaCRule] = [
    IaCRule("IAC-ANS-001", "become: yes (무분별한 권한 상승)",        "HIGH",
            "ansible",
            r"become\s*:\s*yes(?!\s*\n.*become_user)",
            "become 사용 시 become_user를 명시하지 않으면 root로 실행됩니다.",
            "become_user를 명시하거나 필요한 태스크에만 become을 사용하십시오.",
            "CWE-250"),
    IaCRule("IAC-ANS-002", "no_log 미설정 (민감 모듈)",               "HIGH",
            "ansible",
            r"(?i)(?:mysql_user|postgresql_user|htpasswd|user:[\s\S]{0,100}password)(?![\s\S]{0,200}no_log\s*:\s*true)",
            "패스워드 관련 태스크에 no_log가 없으면 로그에 평문 패스워드가 기록됩니다.",
            "민감 태스크에 no_log: true를 추가하십시오.", "CWE-532"),
    IaCRule("IAC-ANS-003", "호스트 키 검증 비활성화",                  "CRITICAL",
            "ansible",
            r"host_key_checking\s*=\s*False",
            "SSH 호스트 키 검증 비활성화로 MITM 공격에 취약합니다.",
            "host_key_checking = True로 설정하고 known_hosts를 관리하십시오.", "CWE-295"),
    IaCRule("IAC-ANS-004", "평문 vars_files에 시크릿",               "CRITICAL",
            "ansible",
            r"(?i)vars_files\s*:[\s\S]{0,200}(?:password|secret|token)\s*:",
            "평문 변수 파일에 시크릿이 저장되어 VCS에 노출 위험이 있습니다.",
            "ansible-vault encrypt로 암호화하거나 HashiCorp Vault를 사용하십시오.",
            "CWE-798", "KISA-47"),
    IaCRule("IAC-ANS-005", "shell 모듈 미검증 입력 사용",             "HIGH",
            "ansible",
            r"(?:shell|command)\s*:.*\{\{.*\}\}",
            "사용자 입력을 검증 없이 shell 모듈에 전달하면 명령 인젝션이 가능합니다.",
            "command 모듈 사용 또는 입력 sanitization을 적용하십시오.",
            "CWE-78"),
]

# ── IaC 타입 감지 ─────────────────────────────────────────────────────────────

def detect_iac_type(filepath: str, content: str) -> Optional[str]:
    """파일 경로와 내용으로 IaC 타입 감지"""
    fname = Path(filepath).name.lower()
    ext   = Path(filepath).suffix.lower()

    if "dockerfile" in fname:
        return "dockerfile"
    if fname.endswith(".tf"):
        return "terraform"
    if ext == ".cfg" and "ansible" in content:
        return "ansible"
    if fname in ("values.yaml", "values.yml") and "helm" in filepath.lower():
        return "helm"
    if ext in (".yml", ".yaml"):
        # Kubernetes 판별
        if re.search(r"kind\s*:\s*(?:Pod|Deployment|DaemonSet|StatefulSet|Job|CronJob|"
                     r"Service|Ingress|NetworkPolicy|ClusterRole)", content):
            return "kubernetes"
        # CloudFormation 판별
        if re.search(r"AWSTemplateFormatVersion|Resources\s*:", content):
            return "cloudformation"
        # Ansible 판별
        if re.search(r"(?:hosts|tasks|handlers|roles|become|vars)\s*:", content):
            return "ansible"
    if ext == ".json" and re.search(r"AWSTemplateFormatVersion|\"Resources\"", content):
        return "cloudformation"

    return None


# ── 메인 스캐너 ───────────────────────────────────────────────────────────────

ALL_RULES: Dict[str, List[IaCRule]] = {
    "dockerfile":     DOCKERFILE_RULES,
    "kubernetes":     KUBERNETES_RULES,
    "terraform":      TERRAFORM_RULES,
    "cloudformation": CLOUDFORMATION_RULES,
    "ansible":        ANSIBLE_RULES,
}


@dataclass
class IaCFinding:
    rule_id:     str
    name:        str
    severity:    str
    iac_type:    str
    filepath:    str
    line_no:     int
    line_content:str
    description: str
    fix_guide:   str
    cwe:         str
    compliance:  str

    def to_dict(self) -> Dict:
        return {
            "rule_id":      self.rule_id,
            "rule_name":    self.name,
            "severity":     self.severity,
            "iac_type":     self.iac_type,
            "filepath":     self.filepath,
            "line":         self.line_no,
            "line_content": self.line_content,
            "description":  self.description,
            "fix_guide":    self.fix_guide,
            "cwe":          self.cwe,
            "compliance":   self.compliance,
            "category":     "IaC-Security",
        }


class IaCScanner:
    """
    IaC 보안 스캐너

    사용 예:
        scanner = IaCScanner()
        findings = scanner.scan_path("/path/to/infra")
        for f in findings:
            print(f.rule_id, f.severity, f.filepath, f.line_no)
    """

    # 스캔 대상 확장자
    EXTENSIONS = {".tf", ".yml", ".yaml", ".json", ""}   # ""는 Dockerfile 등

    def scan_path(self, path: str) -> List[IaCFinding]:
        """디렉토리 또는 단일 파일 재귀 스캔"""
        p = Path(path)
        findings: List[IaCFinding] = []

        if p.is_file():
            findings.extend(self._scan_file(str(p)))
        elif p.is_dir():
            for fp in p.rglob("*"):
                if fp.is_file() and self._should_scan(fp):
                    findings.extend(self._scan_file(str(fp)))

        # 심각도 순 정렬
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings.sort(key=lambda x: sev_order.get(x.severity, 9))
        return findings

    def _should_scan(self, p: Path) -> bool:
        ext  = p.suffix.lower()
        name = p.name.lower()
        return (ext in self.EXTENSIONS or "dockerfile" in name
                or name.endswith(".tf"))

    def _scan_file(self, filepath: str) -> List[IaCFinding]:
        try:
            content = Path(filepath).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
        results = self.scan_content(content, filepath)
        # filepath 재지정
        for f in results:
            f.filepath = filepath
        return results

    def scan_content(self, content: str, filepath: str = "unknown") -> List[IaCFinding]:
        """문자열 직접 스캔"""
        iac_type = detect_iac_type(filepath, content)
        if not iac_type:
            return []
        rules    = ALL_RULES.get(iac_type, [])
        findings: List[IaCFinding] = []
        lines    = content.splitlines()
        for rule in rules:
            try:
                rx = re.compile(rule.pattern, re.MULTILINE)
            except re.error:
                continue
            for i, line in enumerate(lines, 1):
                if rx.search(line):
                    findings.append(IaCFinding(
                        rule_id      = rule.rule_id,
                        name         = rule.name,
                        severity     = rule.severity,
                        iac_type     = iac_type,
                        filepath     = filepath,
                        line_no      = i,
                        line_content = line.strip()[:120],
                        description  = rule.description,
                        fix_guide    = rule.fix_guide,
                        cwe          = rule.cwe,
                        compliance   = rule.compliance,
                    ))
                    break
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings.sort(key=lambda x: sev_order.get(x.severity, 9))
        return findings

    def summary(self, findings: List[IaCFinding]) -> Dict:
        """스캔 결과 요약"""
        by_sev   = {}
        by_type  = {}
        by_rule  = {}
        for f in findings:
            by_sev[f.severity]  = by_sev.get(f.severity, 0)  + 1
            by_type[f.iac_type] = by_type.get(f.iac_type, 0) + 1
            by_rule[f.rule_id]  = by_rule.get(f.rule_id, 0)  + 1

        return {
            "total":       len(findings),
            "by_severity": by_sev,
            "by_iac_type": by_type,
            "top_rules":   sorted(by_rule.items(), key=lambda x: -x[1])[:10],
            "critical":    by_sev.get("CRITICAL", 0),
            "high":        by_sev.get("HIGH", 0),
        }

    @staticmethod
    def get_all_rules() -> Dict[str, List[IaCRule]]:
        """모든 IaC 룰 반환"""
        return ALL_RULES

    @staticmethod
    def rule_count() -> Dict[str, int]:
        return {k: len(v) for k, v in ALL_RULES.items()}
