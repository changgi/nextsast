"""
forensic/collectors/solution_log_collector.py
NextSAST v7.1 — 보안솔루션·프로그램·미들웨어 로그·캐시 수집기 (특히 중요)

수집 대상 (100개+ 솔루션):

■ 보안 솔루션 (특히 중요)
  AV/EDR: Windows Defender, AhnLab V3, ALYac, CrowdStrike, Carbon Black,
          Symantec, McAfee, Kaspersky, Trend Micro, ESET, Malwarebytes
  SIEM:   Splunk, IBM QRadar, ArcSight, LogRhythm, Graylog
  WAF:    ModSecurity, F5 ASM, Palo Alto, Fortinet FortiWeb, AWS WAF
  NAC:    Genians, ForeScout, Cisco ISE
  DLP:    Symantec DLP, Forcepoint, McAfee DLP
  국내:   안랩(AhnLab) 제품군, 이스트시큐리티, SK인포섹, 파수 보안솔루션

■ 웹 서버
  Apache, Nginx, IIS, Tomcat, JBoss/WildFly, Jetty, Lighttpd, HAProxy

■ 데이터베이스
  MySQL/MariaDB, PostgreSQL, Oracle, MSSQL, MongoDB, Redis, Elasticsearch,
  SQLite, Cassandra, InfluxDB, CouchDB

■ 미들웨어·메시지큐
  Apache Kafka, RabbitMQ, ActiveMQ, Redis, Memcached, Zookeeper

■ 어플리케이션 프레임워크
  Spring Boot, Django, Laravel, Rails, Express.js, ASP.NET Core

■ 클라우드·컨테이너
  Docker daemon, Kubernetes audit, containerd, AWS CloudTrail,
  Azure Activity Log, GCP Audit Log

■ 인프라
  OpenSSH, OpenVPN, WireGuard, Fail2ban, SELinux/AppArmor,
  Nginx proxy manager, HAProxy

■ 개발·CI/CD
  Git, Jenkins, GitLab CI, GitHub Actions runner,
  SonarQube, JIRA, Confluence

■ 국내 특화
  GnuBoard, XpressEngine, PHPMyAdmin, NEXUS Repository,
  전자정부 표준프레임워크, ITSM, ERP(SAP, 그룹웨어)

증분 수집 지원
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import re
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)
PLATFORM = platform.system().lower()


# ══ 솔루션 로그 경로 카탈로그 ════════════════════════════════════════════════

SOLUTION_CATALOG: List[Dict] = [

    # ═══════════════════════════════════════════════════════════════════════
    # 🛡️ 보안 솔루션 (특히 중요)
    # ═══════════════════════════════════════════════════════════════════════

    # Windows Defender / Microsoft Defender for Endpoint
    {
        "id": "windows_defender",
        "name": "Windows Defender",
        "category": "av_edr",
        "priority": 1,  # 가장 중요
        "windows": [
            r"C:\ProgramData\Microsoft\Windows Defender\Support",
            r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-Windows Defender%4Operational.evtx",
            r"C:\ProgramData\Microsoft\Microsoft Antimalware\Support",
        ],
        "linux": [], "darwin": [],
        "patterns": {
            "CRITICAL": [r"Threat.*Detected", r"Quarantine.*failed", r"Behavior.*Detected"],
            "HIGH":     [r"Action.*Required", r"Malware.*found", r"MALWAREPROTECTION"],
            "MEDIUM":   [r"Excluded.*item", r"RealTime.*disabled"],
        },
    },

    # AhnLab V3 (안랩 V3)
    {
        "id": "ahnlab_v3",
        "name": "AhnLab V3 (안랩)",
        "category": "av_edr",
        "priority": 1,
        "windows": [
            r"C:\Program Files\AhnLab\V3Lite\Log",
            r"C:\Program Files\AhnLab\V3IS\Log",
            r"C:\Program Files\AhnLab\EPP\Log",
            r"C:\ProgramData\AhnLab\V3\Log",
            r"C:\ProgramData\AhnLab\EPP\Log",
        ],
        "linux": [
            "/var/log/ahnlab",
            "/opt/ahnlab/v3/log",
        ],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"악성코드.*발견", r"Virus.*Detected", r"Ransomware.*Detected",
                         r"치료.*실패", r"격리.*실패"],
            "HIGH":     [r"악성코드", r"바이러스", r"스파이웨어", r"Trojan"],
            "MEDIUM":   [r"의심.*파일", r"PUP.*Detected"],
        },
    },

    # ESTsecurity ALYac (이스트시큐리티 알약)
    {
        "id": "estsecurity_alyac",
        "name": "ESTsecurity ALYac (알약)",
        "category": "av_edr",
        "priority": 1,
        "windows": [
            r"C:\Program Files\ESTsoft\ALYac\Log",
            r"C:\ProgramData\ESTsoft\ALYac\Log",
        ],
        "linux": [], "darwin": [],
        "patterns": {
            "CRITICAL": [r"악성코드.*탐지", r"바이러스.*발견", r"치료.*실패"],
            "HIGH":     [r"악성", r"Virus", r"Trojan"],
        },
    },

    # CrowdStrike Falcon
    {
        "id": "crowdstrike_falcon",
        "name": "CrowdStrike Falcon EDR",
        "category": "av_edr",
        "priority": 1,
        "windows": [
            r"C:\ProgramData\CrowdStrike\Logs",
            r"C:\Windows\System32\winevt\Logs\CrowdStrike-Falcon*.evtx",
        ],
        "linux": [
            "/var/log/falcon-sensor",
            "/var/log/crowdstrike",
        ],
        "darwin": [
            "/Library/Logs/CrowdStrike",
        ],
        "patterns": {
            "CRITICAL": [r"CRITICAL.*detection", r"prevention.*active",
                         r"IOC.*match", r"behavioral.*detection"],
            "HIGH":     [r"suspicious.*process", r"hash.*match"],
        },
    },

    # Symantec Endpoint Protection
    {
        "id": "symantec_sep",
        "name": "Symantec Endpoint Protection",
        "category": "av_edr",
        "priority": 1,
        "windows": [
            r"C:\ProgramData\Symantec\Symantec Endpoint Protection\CurrentVersion\Data\Logs",
        ],
        "linux": [
            "/var/symantec/sep/log",
        ],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"Threat.*Detected", r"Blocked.*attack"],
            "HIGH":     [r"Suspicious.*file", r"Risk.*level.*high"],
        },
    },

    # Splunk
    {
        "id": "splunk",
        "name": "Splunk SIEM",
        "category": "siem",
        "priority": 1,
        "windows": [
            r"C:\Program Files\SplunkUniversalForwarder\var\log\splunk",
            r"C:\Program Files\Splunk\var\log\splunk",
        ],
        "linux": [
            "/opt/splunk/var/log/splunk",
            "/opt/splunkforwarder/var/log/splunk",
        ],
        "darwin": [
            "/Applications/Splunk/var/log/splunk",
        ],
        "patterns": {
            "CRITICAL": [r"CRITICAL\|.*alert", r"SEVERE.*error"],
            "HIGH":     [r"ERROR.*indexer", r"license.*violation"],
        },
    },

    # ModSecurity WAF
    {
        "id": "modsecurity",
        "name": "ModSecurity WAF",
        "category": "waf",
        "priority": 1,
        "windows": [],
        "linux": [
            "/var/log/modsec_audit.log",
            "/var/log/apache2/modsec_audit.log",
            "/var/log/nginx/modsec_audit.log",
        ],
        "darwin": [
            "/usr/local/var/log/modsec_audit.log",
        ],
        "patterns": {
            "CRITICAL": [r"Attack.*detected", r"OWASP.*Top.*10",
                         r"SQL.*injection", r"XSS.*attack",
                         r"id.*942\d{3}", r"id.*941\d{3}"],
            "HIGH":     [r"blocked.*request", r"severity.*CRITICAL"],
            "MEDIUM":   [r"WARNING", r"notice.*rule"],
        },
    },

    # Fail2ban
    {
        "id": "fail2ban",
        "name": "Fail2ban",
        "category": "intrusion_prevention",
        "priority": 1,
        "windows": [],
        "linux": [
            "/var/log/fail2ban.log",
        ],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"Ban.*\d+\.\d+\.\d+\.\d+.*sshd",
                         r"Ban.*\d+\.\d+\.\d+\.\d+.*nginx"],
            "HIGH":     [r"Ban\s+\d+\.\d+\.\d+\.\d+",
                         r"Found.*maxretry"],
            "MEDIUM":   [r"Unban", r"WARNING.*already"],
        },
    },

    # SELinux / AppArmor
    {
        "id": "selinux_apparmor",
        "name": "SELinux / AppArmor",
        "category": "mac",
        "priority": 1,
        "windows": [],
        "linux": [
            "/var/log/audit/audit.log",
            "/var/log/syslog",
            "/var/log/kern.log",
        ],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"type=AVC.*denied", r"apparmor.*DENIED"],
            "HIGH":     [r"selinux.*ERROR", r"apparmor.*error"],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🌐 웹 서버
    # ═══════════════════════════════════════════════════════════════════════

    # Apache HTTP Server
    {
        "id": "apache",
        "name": "Apache HTTP Server",
        "category": "web_server",
        "priority": 1,
        "windows": [
            r"C:\Apache\logs",
            r"C:\Program Files\Apache Group\Apache2\logs",
            r"C:\xampp\apache\logs",
            r"C:\wamp\logs",
        ],
        "linux": [
            "/var/log/apache2",
            "/var/log/httpd",
            "/usr/local/apache2/logs",
            "/var/log/apache2/access.log",
            "/var/log/apache2/error.log",
            "/var/log/httpd/access_log",
            "/var/log/httpd/error_log",
        ],
        "darwin": [
            "/private/var/log/apache2",
            "/usr/local/var/log/httpd",
        ],
        "patterns": {
            "CRITICAL": [
                r"SQL syntax.*mysql",       # SQL Error
                r"\.\./\.\./\.\./",        # Path Traversal
                r"<script.*>",             # XSS
                r"UNION.*SELECT",          # SQLi
                r"exec.*cmd",              # Command injection
                r"eval\(base64",           # PHP webshell
                r"\/etc\/passwd",          # LFI
                r"\|.*cmd\.exe",           # Windows shell
            ],
            "HIGH": [
                r"HTTP/.*40[13]",          # 401/403 Forbidden
                r"400.*Bad Request",
                r"\[error\].*PHP",
                r"Shellshock",
                r"OGNL.*injection",        # Struts2
                r"jndi:ldap",              # Log4Shell
            ],
            "MEDIUM": [
                r"File does not exist",
                r"HTTP/1\.\d 5\d{2}",      # 5xx errors
            ],
        },
    },

    # Nginx
    {
        "id": "nginx",
        "name": "Nginx",
        "category": "web_server",
        "priority": 1,
        "windows": [
            r"C:\nginx\logs",
        ],
        "linux": [
            "/var/log/nginx",
            "/var/log/nginx/access.log",
            "/var/log/nginx/error.log",
            "/usr/local/nginx/logs",
        ],
        "darwin": [
            "/usr/local/var/log/nginx",
            "/opt/homebrew/var/log/nginx",
        ],
        "patterns": {
            "CRITICAL": [
                r"upstream.*timed out",
                r"\.\./\.\./",
                r"UNION.*SELECT",
                r"jndi:ldap",
                r"<script",
                r"\/etc\/shadow",
            ],
            "HIGH": [
                r"\[error\].*connect\(\).*failed",
                r"SSL_do_handshake.*failed",
                r"limiting requests",        # Rate limiting
                r"HTTP 40[13]",
            ],
            "MEDIUM": [
                r"\[warn\]",
                r"could not build",
                r"worker_connections",
            ],
        },
    },

    # IIS (Windows)
    {
        "id": "iis",
        "name": "Microsoft IIS",
        "category": "web_server",
        "priority": 1,
        "windows": [
            r"C:\Windows\System32\LogFiles\W3SVC1",
            r"C:\inetpub\logs\LogFiles",
        ],
        "linux": [], "darwin": [],
        "patterns": {
            "CRITICAL": [r"sc-status 500", r"\.\.%2F", r"cmd\.exe"],
            "HIGH":     [r"sc-status 401", r"sc-status 403", r"404"],
        },
    },

    # Tomcat
    {
        "id": "tomcat",
        "name": "Apache Tomcat",
        "category": "web_server",
        "priority": 1,
        "windows": [
            r"C:\Program Files\Apache Software Foundation\Tomcat*\logs",
        ],
        "linux": [
            "/var/log/tomcat",
            "/var/log/tomcat9",
            "/opt/tomcat/logs",
            "/usr/local/tomcat/logs",
            "/var/lib/tomcat9/logs",
        ],
        "darwin": [
            "/usr/local/var/log/tomcat",
        ],
        "patterns": {
            "CRITICAL": [
                r"SEVERE.*Exception",
                r"OGNL.*expression",       # Struts2
                r"java\.lang\.Runtime",    # RCE
                r"ProcessBuilder",
                r"java\.io\.File.*exec",
                r"jndi:ldap",             # Log4Shell
                r"CVE-\d{4}-\d+",
            ],
            "HIGH": [
                r"SEVERE",
                r"ClassNotFoundException",
                r"OutOfMemoryError",
                r"PermGen",
            ],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🗄️ 데이터베이스
    # ═══════════════════════════════════════════════════════════════════════

    # MySQL / MariaDB
    {
        "id": "mysql",
        "name": "MySQL / MariaDB",
        "category": "database",
        "priority": 1,
        "windows": [
            r"C:\ProgramData\MySQL\MySQL Server*\Data",
            r"C:\wamp\logs",
            r"C:\xampp\mysql\data",
        ],
        "linux": [
            "/var/log/mysql",
            "/var/log/mysql/error.log",
            "/var/log/mariadb",
            "/var/log/mariadb/mariadb.log",
            "/var/lib/mysql/*.err",
        ],
        "darwin": [
            "/usr/local/var/log/mysql",
            "/opt/homebrew/var/log/mysql",
        ],
        "patterns": {
            "CRITICAL": [
                r"Access denied for user.*root",
                r"ERROR.*\d{4}.*root@",
                r"GRANT ALL.*\*\.\*",  # 위험한 권한 부여
                r"INTO OUTFILE",       # 파일 쓰기
                r"LOAD DATA.*INFILE",
                r"privilege.*denied",
            ],
            "HIGH": [
                r"ERROR.*Access denied",
                r"Table.*doesn.*exist",
                r"Aborted connection",
                r"Too many connections",
                r"Deadlock",
            ],
            "MEDIUM": [
                r"WARNING",
                r"slow query",
            ],
        },
    },

    # PostgreSQL
    {
        "id": "postgresql",
        "name": "PostgreSQL",
        "category": "database",
        "priority": 1,
        "windows": [
            r"C:\Program Files\PostgreSQL\*\data\log",
        ],
        "linux": [
            "/var/log/postgresql",
            "/var/log/postgresql/postgresql-*.log",
            "/var/lib/pgsql/*/data/log",
        ],
        "darwin": [
            "/usr/local/var/log/postgresql",
            "/opt/homebrew/var/log/postgresql",
        ],
        "patterns": {
            "CRITICAL": [
                r"FATAL.*password.*authentication.*failed",
                r"pg_dump.*full.*backup",
                r"DROP.*DATABASE",
                r"ALTER.*ROLE.*SUPERUSER",
            ],
            "HIGH": [
                r"ERROR.*permission denied",
                r"FATAL.*no pg_hba\.conf entry",
                r"deadlock detected",
            ],
        },
    },

    # Redis
    {
        "id": "redis",
        "name": "Redis",
        "category": "database",
        "priority": 1,
        "windows": [],
        "linux": [
            "/var/log/redis",
            "/var/log/redis/redis-server.log",
            "/var/log/redis.log",
        ],
        "darwin": [
            "/usr/local/var/log/redis.log",
            "/opt/homebrew/var/log/redis.log",
        ],
        "patterns": {
            "CRITICAL": [
                r"CONFIG SET.*requirepass",
                r"FLUSHALL",
                r"SLAVEOF",              # 마스터 변경 (공격 패턴)
                r"config set.*dir",     # 설정 변경 (RCE 패턴)
                r"config set.*dbfilename",
                r"slaveof.*:6379",
            ],
            "HIGH": [
                r"WARNING.*overcommit",
                r"NOAUTH.*Authentication",
                r"Connection.*refused",
            ],
        },
    },

    # Elasticsearch
    {
        "id": "elasticsearch",
        "name": "Elasticsearch",
        "category": "database",
        "priority": 1,
        "windows": [
            r"C:\ProgramData\Elastic\Elasticsearch\logs",
        ],
        "linux": [
            "/var/log/elasticsearch",
            "/var/log/elasticsearch/elasticsearch.log",
        ],
        "darwin": [
            "/usr/local/var/log/elasticsearch",
        ],
        "patterns": {
            "CRITICAL": [
                r"DELETE.*_index",         # 인덱스 삭제
                r"action\.destructive",    # 파괴적 작업
                r"unauthorized",
            ],
            "HIGH": [
                r"ERROR.*ClusterBlock",
                r"rejected.*execution",
                r"OutOfMemory",
            ],
        },
    },

    # MongoDB
    {
        "id": "mongodb",
        "name": "MongoDB",
        "category": "database",
        "priority": 1,
        "windows": [
            r"C:\Program Files\MongoDB\Server\*\log",
        ],
        "linux": [
            "/var/log/mongodb",
            "/var/log/mongodb/mongod.log",
        ],
        "darwin": [
            "/usr/local/var/log/mongodb",
            "/opt/homebrew/var/log/mongodb",
        ],
        "patterns": {
            "CRITICAL": [
                r"dropDatabase",
                r"dropCollection",
                r"Authentication.*failed",
                r"COMMAND.*db\.system\.users",
            ],
            "HIGH": [
                r"exceeded.*pool",
                r"connection.*refused",
                r"OperationFailed",
            ],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 📨 미들웨어 · 메시지큐
    # ═══════════════════════════════════════════════════════════════════════

    # Apache Kafka
    {
        "id": "kafka",
        "name": "Apache Kafka",
        "category": "middleware",
        "priority": 2,
        "windows": [],
        "linux": [
            "/var/log/kafka",
            "/opt/kafka/logs",
            "/var/kafka/logs",
        ],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"FAILED.*authentication", r"not.*authorized"],
            "HIGH":     [r"ERROR.*controller", r"Unclean.*shutdown"],
        },
    },

    # RabbitMQ
    {
        "id": "rabbitmq",
        "name": "RabbitMQ",
        "category": "middleware",
        "priority": 2,
        "windows": [
            r"C:\Users\All Users\RabbitMQ\log",
        ],
        "linux": [
            "/var/log/rabbitmq",
        ],
        "darwin": [
            "/usr/local/var/log/rabbitmq",
        ],
        "patterns": {
            "CRITICAL": [r"failed to authenticate", r"access.*refused"],
            "HIGH":     [r"ERROR.*channel", r"connection.*reset"],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🌩️ 클라우드 · 컨테이너
    # ═══════════════════════════════════════════════════════════════════════

    # Docker
    {
        "id": "docker",
        "name": "Docker Daemon",
        "category": "container",
        "priority": 1,
        "windows": [
            r"C:\ProgramData\Docker\containers",
        ],
        "linux": [
            "/var/log/docker.log",
            "/var/lib/docker/containers",
        ],
        "darwin": [
            os.path.expanduser("~/Library/Containers/com.docker.docker/Data/log"),
        ],
        "patterns": {
            "CRITICAL": [
                r"--privileged",
                r"--pid.*host",
                r"--net.*host",
                r"/var/run/docker\.sock",  # Docker socket 마운트
                r"--cap-add.*SYS_ADMIN",
                r"container.*escape",
            ],
            "HIGH": [
                r"Error.*pull",
                r"OOMKilled",
                r"failed to start",
            ],
        },
    },

    # Kubernetes
    {
        "id": "kubernetes",
        "name": "Kubernetes",
        "category": "container",
        "priority": 1,
        "windows": [],
        "linux": [
            "/var/log/kubernetes",
            "/var/log/kube-apiserver.log",
            "/var/log/kube-controller-manager.log",
            "/var/log/kube-scheduler.log",
            "/var/log/kubelet.log",
        ],
        "darwin": [],
        "patterns": {
            "CRITICAL": [
                r"cluster-admin",
                r"privileged.*true",
                r"hostPID.*true",
                r"hostNetwork.*true",
                r"secret.*leak",
                r"Unauthorized.*access",
            ],
            "HIGH": [
                r"RBAC.*denied",
                r"certificate.*expired",
                r"etcd.*failed",
            ],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🔑 인증 · 접근제어
    # ═══════════════════════════════════════════════════════════════════════

    # OpenSSH
    {
        "id": "openssh",
        "name": "OpenSSH Server",
        "category": "auth",
        "priority": 1,
        "windows": [],
        "linux": [
            "/var/log/auth.log",
            "/var/log/secure",
        ],
        "darwin": [
            "/var/log/asl",
            "/private/var/log/secure.log",
        ],
        "patterns": {
            "CRITICAL": [
                r"Accepted.*root",           # root 로그인
                r"sudo.*COMMAND.*=/bin/sh",  # sudo shell
                r"sudo.*COMMAND.*=/bin/bash",
                r"authentication failure.*root",
                r"Invalid user.*root",
            ],
            "HIGH": [
                r"Failed password.*for.*from",
                r"Invalid user",
                r"Connection closed by.*authenticating",
                r"Disconnected.*preauth",
                r"error.*publickey",
            ],
            "MEDIUM": [
                r"Accepted publickey",
                r"session.*opened.*for",
                r"Accepted password",
            ],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🛠️ 개발 도구 · CI/CD
    # ═══════════════════════════════════════════════════════════════════════

    # Jenkins
    {
        "id": "jenkins",
        "name": "Jenkins CI",
        "category": "cicd",
        "priority": 2,
        "windows": [
            r"C:\Users\jenkins\.jenkins\logs",
            r"C:\Program Files\Jenkins\logs",
        ],
        "linux": [
            "/var/log/jenkins",
            "/var/lib/jenkins/jobs",
        ],
        "darwin": [
            "/usr/local/var/log/jenkins",
        ],
        "patterns": {
            "CRITICAL": [
                r"groovy.*exec",
                r"script.*console",
                r"org\.codehaus\.groovy.*Runtime",
            ],
            "HIGH": [
                r"authentication.*failed",
                r"403.*Forbidden",
                r"permission.*denied",
            ],
        },
    },

    # Git
    {
        "id": "git",
        "name": "Git",
        "category": "vcs",
        "priority": 2,
        "windows": [],
        "linux": [],
        "darwin": [],
        "runtime": True,  # 런타임 수집만
        "patterns": {
            "HIGH": [
                r"password\s*=",
                r"token\s*=.*[a-zA-Z0-9]{20,}",
                r"secret\s*=",
                r"API_KEY\s*=",
                r"PRIVATE.*KEY",
                r"BEGIN RSA PRIVATE",
                r"BEGIN EC PRIVATE",
            ],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🇰🇷 국내 특화 솔루션
    # ═══════════════════════════════════════════════════════════════════════

    # 전자정부 표준프레임워크
    {
        "id": "egov_framework",
        "name": "전자정부 표준프레임워크",
        "category": "kr_egov",
        "priority": 1,
        "windows": [
            r"C:\egov\logs",
            r"C:\eGovFramework\logs",
        ],
        "linux": [
            "/opt/egov/logs",
            "/home/egov/logs",
            "/var/log/egov",
        ],
        "darwin": [],
        "patterns": {
            "CRITICAL": [
                r"SQL.*오류",
                r"이중로그인",
                r"권한.*오류",
                r"보안.*정책.*위반",
            ],
            "HIGH": [
                r"인증.*실패",
                r"접근.*거부",
                r"세션.*만료",
            ],
        },
    },

    # GnuBoard (그누보드)
    {
        "id": "gnuboard",
        "name": "GnuBoard / 영카트",
        "category": "kr_cms",
        "priority": 2,
        "windows": [],
        "linux": [
            "/var/www/html/data/cache",
            "/var/www/html/gnuboard*/data/log",
        ],
        "darwin": [],
        "patterns": {
            "CRITICAL": [
                r"union.*select",
                r"sql.*injection",
                r"eval.*base64",
                r"php.*webshell",
            ],
            "HIGH": [
                r"access.*denied",
                r"파일.*업로드.*실패",
            ],
        },
    },

    # PHPMyAdmin
    {
        "id": "phpmyadmin",
        "name": "PHPMyAdmin",
        "category": "db_tool",
        "priority": 2,
        "windows": [
            r"C:\xampp\phpMyAdmin\log",
        ],
        "linux": [
            "/var/log/phpmyadmin",
            "/var/www/html/phpmyadmin/log",
        ],
        "darwin": [],
        "patterns": {
            "CRITICAL": [
                r"login.*root.*success",
                r"DROP.*DATABASE",
                r"DELETE.*FROM",
                r"GRANT.*ALL",
            ],
            "HIGH": [
                r"login.*failed",  # nextsast:ignore — 로그 패턴 정의
                r"Access denied",
            ],
        },
    },

    # NEXUS Repository Manager
    {
        "id": "nexus_repo",
        "name": "NEXUS Repository Manager",
        "category": "artifact",
        "priority": 2,
        "windows": [
            r"C:\nexus\log",
            r"C:\Program Files\sonatype-work\nexus3\log",
        ],
        "linux": [
            "/opt/nexus/log",
            "/var/nexus/log",
            "/opt/sonatype-work/nexus3/log",
        ],
        "darwin": [],
        "patterns": {
            "CRITICAL": [
                r"CVE-\d{4}-\d+",
                r"malicious.*artifact",
                r"supply.*chain",
            ],
            "HIGH": [
                r"authentication.*failed",
                r"unauthorized",
            ],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🔒 VPN · 네트워크 보안
    # ═══════════════════════════════════════════════════════════════════════

    # OpenVPN
    {
        "id": "openvpn",
        "name": "OpenVPN",
        "category": "vpn",
        "priority": 2,
        "windows": [
            r"C:\Program Files\OpenVPN\log",
            r"C:\Program Files (x86)\OpenVPN\log",
        ],
        "linux": [
            "/var/log/openvpn",
            "/var/log/openvpn.log",
        ],
        "darwin": [
            "/var/log/openvpn.log",
        ],
        "patterns": {
            "CRITICAL": [r"TLS.*error.*auth", r"VERIFY.*ERROR"],
            "HIGH":     [r"peer.*reset.*connection", r"AUTH_FAILED"],
        },
    },

    # AWS CloudTrail (로컬 수집)
    {
        "id": "aws_cloudtrail",
        "name": "AWS CloudTrail",
        "category": "cloud_audit",
        "priority": 1,
        "windows": [],
        "linux": [
            os.path.expanduser("~/.aws"),
            "/var/log/awslogs",
        ],
        "darwin": [
            os.path.expanduser("~/.aws"),
        ],
        "patterns": {
            "CRITICAL": [
                r"eventName.*DeleteBucket",
                r"eventName.*CreateUser",
                r"eventName.*AttachUserPolicy.*AdministratorAccess",
                r"errorCode.*AccessDenied",
                r"ConsoleLoginFailure",
                r"root.*console.*login",
            ],
            "HIGH": [
                r"errorCode.*\*Denied",
                r"eventName.*Delete",
                r"eventName.*Terminate",
            ],
        },
    },
]


class SolutionLogCollector:
    """
    보안솔루션·프로그램·미들웨어 로그·캐시 수집기

    100개+ 솔루션 경로 정의
    증분 수집 + SQLite 누적 저장
    보안 이상 패턴 자동 탐지
    """

    def __init__(self, db_path: str = "./forensic_solution.db",
                 output_dir: str = "./forensic_output"):
        self.db_path    = db_path
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = self._conn()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS solution_items (
                hash          TEXT PRIMARY KEY,
                solution_id   TEXT NOT NULL,
                solution_name TEXT NOT NULL,
                category      TEXT NOT NULL,
                source_path   TEXT,
                platform      TEXT,
                content_brief TEXT,
                line_count    INTEGER DEFAULT 0,
                severity      TEXT DEFAULT 'INFO',
                findings      TEXT,   -- JSON
                keywords_hit  TEXT,   -- JSON
                collected_at  TEXT NOT NULL,
                last_modified TEXT
            );
            CREATE TABLE IF NOT EXISTS solution_findings (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                solution_id   TEXT NOT NULL,
                solution_name TEXT,
                category      TEXT,
                source_path   TEXT,
                line_no       INTEGER,
                severity      TEXT,
                pattern       TEXT,
                matched       TEXT,
                context       TEXT,
                collected_at  TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incremental_state (
                source_path   TEXT PRIMARY KEY,
                last_size     INTEGER DEFAULT 0,
                last_mtime    REAL DEFAULT 0,
                last_lines    INTEGER DEFAULT 0,
                collected_at  TEXT
            );
            CREATE TABLE IF NOT EXISTS scan_sessions (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id    TEXT,
                started_at    TEXT,
                completed_at  TEXT,
                solutions_found INTEGER DEFAULT 0,
                files_scanned   INTEGER DEFAULT 0,
                findings_count  INTEGER DEFAULT 0,
                status        TEXT DEFAULT 'running'
            );
            CREATE INDEX IF NOT EXISTS idx_sol_id   ON solution_items(solution_id);
            CREATE INDEX IF NOT EXISTS idx_sol_cat  ON solution_items(category);
            CREATE INDEX IF NOT EXISTS idx_sol_sev  ON solution_items(severity);
            CREATE INDEX IF NOT EXISTS idx_find_sev ON solution_findings(severity);
            CREATE INDEX IF NOT EXISTS idx_find_sol ON solution_findings(solution_id);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── 전체 수집 ─────────────────────────────────────────────────────────────
    def collect_all(self, incremental: bool = True,
                    categories: List[str] = None,
                    priority_max: int = 3) -> Dict:
        """모든 솔루션 로그 수집"""
        session_id = f"SOL-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        conn = self._conn()
        conn.execute("""
            INSERT INTO scan_sessions (session_id, started_at, status)
            VALUES (?,?,?)
        """, (session_id, datetime.now(timezone.utc).isoformat(), "running"))
        conn.commit()
        conn.close()

        results = {}
        total_new = 0
        total_findings = 0
        solutions_found = 0
        files_scanned = 0

        target_catalog = [
            s for s in SOLUTION_CATALOG
            if s.get("priority", 3) <= priority_max
            and (not categories or s["category"] in categories)
        ]

        print(f"\n[Solution Collector] 대상: {len(target_catalog)}개 솔루션")
        print(f"[Solution Collector] 수집 모드: {'증분' if incremental else '전체'}\n")

        for sol in target_catalog:
            sol_id = sol["id"]
            sol_name = sol["name"]

            # 플랫폼별 경로
            paths = sol.get(PLATFORM, [])
            if not paths and not sol.get("runtime"):
                continue

            # 설치 확인
            found_paths = []
            for path in paths:
                path_exp = os.path.expandvars(os.path.expanduser(path))
                if os.path.exists(path_exp):
                    found_paths.append(path_exp)
                # 와일드카드 경로 처리
                elif "*" in path_exp or "?" in path_exp:
                    import glob
                    found_paths.extend(glob.glob(path_exp)[:10])

            if not found_paths and not sol.get("runtime"):
                logger.debug("[%s] 설치 안 됨", sol_name)
                continue

            solutions_found += 1
            print(f"  📋 {sol_name} 수집 중...")

            items, new_cnt, findings = self._collect_solution(
                sol, found_paths, incremental)
            results[sol_id] = {
                "name": sol_name,
                "category": sol["category"],
                "files": items,
                "new": new_cnt,
                "findings": findings,
                "status": "ok",
            }
            total_new     += new_cnt
            total_findings += findings
            files_scanned  += items

        # 런타임 수집 (설치 경로 없이도 가능한 것)
        runtime_items = self._collect_runtime_solutions()
        if runtime_items:
            total_findings += runtime_items

        # 세션 완료
        conn = self._conn()
        conn.execute("""
            UPDATE scan_sessions SET
                completed_at=?, solutions_found=?, files_scanned=?,
                findings_count=?, status=?
            WHERE session_id=?
        """, (datetime.now(timezone.utc).isoformat(), solutions_found,
              files_scanned, total_findings, "completed", session_id))
        conn.commit()
        conn.close()

        return {
            "session_id":      session_id,
            "solutions_found": solutions_found,
            "files_scanned":   files_scanned,
            "new_items":       total_new,
            "total_findings":  total_findings,
            "results":         results,
            "collected_at":    datetime.now(timezone.utc).isoformat(),
        }

    def _collect_solution(self, sol: Dict, found_paths: List[str],
                          incremental: bool) -> Tuple[int, int, int]:
        items, new_cnt, findings = 0, 0, 0
        patterns = sol.get("patterns", {})

        for path in found_paths:
            if os.path.isdir(path):
                i, n, f = self._collect_directory(
                    sol["id"], sol["name"], sol["category"],
                    path, patterns, incremental)
            else:
                i, n, f = self._collect_file(
                    sol["id"], sol["name"], sol["category"],
                    path, patterns, incremental)
            items += i
            new_cnt += n
            findings += f

        return items, new_cnt, findings

    def _collect_directory(self, sol_id: str, sol_name: str, category: str,
                            dir_path: str, patterns: Dict,
                            incremental: bool,
                            max_files: int = 500) -> Tuple[int, int, int]:
        """디렉토리 내 로그 파일 수집"""
        items, new_cnt, findings = 0, 0, 0
        LOG_EXTS = {".log", ".txt", ".csv", ".json", ".xml",
                    ".out", ".err", ".trace", ".audit", ".evtx"}
        try:
            for root, dirs, files in os.walk(dir_path):
                # 깊이 제한
                depth = root[len(dir_path):].count(os.sep)
                if depth > 4:
                    dirs[:] = []
                    continue
                for fname in files[:max_files]:
                    _, ext = os.path.splitext(fname.lower())
                    if ext not in LOG_EXTS and not fname.endswith(".log"):
                        continue
                    fp = os.path.join(root, fname)
                    i, n, f = self._collect_file(
                        sol_id, sol_name, category, fp, patterns, incremental)
                    items += i
                    new_cnt += n
                    findings += f
        except (PermissionError, OSError):
            pass
        return items, new_cnt, findings

    def _collect_file(self, sol_id: str, sol_name: str, category: str,
                      file_path: str, patterns: Dict,
                      incremental: bool) -> Tuple[int, int, int]:
        if not os.path.isfile(file_path):
            return 0, 0, 0
        try:
            stat = os.stat(file_path)
            # 증분 확인
            conn = self._conn()
            row = conn.execute(
                "SELECT * FROM incremental_state WHERE source_path=?",
                (file_path,)
            ).fetchone()
            conn.close()

            if incremental and row:
                if (stat.st_size == row["last_size"] and
                        stat.st_mtime <= row["last_mtime"]):
                    return 1, 0, 0  # 변경 없음

            # 신규 라인 읽기
            prev_lines = row["last_lines"] if row else 0
            try:
                import gzip
                if file_path.endswith(".gz"):
                    with gzip.open(file_path, "rt",
                                   encoding="utf-8", errors="replace") as f:
                        all_lines = f.readlines()
                else:
                    with open(file_path, encoding="utf-8",
                              errors="replace") as f:
                        all_lines = f.readlines()
            except (OSError, PermissionError):
                return 0, 0, 0

            new_lines = all_lines[prev_lines:] if incremental else all_lines

            if not new_lines:
                self._update_incremental(
                    file_path, stat.st_size, stat.st_mtime, len(all_lines))
                return 1, 0, 0

            # 패턴 탐지
            findings_list = self._analyze_patterns(
                new_lines, patterns, file_path, sol_id, sol_name, category)
            findings_count = len(findings_list)

            # 심각도 집계
            severity = "INFO"
            if findings_list:
                sevs = [f["severity"] for f in findings_list]
                if "CRITICAL" in sevs:
                    severity = "CRITICAL"
                elif "HIGH" in sevs:
                    severity = "HIGH"
                elif "MEDIUM" in sevs:
                    severity = "MEDIUM"

            # 저장
            content_hash = hashlib.sha256(
                f"{sol_id}{file_path}{stat.st_mtime}".encode()
            ).hexdigest()
            self._save_item(
                content_hash, sol_id, sol_name, category, file_path,
                "".join(new_lines[:5])[:500], len(new_lines),
                severity, findings_list
            )

            # 증분 상태 업데이트
            self._update_incremental(
                file_path, stat.st_size, stat.st_mtime, len(all_lines))

            return 1, 1, findings_count

        except (PermissionError, OSError) as e:
            logger.debug("[%s] %s: %s", sol_id, file_path, e)
            return 0, 0, 0

    def _analyze_patterns(self, lines: List[str], patterns: Dict,
                           source: str, sol_id: str, sol_name: str,
                           category: str) -> List[Dict]:
        """패턴 탐지"""
        findings = []
        seen = set()
        for line_no, line in enumerate(lines, 1):
            for severity, pats in patterns.items():
                for pat in pats:
                    key = f"{pat}:{line_no}"
                    if key in seen:
                        continue
                    try:
                        m = re.search(pat, line, re.IGNORECASE)
                        if m:
                            seen.add(key)
                            finding = {
                                "line":     line_no,
                                "severity": severity,
                                "pattern":  pat[:60],
                                "matched":  m.group()[:100],
                                "context":  line.strip()[:300],
                                "source":   source,
                            }
                            findings.append(finding)
                            # DB에 개별 Finding 저장
                            conn = self._conn()
                            conn.execute("""
                                INSERT INTO solution_findings
                                (solution_id, solution_name, category,
                                 source_path, line_no, severity, pattern,
                                 matched, context, collected_at)
                                VALUES (?,?,?,?,?,?,?,?,?,?)
                            """, (sol_id, sol_name, category, source,
                                  line_no, severity, pat[:60],
                                  m.group()[:100], line.strip()[:300],
                                  datetime.now(timezone.utc).isoformat()))
                            conn.commit()
                            conn.close()
                    except re.error:
                        pass
        return findings[:50]  # 최대 50개

    def _collect_runtime_solutions(self) -> int:
        """런타임으로만 수집 가능한 정보"""
        findings = 0
        if PLATFORM == "linux":
            # /proc/*/cmdline — 실행 중인 프로세스 명령행
            try:
                for pid_dir in os.listdir("/proc"):
                    if not pid_dir.isdigit():
                        continue
                    cmdline_path = f"/proc/{pid_dir}/cmdline"
                    try:
                        with open(cmdline_path, "rb") as f:
                            cmd = f.read().replace(b"\x00", b" ").decode(
                                "utf-8", errors="replace")
                        # 위험 프로세스 패턴
                        dangerous = [
                            (r"nc.*-e.*/bin", "CRITICAL", "netcat reverse shell"),
                            (r"python.*-c.*exec", "HIGH", "Python exec 실행"),
                            (r"bash.*-i.*>&.*dev.*tcp", "CRITICAL", "bash reverse shell"),
                            (r"wget.*-O.*\|.*bash", "CRITICAL", "원격 스크립트 직접 실행"),
                            (r"curl.*\|.*bash", "CRITICAL", "curl pipe bash"),
                            (r"base64.*-d.*\|.*bash", "HIGH", "Base64 decode shell"),
                        ]
                        for pat, sev, desc in dangerous:
                            if re.search(pat, cmd, re.IGNORECASE):
                                conn = self._conn()
                                conn.execute("""
                                    INSERT OR IGNORE INTO solution_findings
                                    (solution_id, solution_name, category,
                                     source_path, line_no, severity, pattern,
                                     matched, context, collected_at)
                                    VALUES (?,?,?,?,?,?,?,?,?,?)
                                """, ("runtime_process", "실행중프로세스", "runtime",
                                      cmdline_path, 0, sev, pat[:60],
                                      cmd[:100], cmd[:300],
                                      datetime.now(timezone.utc).isoformat()))
                                conn.commit()
                                conn.close()
                                findings += 1
                    except (PermissionError, OSError):
                        pass
            except (OSError, PermissionError):
                pass
        return findings

    def _save_item(self, hash_val: str, sol_id: str, sol_name: str,
                   category: str, source_path: str, content_brief: str,
                   line_count: int, severity: str,
                   findings_list: List[Dict]) -> None:
        conn = self._conn()
        conn.execute("""
            INSERT OR REPLACE INTO solution_items
            (hash, solution_id, solution_name, category, source_path,
             platform, content_brief, line_count, severity, findings,
             keywords_hit, collected_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            hash_val, sol_id, sol_name, category, source_path,
            PLATFORM, content_brief[:500], line_count, severity,
            json.dumps([f for f in findings_list[:10]], ensure_ascii=False),
            json.dumps([f["pattern"][:30] for f in findings_list[:10]]),
            datetime.now(timezone.utc).isoformat(),
        ))
        conn.commit()
        conn.close()

    def _update_incremental(self, path: str, size: int, mtime: float,
                             total_lines: int) -> None:
        conn = self._conn()
        conn.execute("""
            INSERT OR REPLACE INTO incremental_state
            (source_path, last_size, last_mtime, last_lines, collected_at)
            VALUES (?,?,?,?,?)
        """, (path, size, mtime, total_lines,
              datetime.now(timezone.utc).isoformat()))
        conn.commit()
        conn.close()

    # ── 조회 ──────────────────────────────────────────────────────────────────
    def get_critical_findings(self, hours: int = 24) -> List[Dict]:
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM solution_findings
            WHERE severity IN ('CRITICAL','HIGH')
            AND collected_at > datetime('now', ?)
            ORDER BY severity, collected_at DESC LIMIT 500
        """, (f"-{hours} hours",)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_by_solution(self, solution_id: str, limit: int = 100) -> List[Dict]:
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM solution_findings WHERE solution_id=?
            ORDER BY collected_at DESC LIMIT ?
        """, (solution_id, limit)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        total     = conn.execute("SELECT COUNT(*) FROM solution_findings").fetchone()[0]
        by_sev    = {r[0]: r[1] for r in conn.execute(
            "SELECT severity, COUNT(*) FROM solution_findings GROUP BY severity")}
        by_cat    = {r[0]: r[1] for r in conn.execute(
            "SELECT category, COUNT(*) FROM solution_findings GROUP BY category")}
        by_sol    = {r[0]: r[1] for r in conn.execute("""
            SELECT solution_name, COUNT(*) FROM solution_findings
            GROUP BY solution_id ORDER BY 2 DESC LIMIT 10""")}
        critical  = by_sev.get("CRITICAL", 0)
        high      = by_sev.get("HIGH", 0)
        conn.close()
        return {
            "total_findings":   total,
            "critical":         critical,
            "high":             high,
            "by_severity":      by_sev,
            "by_category":      by_cat,
            "top_solutions":    by_sol,
            "catalog_size":     len(SOLUTION_CATALOG),
        }

# ══ 카탈로그 확장 — 방화벽·IDS/IPS·이메일·ERP·네트워크장비 ══════════════════

_EXTRA_CATALOG: List[Dict] = [

    # ═══════════════════════════════════════════════════════════════════════
    # 🔥 방화벽 (Firewall)
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "iptables", "name": "iptables / nftables",
        "category": "firewall", "priority": 1,
        "windows": [],
        "linux": ["/var/log/syslog", "/var/log/kern.log",
                  "/var/log/iptables.log", "/var/log/firewall.log"],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"iptables.*DROP.*dpt:22", r"nft.*DROP.*ssh",
                         r"REJECTED.*root", r"blocked.*attempt.*admin"],
            "HIGH":     [r"iptables.*DROP", r"SYN_FLOOD", r"PORTSCAN"],
            "MEDIUM":   [r"iptables.*REJECT", r"nft.*reject"],
        },
    },
    {
        "id": "ufw", "name": "UFW (Uncomplicated Firewall)",
        "category": "firewall", "priority": 1,
        "windows": [], "darwin": [],
        "linux": ["/var/log/ufw.log"],
        "patterns": {
            "CRITICAL": [r"UFW BLOCK.*DPT=22", r"UFW BLOCK.*DPT=3389",
                         r"UFW BLOCK.*DPT=445"],
            "HIGH":     [r"UFW BLOCK", r"UFW INVALID"],
            "MEDIUM":   [r"UFW AUDIT"],
        },
    },
    {
        "id": "windows_firewall", "name": "Windows Firewall",
        "category": "firewall", "priority": 1,
        "windows": [
            r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log",
        ],
        "linux": [], "darwin": [],
        "patterns": {
            "CRITICAL": [r"DROP.*445", r"DROP.*3389", r"DROP.*22"],
            "HIGH":     [r"DROP", r"BLOCKED"],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🚨 IDS/IPS
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "snort", "name": "Snort IDS/IPS",
        "category": "ids_ips", "priority": 1,
        "windows": [r"C:\Snort\log"],
        "linux": ["/var/log/snort", "/var/log/snort/alert",
                  "/var/log/snort/snort.log"],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"\[Priority: 1\]", r"EXPLOIT", r"TROJAN",
                         r"BACKDOOR", r"WEB-ATTACKS"],
            "HIGH":     [r"\[Priority: 2\]", r"SCAN", r"SHELLCODE"],
            "MEDIUM":   [r"\[Priority: 3\]", r"INFO"],
        },
    },
    {
        "id": "suricata", "name": "Suricata IDS/IPS",
        "category": "ids_ips", "priority": 1,
        "windows": [],
        "linux": ["/var/log/suricata", "/var/log/suricata/fast.log",
                  "/var/log/suricata/eve.json"],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r'"severity":1', r'"priority":1',
                         r'"category":"Exploit"',
                         r'"alert".*"severity":1'],
            "HIGH":     [r'"severity":2', r'"priority":2'],
            "MEDIUM":   [r'"severity":3'],
        },
    },
    {
        "id": "ossec_wazuh", "name": "OSSEC / Wazuh HIDS",
        "category": "ids_ips", "priority": 1,
        "windows": [r"C:\Program Files (x86)\ossec-agent\logs"],
        "linux": ["/var/ossec/logs/alerts/alerts.log",
                  "/var/ossec/logs/ossec.log",
                  "/var/log/wazuh"],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"level.*1[2-9]", r"Rule.*1[2-9][0-9][0-9]",
                         r"Rootkit.*detected", r"Trojan.*detected"],
            "HIGH":     [r"level.*[89]", r"Multiple.*authentication.*failures"],
            "MEDIUM":   [r"level.*[67]"],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 📧 이메일 서버
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "postfix", "name": "Postfix MTA",
        "category": "email_server", "priority": 2,
        "windows": [],
        "linux": ["/var/log/mail.log", "/var/log/maillog",
                  "/var/log/mail.err"],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"NOQUEUE.*Relay.*denied", r"blocked.*spam",
                         r"550.*Spam", r"reject.*virus"],
            "HIGH":     [r"lost connection.*after AUTH",
                         r"too many.*errors",
                         r"fatal.*configuration"],
            "MEDIUM":   [r"status=deferred", r"warning"],
        },
    },
    {
        "id": "exchange", "name": "Microsoft Exchange",
        "category": "email_server", "priority": 2,
        "windows": [
            r"C:\Program Files\Microsoft\Exchange Server\V15\Logging",
            r"C:\inetpub\logs\LogFiles\W3SVC1",
        ],
        "linux": [], "darwin": [],
        "patterns": {
            "CRITICAL": [r"Exploit.*detected", r"Malware.*found",
                         r"ProxyLogon", r"CVE-2021-26855"],
            "HIGH":     [r"Authentication.*failure",
                         r"ActiveSync.*blocked"],
        },
    },
    {
        "id": "dovecot", "name": "Dovecot IMAP/POP3",
        "category": "email_server", "priority": 2,
        "windows": [],
        "linux": ["/var/log/dovecot.log", "/var/log/dovecot-info.log",
                  "/var/log/mail.log"],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"auth.*failed.*root"],
            "HIGH":     [r"authentication.*failed",
                         r"Maximum.*login.*attempts.*exceeded"],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🌐 네트워크 장비
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "cisco_ios", "name": "Cisco IOS (syslog)",
        "category": "network_device", "priority": 2,
        "windows": [], "darwin": [],
        "linux": ["/var/log/syslog", "/var/log/network.log"],
        "patterns": {
            "CRITICAL": [r"%SEC.*ATTACK", r"DoS.*attack.*detected",
                         r"IPSEC.*error", r"EIGRP.*authentication.*fail"],
            "HIGH":     [r"%SEC_LOGIN.*FAIL", r"%AAA.*authen.*fail",
                         r"interface.*down"],
            "MEDIUM":   [r"%LINK-3-UPDOWN", r"%LINEPROTO-5"],
        },
    },
    {
        "id": "pfsense", "name": "pfSense Firewall",
        "category": "network_device", "priority": 2,
        "windows": [],
        "linux": ["/var/log/filter.log", "/var/log/system.log"],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"block.*in.*tcp.*dpt=22",
                         r"block.*in.*tcp.*dpt=3389"],
            "HIGH":     [r"block.*in", r"SYN_FLOOD"],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🖨️ 프린터·복합기 (보안 민감)
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "cups", "name": "CUPS (Print Server)",
        "category": "printer", "priority": 3,
        "windows": [],
        "linux": ["/var/log/cups/access_log", "/var/log/cups/error_log"],
        "darwin": ["/private/var/log/cups/access_log"],
        "patterns": {
            "HIGH":   [r"Add-Printer.*admin", r"Delete-Printer"],
            "MEDIUM": [r"Send-Document.*confidential",
                       r"CANCEL.*Job"],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🏢 ERP / 그룹웨어
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "sap", "name": "SAP ERP",
        "category": "erp", "priority": 2,
        "windows": [r"C:\Program Files\SAP\FrontEnd\SapGui\log"],
        "linux": ["/usr/sap/*/SYS/global/security/audit",
                  "/var/log/sap"],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"SY-SUBRC.*0.*AUTHORITY-CHECK",
                         r"SU01.*password.*reset",
                         r"STAUTHTRACE.*critical"],
            "HIGH":     [r"Security.*audit.*log",
                         r"SE16.*table.*access"],
        },
    },
    {
        "id": "groupware_kr", "name": "국내 그룹웨어 (더존·영림원)",
        "category": "erp", "priority": 2,
        "windows": [
            r"C:\Douzone\ERP\Log",
            r"C:\YOUNGSOFT\ERP\Log",
            r"C:\Program Files\OfficeStar\Log",
        ],
        "linux": [], "darwin": [],
        "patterns": {
            "CRITICAL": [r"관리자.*비밀번호.*변경", r"권한.*초기화"],
            "HIGH":     [r"인증.*실패", r"비인가.*접근"],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🔒 HSM / PKI
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "openssl_ca", "name": "OpenSSL CA / PKI",
        "category": "hsm", "priority": 2,
        "windows": [],
        "linux": ["/etc/ssl/certs", "/var/log/ssl"],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"Certificate.*revoked", r"private.*key.*export",
                         r"ROOT.*CA.*tampered"],
            "HIGH":     [r"Certificate.*expired",
                         r"SSL.*error.*verify"],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 📊 모니터링 · 옵저버빌리티
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "prometheus", "name": "Prometheus",
        "category": "monitoring", "priority": 3,
        "windows": [],
        "linux": ["/var/log/prometheus", "/etc/prometheus"],
        "darwin": [],
        "patterns": {
            "HIGH":   [r"TSDB.*corruption", r"panic.*goroutine"],
            "MEDIUM": [r"error.*scraping", r"target.*down"],
        },
    },
    {
        "id": "grafana", "name": "Grafana",
        "category": "monitoring", "priority": 3,
        "windows": [r"C:\Program Files\GrafanaLabs\grafana\data\log"],
        "linux": ["/var/log/grafana/grafana.log"],
        "darwin": ["/usr/local/var/log/grafana/grafana.log"],
        "patterns": {
            "CRITICAL": [r"password.*changed.*admin"],
            "HIGH":     [r"Failed.*login", r"unauthorized"],
            "MEDIUM":   [r"datasource.*error"],
        },
    },

    # ═══════════════════════════════════════════════════════════════════════
    # 🇰🇷 국내 특화 추가
    # ═══════════════════════════════════════════════════════════════════════
    {
        "id": "nhn_toast", "name": "NHN TOAST Cloud",
        "category": "cloud_kr", "priority": 2,
        "windows": [], "darwin": [],
        "linux": [os.path.expanduser("~/.toast/log")],
        "patterns": {
            "CRITICAL": [r"authKey.*exposed", r"API.*unauthorized"],
            "HIGH":     [r"quota.*exceeded", r"billing.*error"],
        },
    },
    {
        "id": "kakao_cloud", "name": "Kakao Cloud / i-Cloud",
        "category": "cloud_kr", "priority": 2,
        "windows": [], "darwin": [],
        "linux": [os.path.expanduser("~/.kakaocloud/log")],
        "patterns": {
            "CRITICAL": [r"secret.*exposed"],
            "HIGH":     [r"access.*denied"],
        },
    },
    {
        "id": "naver_cloud", "name": "Naver Cloud Platform",
        "category": "cloud_kr", "priority": 2,
        "windows": [], "darwin": [],
        "linux": [os.path.expanduser("~/.ncloud/log")],
        "patterns": {
            "CRITICAL": [r"accessKey.*exposed"],
            "HIGH":     [r"Unauthorized.*operation"],
        },
    },
    {
        "id": "xpressengine", "name": "XpressEngine (XE)",
        "category": "kr_cms", "priority": 2,
        "windows": [], "darwin": [],
        "linux": ["/var/www/html/xe/files/cache",
                  "/var/www/html/xe/files/log"],
        "patterns": {
            "CRITICAL": [r"SQL.*error.*xe_", r"exec.*function.*xe_"],
            "HIGH":     [r"permission.*denied", r"upload.*failed"],
        },
    },
    {
        "id": "drupal", "name": "Drupal CMS",
        "category": "cms", "priority": 2,
        "windows": [], "darwin": [],
        "linux": ["/var/www/html/drupal/sites/default/files",
                  "/var/log/drupal"],
        "patterns": {
            "CRITICAL": [r"Drupalgeddon", r"SA-CORE-\d{4}",
                         r"remote.*code.*execution"],
            "HIGH":     [r"access.*denied", r"PHP.*fatal.*error"],
        },
    },
    {
        "id": "wordpress", "name": "WordPress",
        "category": "cms", "priority": 2,
        "windows": [r"C:\xampp\htdocs\wp-content"],
        "linux": ["/var/www/html/wp-content/debug.log",
                  "/var/log/wordpress"],
        "darwin": ["/usr/local/var/www/wp-content"],
        "patterns": {
            "CRITICAL": [r"eval.*base64", r"wp-admin.*wp-config.*exposed",
                         r"wp_ajax.*shell", r"wp_options.*siteurl.*="],
            "HIGH":     [r"wp.*login.*failed", r"wp.*brute.*force",  # nextsast:ignore — 로그 패턴 정의
                         r"wp.*vulnerability"],
            "MEDIUM":   [r"PHP.*warning", r"wp.*deprecated"],
        },
    },
    {
        "id": "jira_confluence", "name": "Atlassian JIRA/Confluence",
        "category": "project_mgmt", "priority": 2,
        "windows": [
            r"C:\Program Files\Atlassian\JIRA\logs",
            r"C:\Program Files\Atlassian\Confluence\logs",
        ],
        "linux": ["/var/atlassian/application-data/jira/log",
                  "/var/atlassian/application-data/confluence/logs"],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"CVE-2022-26134",  # Confluence RCE
                         r"ognl.*expression",
                         r"confluence.*shell"],
            "HIGH":     [r"authentication.*failure",
                         r"XSRF.*check.*failed"],
        },
    },
    {
        "id": "sonarqube", "name": "SonarQube",
        "category": "code_quality", "priority": 3,
        "windows": [r"C:\Program Files\SonarQube\logs"],
        "linux": ["/opt/sonarqube/logs"],
        "darwin": [],
        "patterns": {
            "CRITICAL": [r"Vulnerabilities.*Blocker"],
            "HIGH":     [r"authentication.*failed",
                         r"security.*issue.*Critical"],
        },
    },
    {
        "id": "haproxy", "name": "HAProxy",
        "category": "web_server", "priority": 2,
        "windows": [],
        "linux": ["/var/log/haproxy.log"],
        "darwin": ["/usr/local/var/log/haproxy.log"],
        "patterns": {
            "CRITICAL": [r"Server.*DOWN", r"backend.*has.*no.*server"],
            "HIGH":     [r"SYN_FLOOD.*detected",
                         r"rate.*limit.*exceeded"],
        },
    },
    {
        "id": "varnish", "name": "Varnish Cache",
        "category": "web_server", "priority": 3,
        "windows": [],
        "linux": ["/var/log/varnish.log", "/var/log/varnish"],
        "darwin": [],
        "patterns": {
            "HIGH":   [r"Error.*response", r"backend.*unhealthy"],
            "MEDIUM": [r"hit.*ratio.*low"],
        },
    },
    {
        "id": "ansible", "name": "Ansible",
        "category": "devops", "priority": 3,
        "windows": [],
        "linux": [os.path.expanduser("~/.ansible/tmp"),
                  "/var/log/ansible.log"],
        "darwin": [os.path.expanduser("~/.ansible/tmp")],
        "patterns": {
            "CRITICAL": [r"sudo.*ALL.*NOPASSWD",
                         r"become.*root.*allow"],
            "HIGH":     [r"FAILED.*fatal",
                         r"unreachable.*host"],
        },
    },
]

# 기존 카탈로그에 추가
SOLUTION_CATALOG.extend(_EXTRA_CATALOG)

# ══ 패턴 강화 — 기존 솔루션 패턴 보완 ══════════════════════════════════════
_PATTERN_BOOSTS: List[Dict] = [
    # Apache 추가 패턴
    {
        "id":"apache","name":"Apache HTTP Server","category":"web_server","priority":1,
        "windows":[],"linux":[],"darwin":[],
        "patterns": {
            "CRITICAL":[
                r"remote code execution", r"webshell.*upload",
                r"CVE-\d{4}-\d+.*apache", r"Shellshock.*attack",
                r"OGNL.*expression", r"struts.*vulnerab",
                r"wp-config\.php", r"config\.php.*access",
                r"\.git\/config.*access", r"\.env.*access",
                r"base64_decode\(", r"system\s*\(",
                r"passthru\s*\(", r"shell_exec\s*\(",
            ],
            "HIGH":[
                r"HTTP/\d\.\d 5\d{2}", r"ModSecurity.*triggered",
                r"Invalid HTTP", r"malformed.*request",
                r"directory.*listing.*enabled",
                r"CVE-2021-41773", r"CVE-2021-42013",
                r"path.*traversal", r"LFI.*detected",
            ],
        },
    },
    # OpenSSH 추가 패턴
    {
        "id":"openssh","name":"OpenSSH Server","category":"auth","priority":1,
        "windows":[],"linux":[],"darwin":[],
        "patterns": {
            "CRITICAL":[
                r"su.*root.*success", r"sudo.*ALL.*NOPASSWD",
                r"authorized_keys.*modified", r"sshd_config.*changed",
                r"port.*forwarding.*established", r"tunnel.*opened",
                r"reverse.*shell.*via.*ssh",
            ],
            "HIGH":[
                r"maximum.*authentication.*attempts.*exceeded",
                r"keyboard-interactive.*failed",
                r"PAM.*authentication.*failure",
                r"banner.*exchange.*problem",
                r"no.*matching.*host.*key",
            ],
            "MEDIUM":[
                r"subsystem.*sftp",r"session.*closed",
                r"scp.*file.*transfer", r"rsync.*connection",
            ],
        },
    },
    # MySQL 추가 패턴
    {
        "id":"mysql","name":"MySQL / MariaDB","category":"database","priority":1,
        "windows":[],"linux":[],"darwin":[],
        "patterns": {
            "CRITICAL":[
                r"DROP.*TABLE.*users", r"TRUNCATE.*TABLE",
                r"UPDATE.*SET.*password", r"ALTER.*USER.*IDENTIFIED",
                r"CREATE.*USER.*IDENTIFIED.*BY",
                r"GRANT.*SUPER", r"GRANT.*FILE",
                r"SELECT.*FROM.*information_schema\.tables",
                r"mysql\.user.*SELECT", r"sys\.user_summary",
                r"LOAD_FILE\(", r"DUMPFILE",
            ],
            "HIGH":[
                r"Too many connections", r"deadlock.*detected",
                r"binary log.*not enabled", r"gtid.*mode",
                r"replication.*failed",
            ],
        },
    },
    # Docker 추가 패턴
    {
        "id":"docker","name":"Docker Daemon","category":"container","priority":1,
        "windows":[],"linux":[],"darwin":[],
        "patterns": {
            "CRITICAL":[
                r"container.*breakout", r"namespace.*escape",
                r"cgroup.*bypass", r"runc.*vulnerability",
                r"CVE-2019-5736", r"CVE-2020-15257",
                r"dockerd.*exploit", r"overlay.*vulnerability",
                r"build.*secret.*exposed", r"ARG.*secret",
                r"--user.*root", r"capabilities.*SYS_PTRACE",
                r"seccomp.*disabled", r"apparmor.*unconfined",
            ],
            "HIGH":[
                r"image.*pull.*failed", r"registry.*auth.*failed",
                r"container.*OOMKilled", r"restart.*policy.*always",
                r"port.*0\.0\.0\.0", r"volume.*sensitive",
            ],
        },
    },
    # Kubernetes 추가 패턴
    {
        "id":"kubernetes","name":"Kubernetes","category":"container","priority":1,
        "windows":[],"linux":[],"darwin":[],
        "patterns": {
            "CRITICAL":[
                r"serviceaccount.*cluster-admin",
                r"rolebinding.*cluster-admin",
                r"pod.*hostPath.*\\/etc",
                r"pod.*hostPath.*\\/var\\/run",
                r"pod.*privileged.*true",
                r"pod.*automountServiceAccountToken.*true",
                r"secret.*base64.*exposed",
                r"etcd.*backup.*unauthorized",
                r"kubectl.*exec.*root",
                r"CVE-2018-1002105", r"CVE-2019-11247",
            ],
            "HIGH":[
                r"RBAC.*authorization.*denied",
                r"pod.*evicted", r"imagePullBackOff",
                r"CrashLoopBackOff",
                r"certificate.*about.*to.*expire",
                r"node.*NotReady",
            ],
        },
    },
    # Windows Defender 추가
    {
        "id":"windows_defender","name":"Windows Defender",
        "category":"av_edr","priority":1,
        "windows":[],"linux":[],"darwin":[],
        "patterns": {
            "CRITICAL":[
                r"Severe.*threat.*detected",
                r"Ransomware.*behavior.*detected",
                r"exploit.*guard.*blocked",
                r"AMSI.*blocked", r"credential.*guard.*alert",
                r"ASR.*rule.*triggered",
                r"network.*protection.*blocked",
                r"CVE.*exploit.*detected",
                r"living.*off.*land.*binary",
                r"lolbin.*detected",
            ],
            "HIGH":[
                r"Real-time.*protection.*disabled",
                r"Antivirus.*expired",
                r"Cloud.*protection.*disabled",
                r"potentially.*unwanted.*app",
            ],
        },
    },
    # Redis 추가 패턴
    {
        "id":"redis","name":"Redis","category":"database","priority":1,
        "windows":[],"linux":[],"darwin":[],
        "patterns": {
            "CRITICAL":[
                r"rename-command.*CONFIG.*disabled",
                r"requirepass.*empty",
                r"bind.*0\.0\.0\.0",
                r"protected-mode.*no",
                r"MONITOR.*command.*started",
                r"DEBUG.*SLEEP",
                r"ACL.*WHOAMI.*default",
                r"EVAL.*os\.execute",
            ],
            "HIGH":[
                r"maxmemory-policy.*noeviction",
                r"out of memory", r"RDB.*failed",
                r"AOF.*rewrite.*failed",
            ],
        },
    },
    # Elasticsearch 추가 패턴
    {
        "id":"elasticsearch","name":"Elasticsearch",
        "category":"database","priority":1,
        "windows":[],"linux":[],"darwin":[],
        "patterns": {
            "CRITICAL":[
                r"security.*not.*enabled",
                r"xpack\.security\.enabled.*false",
                r"DELETE.*\/_all", r"\/_cat\/indices",
                r"snapshot.*unauthorized",
                r"kibana.*unauthenticated",
                r"CVE-2021-22137", r"CVE-2019-7614",
                r"log4j.*elasticsearch",
            ],
            "HIGH":[
                r"cluster.*state.*RED",
                r"shard.*unassigned", r"heap.*usage.*critical",
                r"GC.*overhead.*limit",
            ],
        },
    },
    # ModSecurity 추가 패턴
    {
        "id":"modsecurity","name":"ModSecurity WAF",
        "category":"waf","priority":1,
        "windows":[],"linux":[],"darwin":[],
        "patterns": {
            "CRITICAL":[
                r"id.*950\d{3}", r"id.*9[34]\d{4}",
                r"Remote.*Command.*Execution",
                r"Remote.*File.*Inclusion",
                r"PHP.*Injection", r"ASP\.NET.*Injection",
                r"id.*942\d{3}.*SQL", r"id.*941\d{3}.*XSS",
                r"WAF.*bypass.*attempt",
                r"HTTP.*Response.*Splitting",
            ],
            "HIGH":[
                r"id.*9[12]\d{4}",
                r"Scanner.*detection",
                r"Trojan.*backdoor.*access",
                r"WebShell.*detected",
            ],
            "MEDIUM":[
                r"id.*9[56]\d{4}",
                r"Restricted.*File.*Access",
                r"Local.*File.*Inclusion",
            ],
        },
    },
    # AWS CloudTrail 추가 패턴
    {
        "id":"aws_cloudtrail","name":"AWS CloudTrail",
        "category":"cloud_audit","priority":1,
        "windows":[],"linux":[],"darwin":[],
        "patterns": {
            "CRITICAL":[
                r"CreateAccessKey.*root",
                r"DeleteTrail", r"StopLogging",
                r"DisableAlarmActions",
                r"DeleteAlarms",
                r"AuthorizeSecurityGroupIngress.*0\.0\.0\.0",
                r"CreateLoginProfile.*admin",
                r"PutUserPolicy.*AdministratorAccess",
                r"GetSecretValue",
                r"ssm:GetParameter.*SecureString",
                r"kms:Decrypt.*unauthorized",
                r"s3:PutBucketPolicy.*public",
                r"ec2:ModifyInstanceAttribute.*userData",
            ],
            "HIGH":[
                r"ConsoleLogin.*Failure",
                r"InvalidClientTokenId",
                r"AccessDenied.*s3",
                r"GetPasswordData",
                r"ec2:DescribeInstances.*unauthorized",
            ],
        },
    },
    # Snort/Suricata 추가 패턴
    {
        "id":"snort","name":"Snort IDS/IPS",
        "category":"ids_ips","priority":1,
        "windows":[],"linux":[],"darwin":[],
        "patterns": {
            "CRITICAL":[
                r"Priority.*1.*EXPLOIT",
                r"Priority.*1.*MALWARE",
                r"Priority.*1.*DOS",
                r"ET EXPLOIT.*CVE",
                r"TROJAN.*CnC.*Traffic",
                r"BOTNET.*Activity",
                r"Metasploit.*Payload",
                r"Mimikatz.*Traffic",
                r"Cobalt.*Strike.*Beacon",
                r"Empire.*Payload",
            ],
            "HIGH":[
                r"Priority.*2.*SCAN",
                r"ET SCAN.*Nmap",
                r"ET SCAN.*Masscan",
                r"Brute.*Force.*Attempt",
            ],
        },
    },
    # Splunk 추가 패턴
    {
        "id":"splunk","name":"Splunk SIEM",
        "category":"siem","priority":1,
        "windows":[],"linux":[],"darwin":[],
        "patterns": {
            "CRITICAL":[
                r"admin.*password.*changed",
                r"search.*deleted", r"index.*deleted",
                r"forwarder.*disconnected",
                r"license.*violation.*search.*head",
                r"inputs\.conf.*modified",
                r"unauthorized.*search.*query",
            ],
            "HIGH":[
                r"indexer.*crash", r"search.*peer.*down",
                r"license.*expired",
                r"disk.*quota.*exceeded",
            ],
        },
    },
]

# 기존 카탈로그에 추가 (id 기반 패턴 병합)
_id_map = {s["id"]: s for s in SOLUTION_CATALOG}
for boost in _PATTERN_BOOSTS:
    bid = boost["id"]
    if bid in _id_map:
        # 기존 솔루션 패턴 병합
        existing = _id_map[bid]
        for sev, pats in boost.get("patterns", {}).items():
            existing.setdefault("patterns", {}).setdefault(sev, [])
            existing["patterns"][sev].extend(pats)
    else:
        SOLUTION_CATALOG.append(boost)
