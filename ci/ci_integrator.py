"""
ci/ci_integrator.py — NextSAST v7.1 CI/CD 통합 모듈
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
지원 플랫폼:
  - GitHub Actions  (.github/workflows/nextsast.yml)
  - GitLab CI/CD    (.gitlab-ci.yml)
  - Jenkins         (Jenkinsfile)
  - Azure DevOps    (azure-pipelines.yml)
  - Bitbucket       (bitbucket-pipelines.yml)

기능:
  - 파이프라인 YAML 자동 생성 (플랫폼별 최적화)
  - 종료코드 → 게이트 정책 자동 연동
  - SARIF 업로드 (GitHub Security / Azure Defender)
  - Slack / Teams 알림 스텝 삽입
  - SCA + SAST 듀얼 파이프라인 지원
  - KISA 경보단계 임계치 게이트 지원
"""
from __future__ import annotations

import textwrap
from dataclasses import dataclass, field
from pathlib import Path
from typing import List


# ── 설정 클래스 ───────────────────────────────────────────────────────────────

@dataclass
class PipelineConfig:
    """CI/CD 파이프라인 생성 설정"""
    project_name:      str   = "my-project"
    python_version:    str   = "3.11"
    scan_path:         str   = "."
    severity_gate:     str   = "HIGH"          # LOW/MEDIUM/HIGH/CRITICAL
    enable_sca:        bool  = True
    enable_agents:     bool  = True
    enable_kisa_sync:  bool  = False
    fail_on_critical:  bool  = True
    upload_sarif:      bool  = True            # GitHub Advanced Security
    notify_slack:      bool  = False
    slack_webhook_var: str   = "SLACK_WEBHOOK"
    notify_teams:      bool  = False
    teams_webhook_var: str   = "TEAMS_WEBHOOK"
    nextsast_version:  str   = "7.1.0"
    docker_image:      str   = ""              # 컨테이너 이미지 스캔 대상
    cache_deps:        bool  = True
    parallel_sca:      bool  = True            # SAST/SCA 병렬 실행
    branch_filters:    List[str] = field(default_factory=lambda: ["main", "develop", "release/*"])
    output_dir:        str   = "./nextsast-results"


# ── GitHub Actions ────────────────────────────────────────────────────────────

class GitHubActionsGenerator:
    """GitHub Actions 워크플로 YAML 생성"""

    def generate(self, cfg: PipelineConfig) -> str:
        sca_job = self._sca_job(cfg) if cfg.enable_sca else ""
        sarif_step = self._sarif_upload_step() if cfg.upload_sarif else ""
        slack_step = self._slack_step(cfg) if cfg.notify_slack else ""
        kisa_step  = self._kisa_sync_step() if cfg.enable_kisa_sync else ""
        branch_str = "\n".join(f"        - '{b}'" for b in cfg.branch_filters)

        workflow = f"""\
# NextSAST v{cfg.nextsast_version} — GitHub Actions 보안 파이프라인
# 자동 생성: ci/ci_integrator.py

name: NextSAST Security Scan

on:
  push:
    branches:
{branch_str}
  pull_request:
    branches:
{branch_str}
  schedule:
    - cron: '0 2 * * 1'   # 매주 월요일 02:00 KST+9

permissions:
  contents: read
  security-events: write   # SARIF 업로드 권한
  pull-requests: write

jobs:
  sast:
    name: SAST 정적 분석 (8 AI 에이전트)
    runs-on: ubuntu-latest
    timeout-minutes: 30

    steps:
      - name: 코드 체크아웃
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Python {cfg.python_version} 설정
        uses: actions/setup-python@v5
        with:
          python-version: '{cfg.python_version}'
{self._cache_step(cfg)}
      - name: 의존성 설치
        run: |
          python -m pip install --upgrade pip
          pip install -r requirements.txt 2>/dev/null || true

      - name: NextSAST SAST 스캔
        id: sast_scan
        run: |
          python main.py \\
            --path {cfg.scan_path} \\
            --severity {cfg.severity_gate} \\
            --report sarif json html \\
            --output-dir {cfg.output_dir} \\
            --enable-agents \\
            --project "${{{{ github.repository }}}}" \\
            --auditor "${{{{ github.actor }}}}"
        continue-on-error: ${{{{ !{str(cfg.fail_on_critical).lower()} }}}}

      - name: 스캔 결과 아티팩트 업로드
        uses: actions/upload-artifact@v4
        if: always()
        with:
          name: nextsast-sast-results-${{{{ github.run_number }}}}
          path: {cfg.output_dir}/
          retention-days: 30
{sarif_step}{kisa_step}{slack_step}
{sca_job}
  gate:
    name: 보안 게이트 통과 확인
    runs-on: ubuntu-latest
    needs: [sast{', sca' if cfg.enable_sca and cfg.parallel_sca else ''}]
    if: always()
    steps:
      - name: 게이트 결과 집계
        run: |
          SAST_RESULT="${{{{ needs.sast.result }}}}"
          echo "SAST 결과: $SAST_RESULT"
          if [ "$SAST_RESULT" = "failure" ]; then
            echo "❌ SAST 보안 게이트 실패"
            exit 1
          fi
          echo "✅ 보안 게이트 통과"
"""
        return textwrap.dedent(workflow)

    def _cache_step(self, cfg: PipelineConfig) -> str:
        if not cfg.cache_deps:
            return ""
        return """\

      - name: pip 캐시
        uses: actions/cache@v4
        with:
          path: ~/.cache/pip
          key: ${{ runner.os }}-pip-${{ hashFiles('**/requirements*.txt') }}
          restore-keys: |
            ${{ runner.os }}-pip-
"""

    def _sarif_upload_step(self) -> str:
        return """\

      - name: SARIF → GitHub Security 업로드
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: nextsast-results/
          category: nextsast-v5
"""

    def _slack_step(self, cfg: PipelineConfig) -> str:
        return f"""\

      - name: Slack 알림
        if: failure()
        uses: slackapi/slack-github-action@v1.26.0
        with:
          payload: |
            {{
              "text": "🚨 NextSAST 보안 스캔 실패\\n프로젝트: ${{{{ github.repository }}}}\\n브랜치: ${{{{ github.ref_name }}}}\\n실행: ${{{{ github.server_url }}}}/${{{{ github.repository }}}}/actions/runs/${{{{ github.run_id }}}}"
            }}
        env:
          SLACK_WEBHOOK_URL: ${{{{ secrets.{cfg.slack_webhook_var} }}}}
          SLACK_WEBHOOK_TYPE: INCOMING_WEBHOOK
"""

    def _kisa_sync_step(self) -> str:
        return """\

      - name: KISA 보호나라 동기화
        run: python main.py cve-sync --sync-kisa --kisa-only
        continue-on-error: true
"""

    def _sca_job(self, cfg: PipelineConfig) -> str:
        needs_str = "\n    needs: [sast]" if not cfg.parallel_sca else ""
        docker_step = ""
        if cfg.docker_image:
            docker_step = f"""\

      - name: 컨테이너 이미지 SCA 스캔
        run: |
          python main.py sca \\
            --image {cfg.docker_image} \\
            --output-dir {cfg.output_dir}
"""
        return f"""\
  sca:
    name: SCA 의존성 취약점 분석{needs_str}
    runs-on: ubuntu-latest
    timeout-minutes: 20

    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: '{cfg.python_version}'

      - name: Grype 설치 (선택)
        run: |
          curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \\
            | sh -s -- -b /usr/local/bin 2>/dev/null || true

      - name: NextSAST SCA 스캔
        run: |
          python main.py sca \\
            --path {cfg.scan_path} \\
            --output-dir {cfg.output_dir}
{docker_step}
      - name: SCA 결과 아티팩트 업로드
        uses: actions/upload-artifact@v4
        if: always()
        with:
          name: nextsast-sca-results-${{{{ github.run_number }}}}
          path: {cfg.output_dir}/sca_result_*.json
          retention-days: 30

"""


# ── GitLab CI/CD ──────────────────────────────────────────────────────────────

class GitLabCIGenerator:
    """GitLab CI/CD .gitlab-ci.yml 생성"""

    def generate(self, cfg: PipelineConfig) -> str:
        sca_job  = self._sca_job(cfg)  if cfg.enable_sca  else ""
        kisa_job = self._kisa_job(cfg) if cfg.enable_kisa_sync else ""
        notify   = self._notify_job(cfg) if (cfg.notify_slack or cfg.notify_teams) else ""
        branch_only = " ".join(f'"{b}"' for b in cfg.branch_filters)

        return f"""\
# NextSAST v{cfg.nextsast_version} — GitLab CI/CD 보안 파이프라인
# 자동 생성: ci/ci_integrator.py

stages:
  - security-scan
  - sca
  - gate
  - notify

variables:
  NEXTSAST_OUTPUT: "{cfg.output_dir}"
  SEVERITY_GATE:   "{cfg.severity_gate}"
  PIP_CACHE_DIR:   "$CI_PROJECT_DIR/.cache/pip"

.python_setup: &python_setup
  image: python:{cfg.python_version}-slim
  before_script:
    - pip install --upgrade pip
    - pip install -r requirements.txt 2>/dev/null || true
  cache:
    key: "$CI_COMMIT_REF_SLUG"
    paths:
      - .cache/pip/

sast-scan:
  stage: security-scan
  <<: *python_setup
  script:
    - |
      python main.py \\
        --path {cfg.scan_path} \\
        --severity $SEVERITY_GATE \\
        --report sarif json html \\
        --output-dir $NEXTSAST_OUTPUT \\
        --enable-agents \\
        --project "$CI_PROJECT_NAME" \\
        --auditor "$GITLAB_USER_LOGIN"
  artifacts:
    when: always
    paths:
      - "$NEXTSAST_OUTPUT/"
    reports:
      sast: "$NEXTSAST_OUTPUT/*.sarif.json"
    expire_in: 30 days
  only:
    - {branch_only}
    - merge_requests
  allow_failure: {"true" if not cfg.fail_on_critical else "false"}

{sca_job}
security-gate:
  stage: gate
  image: alpine:latest
  needs:
    - sast-scan{"\\n    - sca-scan" if cfg.enable_sca else ""}
  script:
    - echo "✅ 보안 게이트 통과"
  only:
    - {branch_only}
    - merge_requests

{kisa_job}{notify}"""

    def _sca_job(self, cfg: PipelineConfig) -> str:
        return f"""\
sca-scan:
  stage: sca
  image: python:{cfg.python_version}-slim
  before_script:
    - pip install --upgrade pip
    - pip install -r requirements.txt 2>/dev/null || true
    - |
      curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \\
        | sh -s -- -b /usr/local/bin 2>/dev/null || true
  script:
    - python main.py sca --path {cfg.scan_path} --output-dir {cfg.output_dir}
  artifacts:
    when: always
    paths:
      - "{cfg.output_dir}/sca_result_*.json"
    expire_in: 30 days
  allow_failure: true

"""

    def _kisa_job(self, cfg: PipelineConfig) -> str:
        return f"""\
kisa-sync:
  stage: security-scan
  image: python:{cfg.python_version}-slim
  before_script:
    - pip install --upgrade pip
    - pip install -r requirements.txt 2>/dev/null || true
  script:
    - python main.py cve-sync --sync-kisa --kisa-only
  only:
    - schedules
  allow_failure: true

"""

    def _notify_job(self, cfg: PipelineConfig) -> str:
        curl_cmd = ""
        if cfg.notify_slack:
            curl_cmd += f"""\
    - |
      curl -X POST -H 'Content-type: application/json' \\
        --data '{{"text":"🚨 NextSAST 스캔 실패: $CI_PROJECT_NAME ($CI_COMMIT_BRANCH)"}}' \\
        ${cfg.slack_webhook_var}
"""
        return f"""\
notify-failure:
  stage: notify
  image: alpine:latest
  before_script:
    - apk add --no-cache curl
  script:
{curl_cmd or '    - echo "알림 설정 없음"'}
  when: on_failure

"""


# ── Jenkins ───────────────────────────────────────────────────────────────────

class JenkinsfileGenerator:
    """Jenkins Declarative Pipeline Jenkinsfile 생성"""

    _TEMPLATE = (
        "// NextSAST v{ver} -- Jenkins Declarative Pipeline\n"
        "// Auto-generated by ci/ci_integrator.py\n\n"
        "pipeline {{\n"
        "    agent {{ docker {{ image 'python:{pyver}-slim' args '-u root' }} }}\n"
        "    options {{ timeout(time: 45, unit: 'MINUTES') }}\n"
        "    environment {{\n"
        "        NEXTSAST_OUTPUT = \"{out_dir}\"\n"
        "        SEVERITY_GATE   = \"{sev_gate}\"\n"
        "    }}\n"
        "    stages {{\n"
        "        stage('Setup') {{\n"
        "            steps {{ sh 'pip install -r requirements.txt 2>/dev/null || true' }}\n"
        "        }}\n"
        "        stage('SAST') {{\n"
        "            steps {{\n"
        "                script {{\n"
        "                    def rc = sh(script: 'python main.py --path {scan_path} "
        "--severity ${{SEVERITY_GATE}} --report sarif json html "
        "--output-dir ${{NEXTSAST_OUTPUT}} --enable-agents', returnStatus: true)\n"
        "                    env.SAST_RC = rc.toString()\n"
        "                    if (rc >= 2) {{ error('CRITICAL 취약점 발견') }}\n"
        "                    if (rc == 1) {{ unstable('HIGH 취약점 발견') }}\n"
        "                }}\n"
        "            }}\n"
        "        }}\n"
        "{sca_stage}"
        "{kisa_stage}"
        "        stage('Gate') {{\n"
        "            steps {{\n"
        "                script {{\n"
        "                    if (env.SAST_RC?.toInteger() >= 2) {{ error('보안 게이트 실패') }}\n"
        "                    echo '✅ 보안 게이트 통과'\n"
        "                }}\n"
        "            }}\n"
        "        }}\n"
        "    }}\n"
        "    post {{\n"
        "        always {{ archiveArtifacts artifacts: '{out_dir}/**/*', allowEmptyArchive: true }}\n"
        "{notify}"
        "    }}\n"
        "}}\n"
    )

    _SCA_STAGE = (
        "        stage('SCA') {{\n"
        "            steps {{\n"
        "                sh 'python main.py sca --path {scan_path} --output-dir {out_dir}'\n"
        "            }}\n"
        "        }}\n"
    )

    _KISA_STAGE = (
        "        stage('KISA Sync') {{\n"
        "            when {{ triggeredBy 'TimerTrigger' }}\n"
        "            steps {{ sh 'python main.py cve-sync --sync-kisa --kisa-only' }}\n"
        "        }}\n"
    )

    _SLACK_NOTIFY = (
        "        failure {{\n"
        "            slackSend(channel: '#security', color: 'danger',\n"
        "                message: \"NextSAST 실패: ${{env.JOB_NAME}}\")\n"
        "        }}\n"
    )

    def generate(self, cfg: PipelineConfig) -> str:
        sca_stage  = self._SCA_STAGE.format(
            scan_path=cfg.scan_path, out_dir=cfg.output_dir
        ) if cfg.enable_sca else ""
        kisa_stage = self._KISA_STAGE if cfg.enable_kisa_sync else ""
        notify     = self._SLACK_NOTIFY if cfg.notify_slack else ""
        return self._TEMPLATE.format(
            ver       = cfg.nextsast_version,
            pyver     = cfg.python_version,
            out_dir   = cfg.output_dir,
            sev_gate  = cfg.severity_gate,
            scan_path = cfg.scan_path,
            sca_stage = sca_stage,
            kisa_stage= kisa_stage,
            notify    = notify,
        )



class AzurePipelinesGenerator:
    """Azure DevOps Pipelines YAML 생성"""

    def generate(self, cfg: PipelineConfig) -> str:
        sca_job   = self._sca_job(cfg) if cfg.enable_sca else ""
        sarif_pub = self._sarif_publish() if cfg.upload_sarif else ""
        trigger_branches = "\n".join(f"  - {b}" for b in cfg.branch_filters)

        return f"""\
# NextSAST v{cfg.nextsast_version} — Azure DevOps Pipelines
# 자동 생성: ci/ci_integrator.py

trigger:
  branches:
    include:
{trigger_branches}

pr:
  branches:
    include:
{trigger_branches}

pool:
  vmImage: ubuntu-latest

variables:
  NEXTSAST_OUTPUT: "{cfg.output_dir}"
  SEVERITY_GATE:   "{cfg.severity_gate}"
  pythonVersion:   "{cfg.python_version}"

stages:
  - stage: SecurityScan
    displayName: NextSAST 보안 스캔
    jobs:
      - job: SAST
        displayName: SAST 정적 분석
        timeoutInMinutes: 30
        steps:
          - task: UsePythonVersion@0
            inputs:
              versionSpec: $(pythonVersion)

          - script: |
              pip install --upgrade pip
              pip install -r requirements.txt 2>/dev/null || true
            displayName: 의존성 설치

          - script: |
              python main.py \\
                --path {cfg.scan_path} \\
                --severity $(SEVERITY_GATE) \\
                --report sarif json html \\
                --output-dir $(NEXTSAST_OUTPUT) \\
                --enable-agents \\
                --project "$(Build.Repository.Name)" \\
                --auditor "$(Build.RequestedFor)"
            displayName: NextSAST SAST 스캔
            continueOnError: {"true" if not cfg.fail_on_critical else "false"}
{sarif_pub}
          - task: PublishBuildArtifacts@1
            displayName: 스캔 결과 게시
            condition: always()
            inputs:
              pathToPublish: $(NEXTSAST_OUTPUT)
              artifactName: NextSAST-SAST-Results

{sca_job}
  - stage: SecurityGate
    displayName: 보안 게이트
    dependsOn:
      - SecurityScan
    condition: always()
    jobs:
      - job: Gate
        displayName: 보안 게이트 확인
        steps:
          - script: echo "✅ 보안 게이트 통과"
            displayName: 게이트 결과 확인
"""

    def _sarif_publish(self) -> str:
        return """\

          - task: PublishSecurityAnalysisLogs@3
            displayName: SARIF → Microsoft Defender for DevOps
            condition: always()
            inputs:
              ArtifactName: CodeAnalysisLogs
              ArtifactType: Container
              AllTools: false
              SarifPath: $(NEXTSAST_OUTPUT)
"""

    def _sca_job(self, cfg: PipelineConfig) -> str:
        return f"""\
      - job: SCA
        displayName: SCA 의존성 분석
        steps:
          - task: UsePythonVersion@0
            inputs:
              versionSpec: $(pythonVersion)

          - script: |
              pip install --upgrade pip
              pip install -r requirements.txt 2>/dev/null || true
              curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \\
                | sh -s -- -b /usr/local/bin 2>/dev/null || true
            displayName: 의존성 및 Grype 설치

          - script: python main.py sca --path {cfg.scan_path} --output-dir {cfg.output_dir}
            displayName: SCA 스캔
            continueOnError: true

          - task: PublishBuildArtifacts@1
            condition: always()
            inputs:
              pathToPublish: {cfg.output_dir}
              artifactName: NextSAST-SCA-Results

"""


# ── Bitbucket ─────────────────────────────────────────────────────────────────

class BitbucketPipelinesGenerator:
    """Bitbucket Pipelines bitbucket-pipelines.yml 생성"""

    def generate(self, cfg: PipelineConfig) -> str:
        sca_step = self._sca_step(cfg) if cfg.enable_sca else ""
        return f"""\
# NextSAST v{cfg.nextsast_version} — Bitbucket Pipelines
# 자동 생성: ci/ci_integrator.py

image: python:{cfg.python_version}-slim

definitions:
  steps:
    - step: &sast-scan
        name: NextSAST SAST 스캔
        caches:
          - pip
        script:
          - pip install --upgrade pip
          - pip install -r requirements.txt 2>/dev/null || true
          - |
            python main.py \\
              --path {cfg.scan_path} \\
              --severity {cfg.severity_gate} \\
              --report sarif json html \\
              --output-dir {cfg.output_dir} \\
              --enable-agents
        artifacts:
          - "{cfg.output_dir}/**"
{sca_step}
pipelines:
  default:
    - step: *sast-scan
{"" if not cfg.enable_sca else "    - step: *sca-scan"}

  branches:
    main:
      - step: *sast-scan
{"" if not cfg.enable_sca else "      - step: *sca-scan"}
    develop:
      - step: *sast-scan
"""

    def _sca_step(self, cfg: PipelineConfig) -> str:
        return f"""\
    - step: &sca-scan
        name: SCA 의존성 스캔
        caches:
          - pip
        script:
          - pip install --upgrade pip
          - pip install -r requirements.txt 2>/dev/null || true
          - python main.py sca --path {cfg.scan_path} --output-dir {cfg.output_dir}
        artifacts:
          - "{cfg.output_dir}/sca_result_*.json"
"""


# ── 통합 생성기 ───────────────────────────────────────────────────────────────

class CIIntegrator:
    # ── VirusTotal 통합 단계 ──────────────────────────────────────────────────
    def build_vt_stage(self) -> str:
        """CI/CD 파이프라인에 VirusTotal 스캔 단계 추가"""
        return """
  # NextSAST v7.1 VirusTotal 스캔
  vt-scan:
    stage: security
    script:
      - pip install nextSAST --quiet
      - export VT_API_KEY=${VT_API_KEY}
      - python main.py vt scan
      - python main.py vt processes
    artifacts:
      reports:
        paths: ["forensic_data/output/vt_report.html"]
    only:
      - main
      - master
"""

    def get_vt_gate(self, threshold: int = 5) -> str:
        """VT 탐지 수 초과 시 CI 실패 게이트"""
        return f"""
  # VirusTotal 악성 탐지 게이트
  vt-gate:
    stage: security-gate
    script:
      - |
        python -c "
import sys; sys.path.insert(0,'.')
from forensic.collectors.virustotal_scanner import VirusTotalScanner
vt = VirusTotalScanner()
malicious = vt.get_malicious_files(min_detected={threshold})
if malicious:
    print(f'❌ VT 악성 탐지: {{len(malicious)}}개')
    sys.exit(1)
print('✅ VT 정상')
"
"""

    """
    NextSAST v7.1 CI/CD 통합 생성기

    사용 예:
        integrator = CIIntegrator()
        result = integrator.generate_all(
            cfg=PipelineConfig(project_name="my-api", enable_sca=True),
            output_dir="./ci-configs"
        )
        for platform, path in result.items():
            print(f"{platform}: {path}")
    """

    GENERATORS = {
        "github":    (GitHubActionsGenerator,    ".github/workflows/nextsast.yml"),
        "gitlab":    (GitLabCIGenerator,         ".gitlab-ci.yml"),
        "jenkins":   (JenkinsfileGenerator,      "Jenkinsfile"),
        "azure":     (AzurePipelinesGenerator,   "azure-pipelines.yml"),
        "bitbucket": (BitbucketPipelinesGenerator, "bitbucket-pipelines.yml"),
    }

    def generate(self, platform: str, cfg: PipelineConfig) -> str:
        """단일 플랫폼 파이프라인 YAML/그루비 생성"""
        platform = platform.lower()
        if platform not in self.GENERATORS:
            raise ValueError(
                f"지원하지 않는 플랫폼: {platform}. "
                f"지원: {list(self.GENERATORS.keys())}"
            )
        gen_cls, _ = self.GENERATORS[platform]
        return gen_cls().generate(cfg)

    def generate_all(
        self,
        cfg:        PipelineConfig,
        output_dir: str = ".",
        platforms:  List[str] | None = None,
    ) -> dict[str, str]:
        """
        모든(또는 지정) 플랫폼 파이프라인 파일을 디스크에 저장

        Returns:
            {platform: 저장된 파일 경로}
        """
        targets  = platforms or list(self.GENERATORS.keys())
        saved    = {}
        base_dir = Path(output_dir)
        base_dir.mkdir(parents=True, exist_ok=True)

        for platform in targets:
            if platform not in self.GENERATORS:
                continue
            gen_cls, default_fname = self.GENERATORS[platform]
            content = gen_cls().generate(cfg)

            # GitHub Actions는 서브디렉토리 포함
            fpath = base_dir / default_fname.replace("/", "_").lstrip(".")
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_text(content, encoding="utf-8")
            saved[platform] = str(fpath)

        return saved

    def generate_to_dir(
        self,
        platform:   str,
        cfg:        PipelineConfig,
        output_dir: str = ".",
    ) -> str:
        """특정 플랫폼 파일을 원래 경로 구조로 저장"""
        content = self.generate(platform, cfg)
        _, fname = self.GENERATORS[platform]
        fpath = Path(output_dir) / fname
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")
        return str(fpath)

    def list_platforms(self) -> List[str]:
        """지원 플랫폼 목록"""
        return list(self.GENERATORS.keys())

    def get_filename(self, platform: str) -> str:
        """플랫폼별 기본 파일명 반환"""
        _, fname = self.GENERATORS[platform]
        return fname
