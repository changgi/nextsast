# NextSAST v7.1 — 멀티스테이지 Dockerfile
# 크로스플랫폼: linux/amd64, linux/arm64

# ── 빌드 스테이지 ──────────────────────────────────────────────────────────────
FROM python:3.11-slim as builder

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# 빌드 의존성
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc g++ curl && rm -rf /var/lib/apt/lists/*

COPY requirements.txt requirements-core.txt ./
RUN pip install --prefix=/install -r requirements-core.txt -q

# ── 프로덕션 스테이지 ───────────────────────────────────────────────────────────
FROM python:3.11-slim as production

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NEXTSAST_ENV=production

# 런타임 의존성
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl && rm -rf /var/lib/apt/lists/*

COPY --from=builder /install /usr/local

# 소스 코드
COPY . .

# 디렉토리 생성
RUN mkdir -p forensic_data output logs

# 헬스체크
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD curl -f http://localhost:8080/health || exit 1

EXPOSE 8080

CMD ["python", "-m", "uvicorn", "api.api_server:app", \
     "--host", "0.0.0.0", "--port", "8080", \
     "--workers", "1", "--log-level", "info"]
