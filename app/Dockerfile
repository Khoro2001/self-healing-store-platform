# shop-api: small, non-root, read-only image
FROM python:3.12-slim AS base
LABEL org.opencontainers.image.source="https://github.com/Khoro2001/self-healing-store-platform"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
# apply the latest Debian security patches on every build
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-compile -r requirements.txt \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin shop
COPY main.py security.py ./
USER 10001
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
