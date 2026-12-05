FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/Khoro2001/self-healing-store-platform"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
# apply the latest Debian security patches on every build
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-compile -r requirements.txt \
 && useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin remediator
COPY autopilot.py .
USER 10002
EXPOSE 8080
CMD ["uvicorn", "autopilot:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
