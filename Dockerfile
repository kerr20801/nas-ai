FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

ENV NAS_AI_CONFIG=/config/config.yaml

# 非 root 執行（2026-12-16 加固）：固定 uid 10001；可寫目錄只有這三個 volume
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin nasai \
    && mkdir -p /data /mnt/incoming /mnt/quarantine \
    && chown nasai:nasai /data /mnt/incoming /mnt/quarantine
USER nasai

EXPOSE 8900

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8900"]
