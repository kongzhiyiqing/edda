# Python base + deps; stages: api / web / full

FROM python:3.11-slim as base

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /app/data/logs /app/data/pcap

ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1
# skip .pyc, faster reload when bind-mounting code
ENV PYTHONDONTWRITEBYTECODE=1

FROM base as api

EXPOSE 8000

CMD ["uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000"]

FROM base as web

EXPOSE 8501

CMD ["streamlit", "run", "src/web/dashboard.py", "--server.port=8501", "--server.address=0.0.0.0"]

FROM base as full

EXPOSE 8000 8501

CMD ["uvicorn", "src.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
