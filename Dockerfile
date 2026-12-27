# --- stage 1: build the React frontend into /app/static
FROM node:22-slim AS frontend
WORKDIR /fe
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# --- stage 2: small Python runtime
FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt requirements-queue.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-queue.txt
COPY app ./app
COPY scanner ./scanner
COPY wsgi.py ./
COPY --from=frontend /app/static ./app/static
RUN useradd --system --uid 10001 vulnscan && mkdir /data && chown vulnscan /data
USER vulnscan
ENV VULNSCAN_DB=/data/vulnscan.db
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/health')"
# ONE process with threads: the in-memory rate limiter is per process (see docs/THREAT_MODEL.md)
CMD ["gunicorn", "--workers", "1", "--threads", "8", "--bind", "0.0.0.0:8000", "wsgi:app"]
