FROM node:22-alpine AS frontend
WORKDIR /build
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 KITPRO_DATA_DIR=/data
WORKDIR /app
RUN groupadd --system kitpro && useradd --system --gid kitpro --home-dir /data kitpro && mkdir /data && chown kitpro:kitpro /data
COPY backend/requirements.txt backend/requirements.lock ./backend/
RUN pip install --no-cache-dir -r backend/requirements.lock
COPY backend/ ./backend/
COPY engine/ ./engine/
COPY registry/ ./registry/
COPY scripts/ ./scripts/
COPY --from=frontend /build/dist ./frontend/dist
USER kitpro
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3)" || exit 1
CMD ["uvicorn","backend.main:app","--host","0.0.0.0","--port","8000","--workers","1"]
