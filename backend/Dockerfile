# NETRA backend + built frontend.
FROM node:20-slim AS web
WORKDIR /web
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM mcr.microsoft.com/playwright/python:v1.49.0-noble
WORKDIR /app
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt playwright==1.49.0
COPY backend/ ./
COPY --from=web /web/dist /frontend/dist
RUN mkdir -p /data/evidence && chown -R pwuser:pwuser /data /app
USER pwuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/docs')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
