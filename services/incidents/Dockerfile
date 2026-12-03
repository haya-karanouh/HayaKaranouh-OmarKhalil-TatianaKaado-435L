FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt .
COPY deployment/requirements-omar-runtime.txt deployment/requirements-omar-runtime.txt
RUN pip install --no-cache-dir -r deployment/requirements-omar-runtime.txt
COPY common common
COPY services/__init__.py services/__init__.py
COPY services/incidents services/incidents
RUN useradd --uid 10001 --create-home appuser && mkdir -p /app/database /data && chown appuser /app/database /data
USER appuser
EXPOSE 5003
CMD ["waitress-serve", "--listen=0.0.0.0:5003", "services.incidents.app:app"]
