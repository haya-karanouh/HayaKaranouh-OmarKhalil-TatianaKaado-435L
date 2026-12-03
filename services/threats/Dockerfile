FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt 'gunicorn>=23,<28' && useradd --uid 10001 --create-home app && mkdir /data && chown app:app /data
COPY common ./common
COPY database ./database
COPY services/__init__.py ./services/__init__.py
COPY services/threats ./services/threats
USER app
EXPOSE 5004
CMD ["gunicorn", "--bind", "0.0.0.0:5004", "--workers", "1", "--threads", "4", "--access-logfile", "-", "--error-logfile", "-", "services.threats.app:app"]
