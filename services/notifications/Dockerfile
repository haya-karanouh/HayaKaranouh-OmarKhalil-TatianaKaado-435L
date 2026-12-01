FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt .
COPY sprint2_haya/runtime.txt sprint2_haya/runtime.txt
RUN pip install --no-cache-dir -r sprint2_haya/runtime.txt
COPY common common
COPY services/__init__.py services/__init__.py
COPY services/notifications services/notifications
RUN useradd --uid 10001 --create-home appuser \
    && mkdir -p /app/database /data \
    && chown appuser /app/database /data
USER appuser
EXPOSE 5008
CMD ["waitress-serve", "--listen=0.0.0.0:5008", "services.notifications.app:app"]
