FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY wsgi.py .
RUN useradd -r -u 10001 portal && mkdir -p /data && chown portal /data
USER portal
EXPOSE 8100
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8100/healthz',timeout=3).status==200 else 1)"
CMD ["gunicorn", "-b", "0.0.0.0:8100", "-w", "2", "--preload", "--access-logfile", "-", "wsgi:app"]
