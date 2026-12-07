FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends tor curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .

ENV PORT=8080
EXPOSE 8080

# app.py starts tor itself (via `tor --SocksPort ...`) before binding Flask,
# so gunicorn with a single sync worker and --preload runs start_tor() once
# at boot rather than per-worker.
CMD ["python", "app.py"]
