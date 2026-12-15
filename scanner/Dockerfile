# Scanner worker: NO database access, NO application secrets. It only knows the broker URL.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends nmap && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY cg_scanner ./cg_scanner
# Unprivileged: Nmap runs in TCP-connect mode (-sT), which needs no raw sockets or capabilities.
RUN useradd --create-home --uid 10002 scanner
USER scanner
CMD ["celery", "-A", "cg_scanner.app", "worker", "-Q", "scanner", "--concurrency=2", "--loglevel=INFO"]
