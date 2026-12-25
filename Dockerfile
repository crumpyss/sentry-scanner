FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap curl unzip ca-certificates tzdata \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b libharfbuzz-subset0 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# Nuclei from ProjectDiscovery's official GitHub release
RUN set -e; \
    url=$(curl -fsSL https://api.github.com/repos/projectdiscovery/nuclei/releases/latest \
          | grep -o 'https://[^"]*_linux_amd64\.zip' | head -1); \
    curl -fsSL "$url" -o /tmp/nuclei.zip; unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin; \
    rm /tmp/nuclei.zip; nuclei -version

WORKDIR /opt/sentry
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app

ENV SENTRY_DATA=/opt/sentry/data \
    HOME=/opt/sentry/data/home \
    TZ=UTC
EXPOSE 8088
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8088"]
