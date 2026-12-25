#!/usr/bin/env bash
# Sentry installer for a fresh Debian 12 VM. Run as root from the sentry folder.
# It installs Docker from Docker's official repo, starts Greenbone Community
# Edition from Greenbone's official compose file, then builds Sentry.
# It does NOT start any scan.
set -euo pipefail
cd "$(dirname "$0")"
HERE="$(pwd)"

echo "== Docker =="
if ! command -v docker >/dev/null; then
  apt-get update
  apt-get install -y ca-certificates curl gnupg openssl
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
fi

echo "== Secrets =="
if [ ! -f .env ]; then
  cp .env.example .env
  sed -i "s/^SENTRY_PASSWORD=.*/SENTRY_PASSWORD=$(openssl rand -base64 18 | tr -d '/+=')/" .env
  sed -i "s/^GVM_PASSWORD=.*/GVM_PASSWORD=$(openssl rand -base64 18 | tr -d '/+=')/" .env
  sed -i "s/^SESSION_SECRET=.*/SESSION_SECRET=$(openssl rand -hex 32)/" .env
  chmod 600 .env
fi
# shellcheck disable=SC1091
set -a; . ./.env; set +a

echo "== Greenbone Community Edition =="
GB=/opt/greenbone
mkdir -p "$GB"
curl -fsSL https://greenbone.github.io/docs/latest/_static/compose.yaml -o "$GB/compose.yaml"
docker compose -f "$GB/compose.yaml" -p greenbone-community-edition pull
docker compose -f "$GB/compose.yaml" -p greenbone-community-edition up -d
echo "Waiting for gvmd (first start loads the feeds and can take 30+ minutes)..."
for i in $(seq 1 120); do
  if docker compose -f "$GB/compose.yaml" -p greenbone-community-edition exec -T -u gvmd gvmd gvmd --get-users >/dev/null 2>&1; then break; fi
  sleep 30
done
docker compose -f "$GB/compose.yaml" -p greenbone-community-edition exec -T -u gvmd gvmd \
  gvmd --user=admin --new-password="$GVM_PASSWORD"

echo "== Sentry =="
mkdir -p data
[ -f data/config.yaml ] || cp config.example.yaml data/config.yaml
docker compose up -d --build

cat <<MSG

Sentry is up at http://$(hostname -I | awk '{print $1}'):8088
  user: ${SENTRY_USER}   password: in $HERE/.env
Config: $HERE/data/config.yaml  (check targets and the never-scan list)
No scan has run. The first scheduled discovery runs at 1 AM, or press Run now.
MSG
