#!/bin/bash
# Build the three-machine lab and run intake, score, and pack.
# Safe to re-run. Removes viveka-web, viveka-fts, and viveka-cl1 first.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UBUNTU="public.ecr.aws/docker/library/ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
HTTPD="public.ecr.aws/docker/library/httpd@sha256:dcba0d12e2362fb0c50ec524ae8aa1cca4a4ba7216617a57e7bbca20767e79cc"
CVE="CVE-2021-41773"
OUT="${ROOT}/lab/results"
FEED="${OUT}/feed"
mkdir -p "${FEED}"

sudo docker network inspect viveka >/dev/null 2>&1 \
  || sudo docker network create --subnet 192.0.2.0/24 viveka
# Legacy iptables drops forwarded frames on a custom bridge. Allow the lab bridge.
BR="$(sudo docker network inspect viveka -f '{{.Id}}' | cut -c1-12)"
sudo iptables-legacy -C FORWARD -i "br-${BR}" -o "br-${BR}" -j ACCEPT 2>/dev/null \
  || sudo iptables-legacy -I FORWARD -i "br-${BR}" -o "br-${BR}" -j ACCEPT

for name in viveka-dc viveka-web viveka-fts viveka-cl1; do
  sudo docker rm -f "${name}" >/dev/null 2>&1 || true
done

# VIVEKA-WEB is the pinned Apache image, not the host's packages. It listens
# on 127.0.0.1 only. No host port is published.
sudo docker run -d --name viveka-web --hostname VIVEKA-WEB \
  --network viveka --ip 192.0.2.40 \
  --entrypoint sh "${HTTPD}" \
  -c "sed -i -e 's/^Listen 80\$/Listen 127.0.0.1:8080/' -e 's/^#ServerName .*/ServerName VIVEKA-WEB/' /usr/local/apache2/conf/httpd.conf && exec httpd-foreground"

# The lab subnet has no route to the public feeds. FTS and CL1 need Python
# from the host, mounted read-only. WEB does not use that mount.
HOST_MOUNTS=(-v /usr:/usr:ro -v /lib:/lib:ro -v /lib64:/lib64:ro)
sudo docker run -d --name viveka-fts --hostname VIVEKA-FTS \
  --network viveka --ip 192.0.2.20 "${HOST_MOUNTS[@]}" "${UBUNTU}" sleep infinity
sudo docker run -d --name viveka-cl1 --hostname VIVEKA-CL1 \
  --network viveka --ip 192.0.2.30 "${HOST_MOUNTS[@]}" \
  -v "${ROOT}:/opt/rapid-response-kit:ro" "${UBUNTU}" sleep infinity

sudo docker exec viveka-cl1 useradd -m -s /bin/bash viveka
sudo docker exec viveka-cl1 useradd -m viveka.admin
sudo docker exec viveka-cl1 useradd -m svc-viveka-backup

# The host downloads the three public documents. Containers cannot.
PYTHONPATH="${ROOT}/src" python3 - "${FEED}" "${CVE}" << 'PY'
import json
import sys
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from rapid_response_kit.sources import KEV_CATALOG_URL, epss_cve_url, nvd_cve_url

feed = Path(sys.argv[1])
cve = sys.argv[2]
retrieved = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
pairs = {
    feed / "nvd" / f"{cve}.json": nvd_cve_url(cve),
    feed / "kev" / "catalog.json": KEV_CATALOG_URL,
    feed / "epss" / f"{cve}.json": epss_cve_url(cve),
}
for path, url in pairs.items():
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "rapid-response-kit/0.2.0", "Accept": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        body = json.load(response)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"url": url, "retrieved_at": retrieved, "body": body}),
        encoding="utf-8",
    )
    print(f"fetched {url} -> {path.name}")
print(f"retrieved_at {retrieved}")
PY

sudo docker exec viveka-fts mkdir -p /srv/viveka
sudo docker cp "${FEED}/." viveka-fts:/srv/viveka/
sudo docker cp "${ROOT}/lab/fts_server.py" viveka-fts:/tmp/fts_server.py
sudo docker exec -d viveka-fts python3 /tmp/fts_server.py
sleep 1

sudo docker exec -i -u viveka viveka-cl1 python3 - << 'PY'
import urllib.request
from pathlib import Path

base = "http://192.0.2.20:8080"
files = {
    "/nvd/CVE-2021-41773.json": "/tmp/rrk-cache/nvd/CVE-2021-41773.json",
    "/kev/catalog.json": "/tmp/rrk-cache/kev/catalog.json",
    "/epss/CVE-2021-41773.json": "/tmp/rrk-cache/epss/CVE-2021-41773.json",
}
for url_path, dest in files.items():
    target = Path(dest)
    target.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(base + url_path, timeout=10) as response:
        target.write_bytes(response.read())
        print(url_path, response.status, target.stat().st_size)
PY

hits_after_copy="$(sudo docker exec viveka-fts wc -l /tmp/hits | awk '{print $1}')"

sudo docker exec -u viveka -e PYTHONPATH=/opt/rapid-response-kit/src viveka-cl1 \
  python3 -m rapid_response_kit intake CVE-2021-41773 \
  --offline --cache /tmp/rrk-cache --out /tmp/facts.json \
  >"${OUT}/intake.txt"
sudo docker exec -u viveka -e PYTHONPATH=/opt/rapid-response-kit/src viveka-cl1 \
  python3 -m rapid_response_kit score \
  --facts /tmp/facts.json --exposure 1 --format markdown \
  >"${OUT}/score.md"
sudo docker exec -u viveka -e PYTHONPATH=/opt/rapid-response-kit/src viveka-cl1 \
  python3 -m rapid_response_kit pack \
  --facts /tmp/facts.json --exposure 1 --out /tmp/pack \
  >"${OUT}/pack.txt"
sudo rm -rf "${OUT}/pack"
sudo docker cp viveka-cl1:/tmp/pack "${OUT}/pack"

hits_after_rrk="$(sudo docker exec viveka-fts wc -l /tmp/hits | awk '{print $1}')"

# Same network namespace as VIVEKA-WEB, so 127.0.0.1 is that container's loopback.
sudo docker run --rm -i --network container:viveka-web \
  -v /usr:/usr:ro -v /lib:/lib:ro -v /lib64:/lib64:ro "${UBUNTU}" \
  python3 - << 'PY' >"${OUT}/loopback.txt"
import urllib.request
with urllib.request.urlopen("http://127.0.0.1:8080/", timeout=5) as response:
    print("status", response.status)
    print("server", response.headers.get("Server"))
PY

sudo docker exec -i viveka-cl1 python3 - << 'PY' >"${OUT}/from-cl1.txt"
import socket
try:
    socket.create_connection(("192.0.2.40", 8080), 3).close()
    print("CONNECTED")
except OSError as exc:
    print(type(exc).__name__ + ": " + str(exc))
PY

sudo docker exec -i -e PYTHONPATH=/opt/rapid-response-kit/src viveka-cl1 python3 - << 'PY' >"${OUT}/allowlist.txt"
from rapid_response_kit.intake.http import assert_allowed_url
try:
    assert_allowed_url("https://192.0.2.20/nvd/CVE-2021-41773.json")
    print("ALLOWED")
except Exception as exc:
    print(type(exc).__name__ + ": " + str(exc))
PY

os_name=$(sudo docker exec viveka-web bash -lc '. /etc/os-release; printf %s "$PRETTY_NAME"')
listen=$(sudo docker exec viveka-web awk '$2 == "0100007F:1F90" && $4 == "0A" { print }' /proc/net/tcp)
{
  echo "ubuntu ${UBUNTU}"
  echo "httpd ${HTTPD}"
  echo "hostname-web $(sudo docker exec viveka-web hostname)"
  echo "hostname-fts $(sudo docker exec viveka-fts hostname)"
  echo "hostname-cl1 $(sudo docker exec viveka-cl1 hostname)"
  echo "httpd-v $(sudo docker exec viveka-web httpd -v | tr '\n' ' ')"
  echo "web-os ${os_name}"
  echo "web-status $(sudo docker inspect -f '{{.State.Status}}' viveka-web)"
  echo "listen ${listen}"
  echo "loopback $(tr '\n' ' ' <"${OUT}/loopback.txt")"
  echo "from-cl1 $(tr '\n' ' ' <"${OUT}/from-cl1.txt")"
  echo "allowlist $(tr '\n' ' ' <"${OUT}/allowlist.txt")"
  echo "fts hits after feed copy ${hits_after_copy}"
  echo "fts hits after rrk ${hits_after_rrk}"
  echo "intake $(tr '\n' ' ' <"${OUT}/intake.txt")"
  echo "pack $(tr '\n' ' ' <"${OUT}/pack.txt")"
  echo "accounts viveka viveka.admin svc-viveka-backup on VIVEKA-CL1"
} >"${OUT}/summary.txt"
sudo chown -R "$(id -u):$(id -g)" "${OUT}" || true
echo "wrote ${OUT}"
