#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == "--start" ]]; then
  docker compose config --services >/dev/null
  docker compose up -d --no-build
fi

services=(traceguard-gateway-1 traceguard-gateway-2 traceguard-gateway-3)
for service in "${services[@]}"; do
  container="$(docker compose ps -q "${service}")"
  [[ -n "${container}" ]] || { echo "missing container: ${service}" >&2; exit 1; }
  status="$(docker inspect --format '{{.State.Status}}' "${container}")"
  [[ "${status}" == "running" ]] || { echo "${service} is ${status}" >&2; exit 1; }
  docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "${container}" |
    grep -qx healthy || { echo "${service} is not healthy" >&2; exit 1; }
done

docker compose exec -T traceguard-gateway-1 python -c 'import urllib.request; assert urllib.request.urlopen("http://127.0.0.1:8080/health").status == 200'
docker compose exec -T traceguard-gateway-1 python -c 'import urllib.request; assert urllib.request.urlopen("http://127.0.0.1:8080/metrics").status == 200'

echo "gateway compose smoke passed"
