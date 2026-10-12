# Full application fixture preparation

Prepared `reports/container-boundary-diagnostic/full_app.py` and passed Python
syntax compilation. It has NOT run: Python/PostgreSQL image downloads stalled,
with 835 seconds observed for the pull clients. The application build remained at
FROM python:3.11-slim. Alpine 3.20 downloaded successfully. No application image,
application containers, databases or temporary credentials were created.
The task's pull/build clients were stopped; existing image cache was retained.

The script renders the experimental candidate into a temporary directory, replaces
application build entries with the locally built image, binds only a random
loopback guard port, provisions isolated volumes and temporary credentials, and
adds a mock MCP upstream. It intends to check startup, anonymous 401 and an
authenticated initialize/notification/tools-list session. Intended checks are not
results. It removes its own containers/networks/volumes in a finally block.

Resume after registry connectivity improves:

```sh
docker pull python:3.11-slim
docker pull postgres:16
docker build --network host --build-arg HTTP_PROXY=http://127.0.0.1:10808 --build-arg HTTPS_PROXY=http://127.0.0.1:10808 -t traceguard-container-audit:local .
/tmp/traceguard-regression-venv/bin/python reports/container-boundary-diagnostic/full_app.py
```

The build uses host networking solely to access the local build proxy. The test
application uses isolated Compose networks. No mirror, insecure registry or TLS
verification bypass was configured. This smoke test will not establish P95,
audit fault recovery, direct-gateway isolation or production memory sizing.

## Bounded retry follow-up

Registry `/v2/` returned its expected 401 through the configured proxy. The daemon
proxy host/port match 127.0.0.1:10808. A separate authenticated metadata/layer probe
read an initial sample from each Python amd64 layer successfully; that does not
prove full-layer transfer. Docker first failed obtaining its anonymous token with
a TLS handshake timeout. Subsequent Python and PostgreSQL pulls both reached
the layer stage but exceeded 180 seconds (exit 124). No TLS bypass was used.

The full application script now checks all required local images before generating
credentials, records image IDs, and runs Compose with `--pull never`. The missing
image path was executed: exit 2, no credentials or containers created. Syntax
compilation passed. Network transfer remains the blocker; this is not an observed
application startup failure. Evidence: upload-guard-registry-retry-20260921.json
and upload-guard-full-app-preflight-20260921.json.

## Containerd lock evidence

Further Python/PostgreSQL pulls again reached the 180-second limit. Containerd
journal contains repeated content Write failures with `locked for ... unavailable`
for a shared image layer. This adds a local contention cause; attributing all
stalls solely to proxy connectivity is not supported. The logs do not distinguish
a stale writer from an active slow writer. No cache or containerd data was deleted.
No containers are running. Service restart requires interactive sudo and was not
performed. After restarting Docker/containerd, pull images sequentially to avoid
additional shared-layer contention. Evidence:
upload-guard-registry-lock-diagnosis-20260921.json.

## After user service restart

Python 3.11 slim downloaded successfully. PostgreSQL serial pulls timed out after
300 and 240 seconds. The unchanged Dockerfile reached pip dependency resolution
and wheel download, but did not finish within 600 seconds. No application image
was completed and no containers remain. Containerd write-lock errors were no
longer observed in the checked post-restart journal. Slow transfers remain a
separate blocker; dependency resolution was not the failure observed here.

The full application fixture now mounts only Nginx's config/certificate/key,
excluding database credentials from the proxy container. Syntax compilation
passed; runtime qualification remains pending. Evidence:
upload-guard-post-restart-build-20260921.json.
