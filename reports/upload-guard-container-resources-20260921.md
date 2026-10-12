# Container upload occupancy and OOM recovery

Proxy-only Docker fixture; generated HAProxy/Nginx configuration, synthetic backend.
No real gateway authentication or PostgreSQL/audit qualification is claimed.

## Repeated occupancy

Two host bridge source addresses were bound explicitly when connecting directly to
HAProxy's edge address. Backend-observed source values matched both addresses.
This avoids published-port source NAT collapsing them into one quota identity;
it is not an external-client routing test. Each source submitted 64 requests.

| Round | Incomplete requests returning 408 | Elapsed seconds | Cumulative cgroup peak MiB | After recovery MiB |
| --- | --- | --- | --- | --- |
| 1 | 128 | 10.007–10.220 | 150.45 | 14.68 |
| 2 | 128 | 10.010–10.099 | 150.45 | 14.46 |
| 3 | 128 | 10.007–10.113 | 150.45 | 14.48 |

Each body was 1 MiB minus one byte. Across all three rounds, backend logs did not
grow during incomplete uploads; ordinary requests returned 200 after expiry.
Memory failcnt and oom_kill remained zero at the 512 MiB fixture limit.
Peaks describe the HAProxy cgroup v1 controller's charges, not total application or
host memory; kernel/shared-page attribution was not independently measured.
The limit is not a production sizing recommendation.

## Deliberate OOM

A separate disposable HAProxy container was limited to 32 MiB. Incomplete upload
load produced an OOM event and OOMKilled=true. The final run exited with code 137.
No incomplete upload reached the synthetic backend. Explicit Compose restart
restored a 200 response, with the newly assigned host port resolved again.

Earlier failed recovery attempts are retained as initial/start-only JSON evidence.
One sample reported running together with OOMKilled=true, but did not serve requests
within the recovery probe. A start operation alone was insufficient. This does not
identify which process was killed; process-level diagnosis remains outstanding.
The harness now explicitly restarts the container and refreshes its host port.
Automatic restart and health-based recovery are not qualified; the candidate has
no restart policy or healthcheck. Merely adding restart policy would not establish
recovery for a container which remains running but unhealthy.

All fixture containers and networks were removed. Default Compose and dist were
not modified. Full application fail-closed/audit recovery and matched P95 remain
pending, as does production memory sizing.

Reproduce:

```sh
python reports/container-boundary-diagnostic/runtime_proxy.py --multi-source
python reports/container-boundary-diagnostic/runtime_proxy.py --expect-oom
```

Evidence: [128 connections](upload-guard-container-128-20260921.json),
[OOM and explicit restart](upload-guard-container-oom-20260921.json),
[initial harness failure](upload-guard-container-oom-initial-20260921.json),
[start-only recovery failure](upload-guard-container-oom-start-only-20260921.json).
