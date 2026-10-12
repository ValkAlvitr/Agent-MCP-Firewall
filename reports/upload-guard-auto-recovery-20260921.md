# Bounded OOM restart experiment

Three independent proxy-only Docker fixtures passed automatic recovery after an
intentional 32 MiB HAProxy cgroup OOM. Each load attempted 100 incomplete 1 MiB
uploads; no incomplete upload reached the synthetic backend. No manual start or
restart operation was used in these three trials.

| Trial | OOM to die seconds | OOM to container start seconds | RestartCount | Recovery HTTP |
| --- | --- | --- | --- | --- |
| 1 | 0.885 | 1.129 | 1 | 200 |
| 2 | 0.770 | 1.027 | 1 | 200 |
| 3 | 0.861 | 1.132 | 1 | 200 |

Container start is not readiness; the HTTP probe separately confirmed recovery.
HAProxy 2.8.28 logs show worker exit 137, exit-on-failure termination and master
exit 137, followed by a fresh worker after Docker restart. Thus these three samples
show a transient exit window, not a persistent running-but-unhealthy process.
They do not establish the cause of the earlier start-only sample, which lacked
this lifecycle evidence, or cover arbitrary deadlocks and sustained memory pressure.

The experimental generator now emits `restart: on-failure:3`. Trials 1 and 2
applied the policy only in the fixture; trial 3 used the updated generated value
and verified effective Compose parsing. Twenty renderer/Compose regression tests
passed. Base docker-compose.yml and dist were not changed.

The policy retries failed exits up to Docker's configured retry limit. It is not
an availability guarantee, does not restart merely unhealthy running containers,
and is not a daemon/host-reboot recovery policy. Synthetic failed-exit retry exhaustion is now verified (see below). Repeated OOM
within the same container, application audit consistency and real gateway recovery
remain unqualified. The 32 MiB cap is solely fault injection, not sizing guidance.

All test containers/networks were removed. Reports contain synthetic fixture logs,
not credentials. JSON evidence: upload-guard-auto-recovery-{1,2,3}-20260921.json.
Reproduce with `python reports/container-boundary-diagnostic/runtime_proxy.py
--auto-recovery --trial 4` (single shell command).

## Recovery boundaries verified with synthetic containers

A disposable container using the same image and `on-failure:3` exited immediately
with code 42. Docker restarted it exactly three times, then left it exited with
code 42; a follow-up observation two seconds later confirmed no additional restart.
This verifies failed-exit retry exhaustion, not repeated memory-pressure recovery.
Evidence: upload-guard-retry-exhaustion-20260921.json.

A second disposable container kept its main process alive while its health command
always failed (one-second interval, two failures required). Docker reported running
and unhealthy, with RestartCount=0. This confirms that adding a healthcheck alone
does not make this restart policy recover an unhealthy running service.
Evidence: upload-guard-unhealthy-boundary-20260921.json.

Both containers had no network, a read-only filesystem, dropped capabilities,
no-new-privileges and a 32 MiB fixture limit; both were removed after observation.
No restart policy or healthcheck was added to the default deployment.

Operational consequence: retry exhaustion requires alerting/operator recovery;
health status alone is observational unless an external recovery controller acts.
No Docker socket was mounted into any workload and no recovery controller was
installed. Production availability and sustained OOM recovery remain pending.
