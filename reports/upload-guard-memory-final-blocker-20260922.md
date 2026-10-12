# Memory qualification blocker — 2026-09-22

The memory decision is explicitly blocked by combined pressure. One-direction tests
passed at 192/256 MiB, but simultaneous 64 incomplete uploads plus 64 slow 4 MiB
responses produced cgroup failcnt 11,573 at 256 MiB and 6,683 at 384 MiB. At 512
MiB the same fixture peaked at 444.23 MiB with zero failcnt, leaving approximately
13% headroom. This is insufficient evidence for selecting a production limit.

A corrected 256 MiB uploads-only probe separated the expected 28 connection-cap
rejections from 100 accepted connections and reproduced one container restart.
HAProxy logs identify the cause: worker exit code 137 (SIGKILL), followed by
`exit-on-failure` master termination and Docker restart. Docker reported OOMKilled=false
while the worker was killed, so cgroup v1 status alone is insufficient; the lifecycle
log is the decisive failure evidence.

Do not promote a memory value or claim resource qualification. The next engineering
step is to inspect HAProxy/container lifecycle logs for the restart, then establish a
combined buffer/admission budget (including response buffering) and repeat at the
chosen limit with failcnt, OOM, restart and readiness checks. Default Compose and
dist
remain unchanged.
