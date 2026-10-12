# HAProxy buffer budget

The candidate declares `tune.bufsize 2097152` and `maxconn 128`. Their static
product is 256 MiB before TLS state, per-stream metadata,
stick tables, response buffering, allocator fragmentation and process/runtime
overhead. The product alone equals the 256 MiB candidate limit.

The combined 64-upload/64-response fixture peaked at 444.23 MiB under a 512 MiB
limit, leaving about 67.77 MiB. At 256 and 384 MiB the cgroup
recorded allocation failures. The static product is not a precise RSS prediction,
but it is a sufficient design warning: selecting a limit without a bounded
per-connection memory budget is unsafe.

No production configuration was changed. The next design review should choose a
smaller explicit buffer strategy or lower effective concurrent buffered connections,
then repeat combined pressure with cgroup `failcnt`, process restart, readiness and
recovery checks.
