# Buffer sensitivity model

This is an offline model, not a measurement. The combined 512 MiB fixture peaked at
444.23 MiB while `tune.bufsize * maxconn` contributed a static 256 MiB. The residual
~188.23 MiB is treated as an observed non-buffer term only to compare scenarios;
it is not a portable constant.

| Buffer MiB | Static product at 128 connections | Projected using observed residual | Projected 512 MiB headroom |
| ---: | ---: | ---: | ---: |
| 1.00 | 128 | 316.23 | 195.77 MiB |
| 1.25 | 160 | 348.23 | 163.77 MiB |
| 1.50 | 192 | 380.23 | 131.77 MiB |
| 1.75 | 224 | 412.23 | 99.77 MiB |
| 2.00 | 256 | 444.23 | 67.77 MiB |

The model suggests testing 1.0, 1.25 and 1.5 MiB with the same combined pressure.
Even 1 MiB projects above 256 MiB when the observed residual is included, so it
cannot justify a 256 MiB production cap. The residual varies with TLS, response
size, allocator behavior, image version and workload; it must be measured for each
candidate. No production configuration was changed.
