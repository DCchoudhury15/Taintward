# SDK throughput (current)

2026-12-05 15:26:51, Python 3.12.3, 12 CPUs, 10 s per point, exporter: in-memory (dropped), the same two payloads on every call (cache hits after the first).

| payload | mode | workers | wrapped calls/s |
|---|---|---|---|
| clean | threads | 1 | 6288 |
| clean | threads | 2 | 5392 |
| clean | threads | 4 | 4964 |
| clean | threads | 8 | 5201 |
| clean | processes | 2 | 9991 |
| clean | processes | 4 | 14328 |
| leak | threads | 1 | 4508 |
| leak | threads | 2 | 4403 |
| leak | threads | 4 | 5138 |
| leak | threads | 8 | 4858 |
| leak | processes | 2 | 6924 |
| leak | processes | 4 | 9925 |
