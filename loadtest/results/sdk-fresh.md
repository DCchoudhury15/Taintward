# SDK throughput (fresh)

2026-12-05 15:29:51, Python 3.12.3, 12 CPUs, 10 s per point, exporter: in-memory (dropped), new values on every call (no cache hits).

| payload | mode | workers | wrapped calls/s |
|---|---|---|---|
| clean | threads | 1 | 1923 |
| clean | threads | 2 | 1402 |
| clean | threads | 4 | 972 |
| clean | threads | 8 | 816 |
| clean | processes | 2 | 2690 |
| clean | processes | 4 | 3830 |
| clean | processes | 8 | 5117 |
| leak | threads | 1 | 1185 |
| leak | threads | 2 | 906 |
| leak | threads | 4 | 725 |
| leak | threads | 8 | 621 |
| leak | processes | 2 | 1831 |
| leak | processes | 4 | 2550 |
| leak | processes | 8 | 3360 |
