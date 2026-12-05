# Gateway throughput (current)

2026-12-05 15:34:17, Python 3.12.3, 12 CPUs, 10 s per point. Upstream: taintward/gateway/examples/hr_server.py over stdio.

| mode | tool | gateway processes | concurrency | calls/s |
|---|---|---|---|---|
| stdio | clean | 1 | 1 | 233 |
| stdio | clean | 1 | 4 | 361 |
| stdio | sensitive | 1 | 1 | 232 |
| stdio | sensitive | 1 | 4 | 370 |
| http | clean | 1 | 1 | 143 |
| http | clean | 1 | 4 | 219 |
| http | clean | 1 | 8 | 239 |
| http | sensitive | 1 | 1 | 139 |
| http | sensitive | 1 | 4 | 214 |
| http | sensitive | 1 | 8 | 233 |
| http | clean | 2 | 1 | 142 |
| http | clean | 2 | 4 | 259 |
| http | clean | 2 | 8 | 291 |
| http | sensitive | 2 | 1 | 140 |
| http | sensitive | 2 | 4 | 262 |
| http | sensitive | 2 | 8 | 296 |
| http | clean | 4 | 1 | 142 |
| http | clean | 4 | 4 | 282 |
| http | clean | 4 | 8 | 306 |
| http | sensitive | 4 | 1 | 138 |
| http | sensitive | 4 | 4 | 289 |
| http | sensitive | 4 | 8 | 314 |
