# Latency benchmark

Machine: 12th Gen Intel(R) Core(TM) i5-1235U, 12 logical CPUs, 14.8 GB RAM, Linux 7.0.0-43-generic, Python 3.12.3.

Packages: presidio-analyzer 2.2.366, spacy 3.8.16, en-core-web-sm 3.8.0, opentelemetry-sdk 1.45.2, ff3 None

## Cold init (median of 3 fresh processes)

| step | seconds |
|---|---:|
| import taintward.sdk.detect | 0.57 |
| build Presidio analyzer (loads spaCy model) | 0.25 |
| first detect_text call | 1.00 |
| **total** | **1.82** |

## Warm, per call

| size | operation | n | p50 ms | p95 ms | p99 ms | calls/s | KB/s |
|---|---|---:|---:|---:|---:|---:|---:|
| 100B | detect_mapping | 400 | 1.792 | 1.948 | 2.094 | 523.3 | 39.8 |
| 100B | detect_text | 400 | 2.654 | 2.855 | 3.162 | 373.4 | 37.3 |
| 100B | redact_payload | 400 | 1.845 | 1.971 | 2.167 | 537.2 | 40.8 |
| 100B | tool_unwrapped | 100000 | 0.000 | 0.000 | 0.000 | 15550765.0 | 1181858.1 |
| 100B | tool_wrapped | 400 | 2.209 | 2.364 | 2.730 | 449.1 | 34.1 |
| 100B | tool_wrapped_cached | 400 | 0.157 | 0.175 | 0.187 | 6269.7 | 476.5 |
| 1KB | detect_mapping | 400 | 4.270 | 4.573 | 5.034 | 231.6 | 255.7 |
| 1KB | detect_text | 400 | 10.584 | 12.123 | 12.233 | 91.5 | 91.5 |
| 1KB | redact_payload | 400 | 5.257 | 5.446 | 5.694 | 189.2 | 208.9 |
| 1KB | tool_unwrapped | 100000 | 0.000 | 0.000 | 0.000 | 13131139.4 | 14496777.9 |
| 1KB | tool_wrapped | 400 | 6.579 | 6.781 | 7.034 | 152.7 | 168.6 |
| 1KB | tool_wrapped_cached | 400 | 1.012 | 1.041 | 1.070 | 987.5 | 1090.2 |
| 10KB | detect_mapping | 252 | 31.602 | 32.067 | 46.837 | 31.5 | 317.2 |
| 10KB | detect_text | 72 | 111.244 | 114.056 | 116.468 | 9.0 | 89.6 |
| 10KB | redact_payload | 232 | 33.567 | 37.535 | 64.290 | 29.0 | 292.0 |
| 10KB | tool_unwrapped | 100000 | 0.000 | 0.000 | 0.000 | 11974631.6 | 120536641.3 |
| 10KB | tool_wrapped | 186 | 42.071 | 43.465 | 74.026 | 23.3 | 234.1 |
| 10KB | tool_wrapped_cached | 400 | 7.860 | 8.814 | 10.608 | 123.2 | 1240.2 |
| 100KB | detect_mapping | 32 | 258.161 | 293.524 | 317.319 | 3.9 | 393.8 |
| 100KB | detect_text | 8 | 1072.687 | 1143.459 | 1151.553 | 0.9 | 92.4 |
| 100KB | redact_payload | 25 | 339.416 | 347.237 | 351.375 | 3.0 | 302.5 |
| 100KB | tool_unwrapped | 100000 | 0.000 | 0.000 | 0.000 | 11628659.9 | 1164331199.5 |
| 100KB | tool_wrapped | 20 | 406.139 | 409.950 | 411.920 | 2.5 | 248.9 |
| 100KB | tool_wrapped_cached | 79 | 108.855 | 145.834 | 151.134 | 9.8 | 977.1 |

## Overhead of wrapping a tool with instrument_tool (p50)

| size | payload bytes | leaf values | wrapped p50 ms | unwrapped p50 ms | overhead ms |
|---|---:|---:|---:|---:|---:|
| 100B | 76 | 3 | 2.209 | 0.0001 | 2.208 |
| 1KB | 1104 | 44 | 6.579 | 0.0001 | 6.579 |
| 10KB | 10066 | 400 | 42.071 | 0.0001 | 42.071 |
| 100KB | 100126 | 3997 | 406.139 | 0.0001 | 406.139 |
