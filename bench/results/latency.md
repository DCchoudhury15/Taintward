# Latency benchmark

Machine: 12th Gen Intel(R) Core(TM) i5-1235U, 12 logical CPUs, 14.8 GB RAM, Linux 7.0.0-43-generic, Python 3.12.3.

Packages: presidio-analyzer 2.2.366, spacy 3.8.16, en-core-web-sm 3.8.0, opentelemetry-sdk 1.45.2, ff3 None

## Cold init (median of 3 fresh processes)

| step | seconds |
|---|---:|
| import taintward.sdk.detect | 0.68 |
| build Presidio analyzer (loads spaCy model) | 0.31 |
| first detect_text call | 1.10 |
| **total** | **2.14** |

## Warm, per call

| size | operation | n | p50 ms | p95 ms | p99 ms | calls/s | KB/s |
|---|---|---:|---:|---:|---:|---:|---:|
| 100B | detect_mapping | 400 | 1.162 | 1.216 | 1.268 | 782.5 | 59.5 |
| 100B | detect_text | 400 | 1.907 | 1.964 | 2.201 | 523.5 | 52.3 |
| 100B | redact_payload | 400 | 1.136 | 1.218 | 1.367 | 871.7 | 66.2 |
| 100B | tool_unwrapped | 100000 | 0.000 | 0.000 | 0.000 | 14271461.1 | 1084631.0 |
| 100B | tool_wrapped | 400 | 1.395 | 1.469 | 1.568 | 713.7 | 54.2 |
| 100B | tool_wrapped_cached | 400 | 0.149 | 0.157 | 0.169 | 6660.8 | 506.2 |
| 1KB | detect_mapping | 400 | 2.347 | 2.460 | 2.622 | 423.9 | 468.0 |
| 1KB | detect_text | 400 | 7.787 | 8.132 | 8.371 | 127.9 | 127.9 |
| 1KB | redact_payload | 400 | 2.435 | 2.549 | 2.695 | 407.4 | 449.7 |
| 1KB | tool_unwrapped | 100000 | 0.000 | 0.000 | 0.000 | 14055152.2 | 15516888.0 |
| 1KB | tool_wrapped | 400 | 3.098 | 3.648 | 4.148 | 314.3 | 346.9 |
| 1KB | tool_wrapped_cached | 400 | 0.507 | 0.529 | 0.542 | 1969.3 | 2174.1 |
| 10KB | detect_mapping | 400 | 10.915 | 11.505 | 11.811 | 90.2 | 907.8 |
| 10KB | detect_text | 112 | 72.419 | 75.990 | 79.270 | 13.9 | 139.1 |
| 10KB | redact_payload | 400 | 13.785 | 14.279 | 14.834 | 71.1 | 715.8 |
| 10KB | tool_unwrapped | 100000 | 0.000 | 0.000 | 0.000 | 11543904.9 | 116200947.2 |
| 10KB | tool_wrapped | 400 | 17.412 | 17.864 | 19.083 | 56.3 | 566.3 |
| 10KB | tool_wrapped_cached | 400 | 3.717 | 3.775 | 3.816 | 264.8 | 2665.4 |
| 100KB | detect_mapping | 74 | 94.708 | 128.157 | 130.807 | 9.2 | 925.4 |
| 100KB | detect_text | 13 | 635.055 | 753.140 | 771.764 | 1.5 | 152.1 |
| 100KB | redact_payload | 72 | 104.513 | 134.523 | 144.971 | 9.0 | 899.0 |
| 100KB | tool_unwrapped | 100000 | 0.000 | 0.000 | 0.000 | 11498969.9 | 1151345856.2 |
| 100KB | tool_wrapped | 55 | 155.394 | 162.884 | 175.456 | 6.8 | 681.3 |
| 100KB | tool_wrapped_cached | 164 | 35.117 | 67.084 | 72.757 | 20.5 | 2049.1 |

## Overhead of wrapping a tool with instrument_tool (p50)

| size | payload bytes | leaf values | wrapped p50 ms | unwrapped p50 ms | overhead ms |
|---|---:|---:|---:|---:|---:|
| 100B | 76 | 3 | 1.395 | 0.0001 | 1.395 |
| 1KB | 1104 | 44 | 3.098 | 0.0001 | 3.098 |
| 10KB | 10066 | 400 | 17.412 | 0.0001 | 17.412 |
| 100KB | 100126 | 3997 | 155.394 | 0.0001 | 155.394 |
