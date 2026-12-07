# Hook server speed

Measured on Apple M3 Pro (12 cores, arm64), Darwin 25.3.0, by `bench/speed.py`. Do not edit by hand.

Every request is a signed, clean transcript, so it is verified, scanned in full and allowed. Latency is measured by the client from opening the connection to reading the whole reply, over loopback. Each row is at least 10 requests and about 3 seconds of load. These figures depend on the machine: compare the detectors with each other, not with figures from elsewhere.
Memory is the resident size the operating system reports, sampled ten times a second; an operating system that compresses or pages out idle memory can report less than the process holds. The first start of a newly built binary can be slow while the operating system checks it.

## Upstream's published figure

Upstream's README gives about 15 ms for a signed 4 MB transcript with 16 tokens on one connection, or 250 to 300 MB/s, on a shared 2.6 GHz machine. The same configuration here:

| Detector | Mode | Median | MB/s |
|---|---|---|---|
| anthropics/honeytokens | exact | 17.7 ms | 242 |
| honeyhook | exact-only | 17.4 ms | 248 |
| honeyhook | decoding | 31.2 ms | 137 |

## honeyhook exact-only against upstream

Median latency of honeyhook exact-only divided by upstream's, over the 27 configurations both completed: lowest 0.81, middle 0.98, highest 1.04 (at 1,000 tokens, 4 MiB, concurrency 1). 1.00 means equal; below 1 means honeyhook is faster.

## Server start

| Detector | Mode | Tokens | Time to listen | Memory when idle |
|---|---|---|---|---|
| anthropics/honeytokens | exact | 16 | 0.06 s | 2 MiB |
| honeyhook | exact-only | 16 | 0.76 s | 2 MiB |
| honeyhook | decoding | 16 | 0.06 s | 2 MiB |
| anthropics/honeytokens | exact | 1,000 | 0.06 s | 7 MiB |
| honeyhook | exact-only | 1,000 | 0.06 s | 8 MiB |
| honeyhook | decoding | 1,000 | 0.06 s | 8 MiB |
| anthropics/honeytokens | exact | 100,000 | 1.90 s | 555 MiB |
| honeyhook | exact-only | 100,000 | 1.94 s | 581 MiB |
| honeyhook | decoding | 100,000 | 1.94 s | 581 MiB |

## Full sweep

| Tokens | Body | Concurrency | Detector | Mode | Requests | Median | p99 | MB/s | Peak memory |
|---|---|---|---|---|---|---|---|---|---|
| 16 | 4 KiB | 1 | anthropics/honeytokens | exact | 33346 | 0.09 ms | 0.14 ms | 53 | 3 MiB |
| 16 | 4 KiB | 1 | honeyhook | exact-only | 31508 | 0.09 ms | 0.17 ms | 50 | 3 MiB |
| 16 | 4 KiB | 1 | honeyhook | decoding | 27501 | 0.10 ms | 0.15 ms | 44 | 3 MiB |
| 16 | 4 KiB | 16 | anthropics/honeytokens | exact | 38971 | 1.11 ms | 3.00 ms | 62 | 3 MiB |
| 16 | 4 KiB | 16 | honeyhook | exact-only | 40496 | 1.07 ms | 2.60 ms | 64 | 3 MiB |
| 16 | 4 KiB | 16 | honeyhook | decoding | 40705 | 1.07 ms | 2.52 ms | 65 | 4 MiB |
| 16 | 4 KiB | 64 | anthropics/honeytokens | exact | 39236 | 4.51 ms | 10.79 ms | 62 | 3 MiB |
| 16 | 4 KiB | 64 | honeyhook | exact-only | 38798 | 4.39 ms | 14.26 ms | 62 | 3 MiB |
| 16 | 4 KiB | 64 | honeyhook | decoding | 41194 | 4.35 ms | 9.54 ms | 65 | 4 MiB |
| 16 | 4 MiB | 1 | anthropics/honeytokens | exact | 170 | 17.74 ms | 19.25 ms | 242 | 7 MiB |
| 16 | 4 MiB | 1 | honeyhook | exact-only | 173 | 17.45 ms | 22.62 ms | 248 | 7 MiB |
| 16 | 4 MiB | 1 | honeyhook | decoding | 96 | 31.22 ms | 53.26 ms | 137 | 12 MiB |
| 16 | 4 MiB | 16 | anthropics/honeytokens | exact | 1376 | 33.69 ms | 58.58 ms | 1957 | 70 MiB |
| 16 | 4 MiB | 16 | honeyhook | exact-only | 1529 | 30.33 ms | 50.56 ms | 2174 | 70 MiB |
| 16 | 4 MiB | 16 | honeyhook | decoding | 804 | 60.02 ms | 84.09 ms | 1134 | 132 MiB |
| 16 | 4 MiB | 64 | anthropics/honeytokens | exact | 1382 | 141.89 ms | 169.84 ms | 1902 | 70 MiB |
| 16 | 4 MiB | 64 | honeyhook | exact-only | 1590 | 123.05 ms | 147.88 ms | 2197 | 70 MiB |
| 16 | 4 MiB | 64 | honeyhook | decoding | 852 | 237.32 ms | 270.60 ms | 1141 | 131 MiB |
| 16 | 32 MiB | 1 | anthropics/honeytokens | exact | 22 | 137.69 ms | 184.08 ms | 247 | 102 MiB |
| 16 | 32 MiB | 1 | honeyhook | exact-only | 23 | 133.05 ms | 134.65 ms | 259 | 102 MiB |
| 16 | 32 MiB | 1 | honeyhook | decoding | 12 | 245.89 ms | 288.58 ms | 137 | 196 MiB |
| 16 | 32 MiB | 16 | anthropics/honeytokens | exact | 160 | 303.26 ms | 492.03 ms | 1707 | 528 MiB |
| 16 | 32 MiB | 16 | honeyhook | exact-only | 193 | 245.24 ms | 373.80 ms | 2140 | 589 MiB |
| 16 | 32 MiB | 16 | honeyhook | decoding | 102 | 476.77 ms | 712.40 ms | 1067 | 1051 MiB |
| 16 | 32 MiB | 64 | anthropics/honeytokens | exact | 213 | 1164.64 ms | 1266.96 ms | 1801 | 528 MiB |
| 16 | 32 MiB | 64 | honeyhook | exact-only | 241 | 974.64 ms | 1144.26 ms | 2154 | 588 MiB |
| 16 | 32 MiB | 64 | honeyhook | decoding | 145 | 1957.40 ms | 2087.59 ms | 1067 | 1050 MiB |
| 1,000 | 4 KiB | 1 | anthropics/honeytokens | exact | 30599 | 0.09 ms | 0.15 ms | 49 | 9 MiB |
| 1,000 | 4 KiB | 1 | honeyhook | exact-only | 30314 | 0.09 ms | 0.14 ms | 48 | 9 MiB |
| 1,000 | 4 KiB | 1 | honeyhook | decoding | 25631 | 0.11 ms | 0.16 ms | 41 | 9 MiB |
| 1,000 | 4 KiB | 16 | anthropics/honeytokens | exact | 37006 | 1.17 ms | 2.93 ms | 59 | 9 MiB |
| 1,000 | 4 KiB | 16 | honeyhook | exact-only | 39184 | 1.12 ms | 2.59 ms | 62 | 9 MiB |
| 1,000 | 4 KiB | 16 | honeyhook | decoding | 38154 | 1.14 ms | 2.72 ms | 61 | 9 MiB |
| 1,000 | 4 KiB | 64 | anthropics/honeytokens | exact | 37529 | 4.36 ms | 14.90 ms | 60 | 6 MiB |
| 1,000 | 4 KiB | 64 | honeyhook | exact-only | 39007 | 4.51 ms | 10.38 ms | 62 | 9 MiB |
| 1,000 | 4 KiB | 64 | honeyhook | decoding | 37623 | 4.65 ms | 11.81 ms | 60 | 9 MiB |
| 1,000 | 4 MiB | 1 | anthropics/honeytokens | exact | 176 | 16.52 ms | 20.63 ms | 254 | 11 MiB |
| 1,000 | 4 MiB | 1 | honeyhook | exact-only | 168 | 17.24 ms | 29.47 ms | 241 | 13 MiB |
| 1,000 | 4 MiB | 1 | honeyhook | decoding | 89 | 32.62 ms | 79.62 ms | 127 | 15 MiB |
| 1,000 | 4 MiB | 16 | anthropics/honeytokens | exact | 1223 | 38.16 ms | 75.88 ms | 1740 | 73 MiB |
| 1,000 | 4 MiB | 16 | honeyhook | exact-only | 1375 | 34.13 ms | 59.18 ms | 1956 | 73 MiB |
| 1,000 | 4 MiB | 16 | honeyhook | decoding | 782 | 61.25 ms | 91.05 ms | 1105 | 135 MiB |
| 1,000 | 4 MiB | 64 | anthropics/honeytokens | exact | 1309 | 145.01 ms | 240.63 ms | 1803 | 73 MiB |
| 1,000 | 4 MiB | 64 | honeyhook | exact-only | 1408 | 138.32 ms | 181.01 ms | 1937 | 73 MiB |
| 1,000 | 4 MiB | 64 | honeyhook | decoding | 832 | 243.84 ms | 275.45 ms | 1111 | 139 MiB |
| 1,000 | 32 MiB | 1 | anthropics/honeytokens | exact | 23 | 129.51 ms | 142.16 ms | 262 | 106 MiB |
| 1,000 | 32 MiB | 1 | honeyhook | exact-only | 23 | 128.74 ms | 176.49 ms | 257 | 106 MiB |
| 1,000 | 32 MiB | 1 | honeyhook | decoding | 12 | 251.20 ms | 254.89 ms | 137 | 204 MiB |
| 1,000 | 32 MiB | 16 | anthropics/honeytokens | exact | 168 | 285.86 ms | 433.26 ms | 1827 | 596 MiB |
| 1,000 | 32 MiB | 16 | honeyhook | exact-only | 147 | 297.82 ms | 650.40 ms | 1604 | 532 MiB |
| 1,000 | 32 MiB | 16 | honeyhook | decoding | 98 | 491.51 ms | 757.19 ms | 1026 | 1109 MiB |
| 1,000 | 32 MiB | 64 | anthropics/honeytokens | exact | 214 | 1152.11 ms | 1320.16 ms | 1820 | 592 MiB |
| 1,000 | 32 MiB | 64 | honeyhook | exact-only | 224 | 1092.56 ms | 1213.47 ms | 1919 | 532 MiB |
| 1,000 | 32 MiB | 64 | honeyhook | decoding | 147 | 1951.89 ms | 2091.99 ms | 1068 | 1063 MiB |
| 100,000 | 4 KiB | 1 | anthropics/honeytokens | exact | 26287 | 0.11 ms | 0.17 ms | 42 | 556 MiB |
| 100,000 | 4 KiB | 1 | honeyhook | exact-only | 26689 | 0.11 ms | 0.17 ms | 42 | 582 MiB |
| 100,000 | 4 KiB | 1 | honeyhook | decoding | 23034 | 0.12 ms | 0.18 ms | 37 | 582 MiB |
| 100,000 | 4 KiB | 16 | anthropics/honeytokens | exact | 38436 | 1.13 ms | 2.64 ms | 61 | 556 MiB |
| 100,000 | 4 KiB | 16 | honeyhook | exact-only | 35474 | 1.16 ms | 3.63 ms | 56 | 582 MiB |
| 100,000 | 4 KiB | 16 | honeyhook | decoding | 37846 | 1.16 ms | 2.69 ms | 60 | 582 MiB |
| 100,000 | 4 KiB | 64 | anthropics/honeytokens | exact | 38531 | 4.61 ms | 10.44 ms | 61 | 556 MiB |
| 100,000 | 4 KiB | 64 | honeyhook | exact-only | 39579 | 4.43 ms | 10.36 ms | 63 | 18 MiB |
| 100,000 | 4 KiB | 64 | honeyhook | decoding | 37169 | 4.71 ms | 11.20 ms | 59 | 582 MiB |
| 100,000 | 4 MiB | 1 | anthropics/honeytokens | exact | 118 | 25.62 ms | 29.55 ms | 168 | 515 MiB |
| 100,000 | 4 MiB | 1 | honeyhook | exact-only | 118 | 25.63 ms | 26.82 ms | 169 | 83 MiB |
| 100,000 | 4 MiB | 1 | honeyhook | decoding | 63 | 47.34 ms | 74.40 ms | 90 | 189 MiB |
| 100,000 | 4 MiB | 16 | anthropics/honeytokens | exact | 1049 | 45.17 ms | 68.30 ms | 1492 | 361 MiB |
| 100,000 | 4 MiB | 16 | honeyhook | exact-only | 1024 | 46.00 ms | 75.10 ms | 1453 | 145 MiB |
| 100,000 | 4 MiB | 16 | honeyhook | decoding | 531 | 86.72 ms | 183.39 ms | 748 | 314 MiB |
| 100,000 | 4 MiB | 64 | anthropics/honeytokens | exact | 1089 | 182.02 ms | 215.75 ms | 1484 | 181 MiB |
| 100,000 | 4 MiB | 64 | honeyhook | exact-only | 1099 | 181.65 ms | 208.46 ms | 1496 | 145 MiB |
| 100,000 | 4 MiB | 64 | honeyhook | decoding | 601 | 344.18 ms | 395.17 ms | 779 | 310 MiB |
| 100,000 | 32 MiB | 1 | anthropics/honeytokens | exact | 16 | 198.68 ms | 203.72 ms | 173 | 234 MiB |
| 100,000 | 32 MiB | 1 | honeyhook | exact-only | 16 | 198.19 ms | 200.79 ms | 173 | 224 MiB |
| 100,000 | 32 MiB | 1 | honeyhook | decoding | 10 | 371.61 ms | 377.44 ms | 92 | 313 MiB |
| 100,000 | 32 MiB | 16 | anthropics/honeytokens | exact | 129 | 360.61 ms | 515.13 ms | 1384 | 693 MiB |
| 100,000 | 32 MiB | 16 | honeyhook | exact-only | 129 | 364.57 ms | 543.67 ms | 1435 | 704 MiB |
| 100,000 | 32 MiB | 16 | honeyhook | decoding | 64 | 791.03 ms | 1050.64 ms | 659 | 1200 MiB |
| 100,000 | 32 MiB | 64 | anthropics/honeytokens | exact | 186 | 1438.26 ms | 1545.26 ms | 1481 | 606 MiB |
| 100,000 | 32 MiB | 64 | honeyhook | exact-only | 178 | 1447.73 ms | 1628.97 ms | 1439 | 704 MiB |
| 100,000 | 32 MiB | 64 | honeyhook | decoding | 112 | 3154.75 ms | 3537.21 ms | 656 | 1121 MiB |
