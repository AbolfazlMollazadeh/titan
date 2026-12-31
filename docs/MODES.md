# Modes: what they bring and what they cost

Lab, network emulation on one machine, one run each. Real lines differ: compare them with Connection Tests, which can use every mode.

## What they bring

User 1 Gbit/s and 15 ms from the Iran server, servers 3 Gbit/s and 46.5 ms apart (one way), download in Mbit/s with **one** and with **six** connections:

| | 1 connection | 6 connections |
|---|---|---|
| *Every connection between the servers limited to 100 Mbit/s* | | |
| HEKATON normal | 95 | 571 |
| HEKATON strong | 411 | 955 |
| HEKATON very strong | 732 | 973 |
| *2 % loss between the servers* | | |
| TCPMux normal | 468 | 966 |
| TCPMux very strong | 725 | 955 |
| HEKATON very strong | 740 | 965 |
| QUIC normal | 254 | 979 |
| HTTP/2 normal | 232 | 999 |
| *System default CUBIC, 0.1 % loss on both parts* | | |
| HEKATON normal | 491 | 956 |

In the first case normal is slow for one connection: it uses one link, and one link is limited there. That is what the other modes are for.

## What they cost

HEKATON, eight connections, clean 2 Gbit/s path of 93 ms, `tests/profile.sh`. Processor in per cent of one core.

| | normal | strong | very strong |
|---|---|---|---|
| Download, Mbit/s | 1771 | 1872 | 1875 |
| Upload, Mbit/s | 1957 | 1843 | 1798 |
| Processor, download, Iran / foreign | 25 / 17 | 31 / 30 | 33 / 31 |
| Processor, upload, Iran / foreign | 20 / 23 | 29 / 30 | 33 / 36 |
| Highest memory, Iran / foreign, MB | 15 / 16 | 91 / 93 | 134 / 124 |
| Memory idle, Iran, MB | 12 | 12 | 15 |
| Delay of small requests, ms | 94.3 | 94.3 | 94.4 |

On a clean path without limits the modes bring nothing worth their price; normal is right there. Memory for data that arrives out of order is limited to
32 MB for one user connection and to 1/16 of the memory of the server for all together.

## Which one

1. Start with normal.
2. If a single download is slow although the test with eight connections is fast, or *What limits real users* names the way between the servers, use strong.
3. Very strong if that is still not enough and the server has processor and memory to spare.
