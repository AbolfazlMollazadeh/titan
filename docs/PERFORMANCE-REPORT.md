# Performance

**What these numbers are.** Two servers, a user and the test program as network namespaces of *one* machine with 4 processors, joined by virtual cables: no distance, no loss, no network card. They
show which setting changes what. They are **not** the speed of your servers, not a promise and not the speed of an internet user. Nothing was measured between two real servers.

Every number is the average of bytes the *receiver* confirmed, times 8, over real seconds; 5 seconds for each direction, download and upload one after the other, warm-up not counted. Make them yourself: `tests/perf-ip.sh METHOD ENGINE [KEY=VALUE]` as root on a machine without TITAN tunnels.

## Error correction (0.1.4)

VIP UDP, nftables engine, cubic, emulated line with 90 ms round trip, 1 Gbit/s and random loss; short runs on one machine. Mbit/s inside the tunnel:

| Loss | Connections | Off | Automatic |
|---|---|---|---|
| 0 % | 8 | 918 | 901 |
| 0.1 % | 8 | 80 | 825 |
| 1 % | 1 | 1 to 2 | 753 |
| 1 % | 8 | 10 to 14 | 755 to 783 |
| 3 % | 1 | 1 | 209 |
| 5 % | 1 | not measured | 14 |

With the TITAN forwarding engine at 3 % loss: 838 with it, 643 to 842 without. That engine ends the TCP connection at each server, so it suffers far less from loss, and gains little.
This is an emulated line with evenly scattered loss. It is not a promise for a real one.

## VIP

Lab, 5 seconds each way, encryption on, defaults, TITAN engine, download / upload in Mbit/s: VIP TCP 3925 / 4122 with one connection, 5777 / 5651 with eight.

A long line instead of a cable: 90 ms, 1 Gbit/s, 0.1 % loss, congestion control `cubic`, download of a user through a forwarded port, one run:

| | 1 connection | 8 connections |
|---|---|---|
| no tunnel | 14 | 87 |
| VIP UDP, engine TITAN | 918 | 953 |
| VIP TCP, engine TITAN | 908 | 920 |
| VIP ICMP, engine nftables | no result | 79 |

## One variable at a time

"CPU" is processor-seconds of the whole machine for each gigabit moved: both servers, encryption, and also the test program and the warm-up. Use it to compare lines, not as the cost of a server.

| Method, engine, change | Streams | Download Mbit/s | Upload Mbit/s | RTT ms | RTT under load ms | CPU s/Gbit |
|---|---|---|---|---|---|---|
| icmp titan defaults | 1 | 3869 | 3036 | 0.97 | 1.39 / 1.99 | 1.07 |
| icmp titan defaults | 8 | 3546 | 3379 | 0.90 | 7.27 / 7.49 | 1.11 |
| icmp titan offload=false | 1 | 2636 | 2475 | 0.93 | 3.18 / 2.90 | 1.59 |
| icmp titan offload=false | 8 | 2988 | 2904 | 0.87 | 8.58 / 8.16 | 1.44 |
| icmp titan workers=1 | 1 | 3695 | 3538 | 0.96 | 1.65 / 1.70 | 1.02 |
| icmp titan workers=1 | 8 | 3930 | 3811 | 0.99 | 6.76 / 7.18 | 1.00 |
| udp haproxy defaults | 1 | 8307 | 8183 | 0.96 | 0.81 / 0.73 | 0.42 |
| udp haproxy defaults | 8 | 11672 | 11505 | 1.11 | 11.18 / 5.10 | 0.40 |
| udp nftables defaults | 1 | 7720 | 7544 | 0.87 | 0.80 / 0.76 | 0.41 |
| udp nftables defaults | 8 | 12137 | 12347 | 0.90 | 2.08 / 6.48 | 0.38 |
| udp titan defaults | 1 | 5876 | 7361 | 0.76 | 1.86 / 1.65 | 0.63 |
| udp titan defaults | 1 | 6989 | 6805 | 0.94 | 1.52 / 2.50 | 0.51 |
| udp titan defaults | 1 | 8159 | 8308 | 0.90 | 2.31 / 1.43 | 0.44 |
| udp titan defaults | 8 | 10373 | 9890 | 1.04 | 16.30 / 8.53 | 0.46 |
| udp titan defaults | 8 | 10058 | 9952 | 1.01 | 11.64 / 13.01 | 0.46 |
| udp titan defaults | 8 | 10417 | 10480 | 0.92 | 14.82 / 12.87 | 0.45 |
| udp titan mode=gaming | 1 | 8293 | 7667 | 0.99 | 2.01 / 1.86 | 0.46 |
| udp titan mode=gaming | 8 | 7481 | 7759 | 1.13 | 4.20 / 3.68 | 0.51 |
| udp titan mode=throughput-gaming | 1 | 8267 | 8429 | 0.91 | 1.40 / 1.34 | 0.45 |
| udp titan mode=throughput-gaming | 8 | 9887 | 9736 | 0.94 | 15.83 / 13.43 | 0.48 |
| udp titan offload=false | 1 | 2877 | 3075 | 0.84 | 1.10 / 1.10 | 1.24 |
| udp titan offload=false | 8 | 4698 | 4988 | 1.05 | 16.80 / 20.72 | 0.97 |
| udp titan workers=1 | 1 | 8822 | 8443 | 0.87 | 1.77 / 2.00 | 0.44 |
| udp titan workers=1 | 1 | 7767 | 7790 | 1.09 | 2.27 / 1.96 | 0.46 |
| udp titan workers=1 | 1 | 8019 | 7701 | 0.86 | 2.44 / 2.11 | 0.46 |
| udp titan workers=1 | 8 | 9505 | 9285 | 0.83 | 6.80 / 6.95 | 0.43 |
| udp titan workers=1 | 8 | 9121 | 9635 | 1.07 | 7.39 / 7.65 | 0.43 |
| udp titan workers=1 | 8 | 8698 | 8327 | 0.98 | 7.13 / 7.59 | 0.47 |
| udp titan workers=2 | 1 | 7965 | 8305 | 0.92 | 1.38 / 1.98 | 0.45 |
| udp titan workers=2 | 8 | 9910 | 9788 | 0.94 | 11.41 / 12.26 | 0.45 |

Where a line appears more than once, the measurement was repeated: **differences below about 15 % are chance** on this machine.

* **Offload (GSO)** is the change that matters: without it TITAN UDP carries less than half and costs two to three times the processor time. While measuring this, a fault was found and
  corrected: with `offload=false` packets of one connection were joined for an interface that cannot take them, and almost nothing passed.
* **Queues.** One worker is as good for one stream; with 8 streams the automatic number moves a few percent more here and lets packets wait longer. Both ends share 4 processors in this test, so it
  cannot show the gain on two servers. `workers` can be set by hand.
* **Do not choose nftables for a long line that loses packets.** 90 ms, 1 Gbit/s, congestion control `cubic`, TITAN UDP, Mbit/s with 1 / 8 connections: with 0.1 % loss nftables 15 / 88, the TITAN
  engine 920 / 915. With nftables the TCP connection of the user runs through the whole line and slows down at every loss; the TITAN engine ends it on each side.
* **Forwarding engine, on a clean line.** nftables is the fastest and the cheapest, because the data of the user stays in the kernel. HAProxy and the TITAN engine differ by less than chance on the test path.
* **Gaming** gives up some download with 8 streams for a shorter wait under load.
* **ICMP** cannot send several packets with one call and needs about twice the processor time of TITAN UDP. It is meant as the way out when nothing else passes.

## Three paths, one target

8 streams, same service, same tunnel (TITAN UDP), Mbit/s down / up:

| Engine | Inner address, no forwarding | Test path of Connection Tests | Real port, from a user in front of the Iran server |
|---|---|---|---|
| TITAN | 13382 / 12250 | 10373 / 9890 | 10219 / 9928 |
| nftables | 10622 / 10670 | 12137 / 12347 | 11231 / 10213 |
| HAProxy | 11342 / 10227 | 11672 / 11505 | 8635 / 8217 |

The test path is a port that only the Iran server can use, served by **the same engine** as the public ports. The user's port gives the same within chance, except HAProxy, where the user got about a
quarter less than the test path in one run: another program on the same 4 processors, and copying between user, HAProxy and tunnel.

## Kernel methods

GRE, IPIP and ESP need kernel parts that the build machine does not have. They ran on Ubuntu 24.04, Linux 6.8, in a virtual machine whose **processor is emulated**: about a hundred times slower than
a real one. These lines prove that the way works; as speeds they mean nothing.

| Method, engine | Streams | Download | Upload |
|---|---|---|---|
| GRE, TITAN | 8 | 61 | 28 |
| GRE, nftables | 8 | 221 | 107 |
| IPIP, TITAN | 8 | 59 | 45 |
| ESP, TITAN | 1 | 80, 51 | 79, 41 |
| ESP, new keys every 4 s instead of 180 s | 1 | 81, 86 | 79, 78 |

The GRE lines are the answer to "why is GRE fast and a port through it slow": the same tunnel carried about four times as much when the port stayed in the kernel. ESP does not become slower through
new keys. Flow offload (`flowtable`) was accepted and carried data; its gain was not measured.

## All methods from the panel

Connection Tests, 5 s, 8 streams, same machine, an earlier build of 0.1.1:

| Method | Download Gbit/s | Upload Gbit/s | RTT ms |
|---|---|---|---|
| TCP | 13.00 | 15.82 | 0.59 |
| WS | 5.86 | 7.44 | 0.48 |
| HEKATON | 5.01 | 9.93 | 0.34 |
| TITAN UDP | 4.71 | 4.97 | 0.30 |
| ICMP | 1.85 | 1.62 | 0.56 |

Several servers, agents and the panel ran beside these; that is why TITAN UDP is lower than above. A cable without loss flatters TCP: with loss and distance the order changes (`docs/HEKATON.md`).

## Not measured

Real servers, distances, network cards (multi-queue, `busy_poll`, hardware offload), the effect of the system profiles on speed, ARM64 hardware, more than 5 seconds.
The cause of the 150 Mbit/s that users saw on real servers has **not** been proven on those servers. To narrow it down there: Connection Tests on the existing tunnel, then a download through the public port
from a machine near the Iran server, then the same from the slow user. The first step that becomes slow is the place.
