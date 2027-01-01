# Architecture

One executable. `titan engine` is the only long-running process; the panel, the agent and the `titan` commands talk to it over
`/run/titan/control.sock`.

    titan COMMAND -> control socket (JSON) -> Engine -> supervisor per tunnel
                                                              |- direct.rs    kernel tunnels via netlink
                                                              |- plane/       TITAN UDP, ICMP, keys of ESP
                                                              |- forward/     ports: TITAN, nftables, HAProxy
                                                              |- userspace.rs EoIP (Legacy)
                                                              '- reverse/     TCP WS HEKATON, and the Legacy ones

**Data plane independence.** Kernel tunnels keep forwarding when the engine stops, crashes or is updated; on
start the engine adopts an interface whose alias (`titan:<name>:<config hash>`) matches. Userspace tunnels
(reverse, TITAN UDP, ICMP) need the engine but not the CLI.

**Ownership.** Interfaces are recognised by alias, not name. Routes are only added on own interfaces with
`EXCL` (never replacing one). The only firewall objects are private tables called `titan_<name>` (with `mss_clamp`, and for ICMP tunnels) and
`titan_<name>_fwd` (forwarding engine nftables). The only queueing discipline is a token bucket with handle `7474:` on TITAN's own interface, and only
with `rate_limit`; one set by the administrator is refused, not replaced. Settings of TITAN's own interfaces aside, a sysctl is
written only by `titan system`, which the administrator starts.

**Rate limit.** `rate_limit` is applied to the live interface and is not part of its identity (the alias hash), so
changing it, or upgrading from a version without it, never recreates a tunnel. The value means outer packets; the
bucket gets the inner share for full-size packets. Burst: 1 ms, at least 128 KiB. Queue: 100 ms, at least 256 KiB.

**Isolation.** Each tunnel is a supervised task tree: an error or panic is contained, logged, and retried with
jittered backoff (0.5-30 s).

| File | Role |
|---|---|
| `plane/raw.rs` | outer packets of the VIP profiles ICMP, IPIP, TCP, GRE and Bare IP, and of Spoof: headers, packet filter of each worker |
| `catalog.rs` | the nine methods, the six VIP profiles and Spoof: identity, name, stored word, protection, why one is not available. Engine, panel, command line and tests read it |
| `options.rs` | settings of IP tunnels, the source pool, which method takes which setting |
| `plane/` | packets of TITAN UDP and ICMP: queues, joining and cutting (GSO), sessions, SOCKS5; `esp.rs`: keys for the kernel |
| `forward.rs`, `forward/` | forwarded ports of IP tunnels, three engines |
| `host/` | profiles of kernel settings, services, regular checks, iperf3, change log |
| `sys.rs` | the only `unsafe` code (setsockopt, read-only ethtool queries, TUNSETIFF, dup3, signal, reactor registration) |
| `netlink.rs` | rtnetlink client |
| `discover.rs` | routes, addresses, NAT hint, address allocation, conflicts |
| `ping.rs` | peer verification, path MTU |
| `pki.rs` | identities, token, TLS configuration |
| `config.rs`, `ports.rs` | schema, validation, atomic storage |
| `engine.rs`, `status.rs` | supervision, control API, state, logs |
| `reverse/*` | links, sessions, UDP, FEC, congestion control |
| `bench.rs` | benchmark of direct tunnels, by time |
| `diagnose.rs` | read-only bottleneck diagnostics, independent of the engine |

## IP tunnels

| Method | Encapsulated by | Session | Proof before *Connected* |
|---|---|---|---|
| TITAN UDP | TITAN: TUN device, one UDP port | Noise handshake, keepalive 5 s, silent after 20 s | session, then data both ways |
| ESP | kernel: xfrm interface with a number of its own | same handshake inside protocol 50 or on a UDP port, keys to the kernel | session, then data both ways |
| GRE, IPIP | kernel | none | data both ways |
| ICMP | TITAN: TUN device, echo messages | greeting without identity | data both ways |

The proof is a random value of this very check, sent through the inner addresses and answered by the TITAN engine of the other end. Forwarded ports open after it.

**One packet through TITAN UDP.** A worker owns one queue of the TUN device, one socket and one key, with a thread for each direction. The kernel hands over joined TCP segments of up to 64 KB with a
`virtio_net_hdr`; they are cut to the size of the tunnel in the buffer they arrived in, sealed in place and leave with one system call (UDP GSO). The other way: many packets
per call (GRO), opened in place, neighbours of one connection joined again, written once. Without support of the kernel each packet goes alone; `offload` in the status says what is in use,
next to what was asked for. The kernel keeps a connection on one queue, so its packets stay in order. If the second queue cannot be opened, the tunnel runs with those it has.

**Identity of a setting.** Names of files, interfaces and tables come from the tunnel's name; names that would collide after shortening get a part of their SHA-256 instead.
Settings that 0.1.0 does not know are in files of their own (`options/`, `pool/`), so that it still reads the tunnel's file.

**Forwarding engines.** TITAN: listener on Iran, a gate on the inner address of the foreign server. nftables: Iran translates the destination to the inner address and keeps the source inside
the tunnel's network; the foreign server translates to the target and drops everything that is not on its list; both in one table, replaced in one step, removed with the tunnel. HAProxy: a
process per tunnel under TITAN's supervision, with a checked file; a change starts a new process that takes over the listening sockets (`-x`, `-sf`), and the old one stays if the new one fails.

## Reverse session

1. The foreign server dials the tunnel port: TLS 1.3 (or QUIC) with both certificates.
2. It sends `Hello` (version, role, session ID, optional features, enrollment proof on first use); Iran answers `Welcome`.
3. The `control` link carries ping/pong every 10 s; 30 s silence ends the session. `data` links join by session ID.
4. Iran opens a stream per user connection with a 7 byte header; the peer answers one status byte.
   On multiplexed links user data is sent optimistically, so connecting costs no extra round trip.

| Transport | Links | Flow control and limits |
|---|---|---|
| TCP | one TLS connection per user connection, warm pool that grows with demand | kernel TCP |
| WSS Pool / HTTP Upgrade | like TCP, after a WebSocket or HTTP/1.1 upgrade inside TLS | kernel TCP |
| HTTP/2 / gRPC | 4 TLS connections, a stream of HTTP/2 per user connection | HTTP/2 windows, stream limit |
| TCPMux / WSS | 4 TLS connections, yamux streams | yamux windows (256 KiB per stream, growing out of a shared 128 MiB), stream limit |
| HEKATON | one TLS connection per user connection out of a pool, reused; plus one UDP lane | kernel TCP; lane at most ~10 % |
| QUIC | 1 connection, CUBIC. Slow on lossy long paths, prefer RAPTOR there | QUIC |
| RAPTOR | 2-4 connections ("lanes") on separate sockets, own congestion controller (`pace.rs`), optional FEC | QUIC |

**Modes.** `normal` puts a user connection on one link. In `strong` and `max` a connection that has moved more than a first part is spread over up
to 4 or 8 links; numbered blocks are put in order again at the other end, within a fixed buffer. The Iran server chooses, `Welcome` tells the foreign server.

**Balancer** (`balance.rs`). A listener of its own that picks a connected tunnel for each new user and hands the connection to
the same code as an ordinary forwarded port.

**UDP** flows use QUIC datagrams (RFC 9221) on QUIC/RAPTOR: no retransmission, no head-of-line blocking.
On TCP based transports they are framed on a reliable stream. A datagram that does not fit into one packet is sent in two
parts, still as datagrams; one of more than about 2.8 KB goes on the stream. An alpha.1 peer does not understand parts, so
with one the stream is used. Parts also matter for small datagrams: quinn takes some patterns of congestion loss for a path
that no longer carries large packets and uses 1200 byte packets for a minute.
Queues are bounded and drop when full. Drops are counted: `UDP dropped` (a queue in TITAN) and `UDP over limit`
(more offered than the path carries). Until a new flow is confirmed, only its first 64 KiB use the ordered stream.

**Datagram queue** (`fq.rs`). A new connection may send about 20 Mbit/s at 93 ms and doubles that every round trip. What
arrives in the meantime waits in a queue per lane instead of being dropped, for up to 12 round trips (0.5-3 s) and 64 MiB
per tunnel. The backlog leaves at 1.2 times the arrival rate: this is real pacing, which quinn does not have, and keeps
a window that is still doubling from flooding a path that could carry the traffic. If the queue does not empty, the path
is too slow and the tolerated wait shrinks to 50 ms. Flows take turns, so a flood does not displace other flows.

**Send window.** Data accepted from users but not yet acknowledged is limited to 8 congestion windows (1-64 MiB) per
QUIC connection, and the control stream has priority. A session is given up after 30 s without *any* packet from the peer.

**Stream window.** quinn keeps a recycled receive buffer for every stream a peer may open. The foreign server
therefore starts at 256 streams per QUIC connection and adjusts the window to twice the observed concurrency,
up to the configured limits.

## RAPTOR: why QUIC underneath

The specification asks to evaluate standard mechanisms before inventing one. QUIC (RFC 9000/9002) already
provides loss recovery, pacing, congestion control, path MTU discovery, AEAD and replay protection, and `quinn`
implements it with GSO/GRO batching. RAPTOR is therefore a *profile*, not a new wire protocol:
parallel lanes with `SO_REUSEPORT` receive sockets for multicore, its own congestion controller, tuned buffers, and an XOR parity FEC layer
inside encrypted datagrams. FEC repairs one loss per group; groups are interleaved 8 deep because QUIC packs small datagrams
together. It is off by default: it costs at least 1/N bandwidth, more for sparse traffic.

**Congestion control.** quinn paces by window only, so its BBR, which relies on a pacing rate, kept twice the path's
capacity in flight. `pace.rs` keeps the window at the measured delivery rate x minimum RTT, probes for more in one of
eight rounds and drains after it. Loss up to the path's own level is tolerated; heavy loss above it, or ECN marks, reduces
the window at once, and light loss trims it and shortens the probes (a bottleneck with little buffer). Startup pauses as
soon as a queue builds up. While others compete, the share is raised step by step, with a constant part that makes
tunnels converge to equal shares, and lowered when that only causes loss. Lanes share what they learned, so a new or idle lane starts at half the proven rate instead of from zero.

Multipath over different network paths is **not** implemented.

## HEKATON

    user -- Iran engine == TLS link of this user (kernel TCP) ============== foreign engine -- target
                        -- express lane: encrypted UDP, all users together --

**Links** (`hekaton/link.rs`). A user connection takes a link from the pool. Its bytes travel as frames with their offset,
so TCP and lane can deliver parts in any order; the receiver puts them together once. When both directions have
ended the link serves the next user, with a warm congestion window and without a handshake. The sender keeps at most
8 MB open behind a missing burst, which bounds the receiver's memory and rules out a deadlock.

**Express lane** (`hekaton/lane.rs`, `seal.rs`, `erasure.rs`). The first 64 KB after a pause of 100 ms or more go as
datagrams with Reed-Solomon parity according to the measured loss, so a loss usually costs no round trip. The burst
is acknowledged; without that it is repeated, and after three times goes over TCP. Slow paths use smaller bursts: at
most what the link sends in 1/8 s. If nobody's bursts are acknowledged the lane rests. User UDP uses the lane as well, unprotected
like real UDP, and an ordered stream while the lane does not work.

**Sockets** (`hekaton/wide.rs`). Receive windows are opened as far as the measured speed needs, at most 1/32 of the
memory (4-48 MB); unsent data is limited to 1/8 s.

**Accelerator** (`accel/`). TCP congestion control in BPF. All connections between two addresses share one model: rate,
minimum round trip, queue, loss. Once per round trip it sets the total rate and divides it among the busy connections. It learns the
loss that does not depend on its own rate and sends that much more; it gives way when others share the queue. It is started
by its own unit, `titan-accel.service`, and the engine finds it by name.

## Management API

One JSON object per line and connection, `{"op":"status","name":"gre-1"}` ->
`{"ok":true,"data":{...}}`. Operations: version, list, status, create, set, start, stop, restart, delete, token,
bench, logs, catalog, prove, pool, boot, system and others (`src/mgmt.rs`). The `version` answer carries an `api` number.

## Panel and nodes

    browser --TLS 1.3, secret path--> titan-panel (Iran) <--TLS 1.3, both sides pinned-- titan-agent (node)
                                           |                                                  |
                                    /run/titan/control.sock                          /run/titan/control.sock
                                           |                                                  |
                                      titan engine  <============ tunnels ============>  titan engine

* Three programs, three services. The engine does not know the panel or the agent; both use the same local socket as the command
  line. So all three ways of managing see one configuration, and losing panel or agent does not touch a tunnel.
* The panel has one port. The first bytes of the TLS handshake (ALPN) tell nodes (`titan-node/1`) and browsers (`http/1.1`) apart.
* The node calls the panel and answers a fixed list of operations (`src/mgmt.rs`). After an interruption it calls again, with growing
  pauses up to 30 s.
* The panel samples the engine every 2 s while somebody looks, otherwise every 10 s, and writes one row per tunnel, node and server
  every 10 s. Older values are combined into minutes. Counters survive a restart of the panel.
* The database (SQLite) has numbered steps with a way back for each; the program copies the file before it changes it.
* Port rules live in `/etc/titan/rules/NAME.toml`, apart from the tunnel. The engine opens the new listeners before it closes the old,
  and only those that changed.
* A tunnel belongs to its two servers, not to the panel. The panel names it `NAME` if its Iran end is on the panel's server and `NAME@NODE`
  otherwise, and sends each half its own operation; a half that cannot be made takes the other one back.
* Ports of direct tunnels live in `/etc/titan/relay/NAME.toml`, so that alpha.2 can still read the tunnel's own file. `src/forward.rs` hands
  users over to a gate on the inner address of the foreign server.
* A comparison (`src/panel/compare.rs`) makes both halves of a temporary tunnel (`src/lab.rs`), measures through the same listener, tunnel
  and gate a user would take, compares the counters of the tunnel with the bytes received, and removes both halves.
