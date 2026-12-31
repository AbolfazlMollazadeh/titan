# Tests

    cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check

The integration tests need root, iproute2, python3 and netcat. They run in private network namespaces and do not
touch the host's interfaces. Set `TITAN_BIN` to test a specific binary.
Protocols of older versions can only be created by a build with `--features legacy-create`; it exists for these tests and is never shipped.

| Script | Covers |
|---|---|
| `tests/ip.sh METHOD [base\|nft\|haproxy\|socks]` | the IP tunnels of 0.1.1 between two namespaces: creation, proof, payload both ways, TCP and UDP, ports, access list, lost peer, changed address, pool, names, MTU, restart, removal without leftovers, speed |
| `tests/direct.sh [TRANSPORT...]` | all direct transports, MTU, iproute2 interoperability, crash, rollback, conflicts, loss |
| `tests/routeros.sh IF LOCAL4 ROUTER4 LOCAL6 ROUTER6` | seven transports against a real RouterOS 7. **Changes the router**, lab only |
| `tests/reverse.sh TRANSPORT` | pairing, authentication failures, TCP/UDP integrity, policy, conflicts, recovery. `SRV=fd50::1`: over IPv6 |
| `tests/hekaton.sh [LOSS]` | HEKATON: express lane, garbage and forged traffic, UDP blocked, outages, killed peer |
| `tests/longfat.sh` | HEKATON at 300 ms, 400 Mbit/s and 3 % loss: four downloads of 120 MB intact |
| `tests/accel.sh ARCHIVE [OLD]` | **changes the machine**: accelerator on request only, reload, rollback, uninstall. Disposable VM only |
| `tests/authorize.sh TRANSPORT [OLD_BINARY]` | target ports: deny by default, token, migration, rollback and mixed versions |
| `tests/fair.sh A B [RATE BUFFER LOSS]` | two competing transfers over an emulated 93 ms path (measurement, no pass/fail) |
| `tests/diagnose.sh` | `titan diagnose` changes nothing and names injected bottlenecks |
| `tests/nat.sh` | reverse transports behind masquerading NAT, direct transports behind 1:1 NAT |
| `tests/loss.sh LOSS DELAY` | reverse transports with loss, delay and reordering |
| `tests/wan.sh` | reverse transports over an emulated 93 ms path: overload, stream windows, UDP loss, keepalive |
| `tests/ratelimit.sh [TRANSPORT...]` | `rate_limit`: accuracy, live change, foreign qdisc, adoption |
| `tests/edit.sh TRANSPORT [SECONDS]` | edits while the peer is connecting |
| `tests/restart.sh` | rapid restarts of every reverse transport |
| `tests/resources.sh TRANSPORT CONNS ROUNDS` | idle footprint, many connections, leaks |
| `tests/soak.sh MINUTES` | continuous load on all reverse transports at once |
| `tests/fallback.sh loss\|cut FIRST SECOND [THIRD]` | the first tunnel loses packets or is cut off: who takes over, when, and the way back; `OLD=` an older foreign end |
| `tests/balancer.sh` | one port over several tunnels: strategies, weights, failure of a tunnel, changes under load |
| `tests/spread.sh [ROUNDS]` | modes strong and max: transfers that end just when more links join |
| `tests/menu.sh` | what `titan` shows, through a pseudo terminal |
| `tests/install.sh ARCHIVE before\|after` | **changes the machine**: installer, reboot, upgrade, rollback, uninstall. Disposable VM only |
| `tests/upgrade.sh OLD NEW` | **changes the machine**: upgrade under traffic, adoption of the kernel tunnel, migration, rollback. Disposable VM only |
| `tests/legacy.sh OLDBIN [TRANSPORT...]` | tunnels of an older version: old and new ends mixed, both new, back again; files unchanged |
| `tests/host.sh ARCHIVE` | **changes the machine**: IP methods under the real service, kernel profiles, engines, services, removal. Disposable VM only |
| `tests/perf-ip.sh METHOD ENGINE [KEY=VALUE...]` | speed and processor time with one changed setting (measurement, no pass/fail) |
| `tests/rules.sh TRANSPORT` | port rules: add, edit, off, delete, conflicts, users of other rules stay |
| `tests/panel.sh` | panel and agent on two emulated servers: sign-in, attacks, nodes, rules, outages, observation, database steps |
| `tests/fleet.sh [STAGE...]` (`base ip link balance compare paths failures cli mixed find`; `find` puts a bad line with blocked UDP between two servers, ten minutes) | one panel, two Iran and two foreign servers: tunnels between nodes, ports, comparison, MTU, failures, command line |
| `tests/forward.sh TRANSPORT` | forwarded ports of a direct tunnel: payload both ways, loopback services, limits, loss of the peer |
| `tests/browser.sh OUTDIR PART` | the pages with real servers behind them. `work`, `find`, `compare`, `widths`, `motion`: Chromium. `webkit`: WebKitGTK |
| `tests/pair.sh ARCHIVE IRAN_IP NODE_IP` | **changes the machines**: the whole product on two disposable machines |
| `tests/profile.sh TRANSPORT [OUT]` | speed, CPU, memory, descriptors before, during and after load, killed users, reconnects; about 45 s |
| `tests/bench-reverse.sh`, `tests/bench-direct.sh` | single-host throughput, for relative comparison |
| `benchmark.sh ADDRESS [SECONDS] [PORT]` | iperf3 throughput and CPU cost against your own peer |

`tests/fastsim.c` does the same for several Gbit/s: TCP segments cross it in bundles, as with a real network card.
`tests/netsim.c` emulates a long path (delay, rate, buffer or policer, loss) in userspace between two namespaces and
counts every packet and byte, by cause of loss. It needs no kernel module.

The kernel needs the ip_gre, ip6_gre, ipip, sit and ip6_tunnel modules for the direct tests and sch_netem plus nftables for loss and NAT.
