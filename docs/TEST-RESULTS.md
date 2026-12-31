# Test results of 0.1.13

A line that drops every packet over 1400 bytes was emulated between two servers (`tests/fleet.sh narrow`): 0.1.10 hangs for 40 seconds at *Servers*; 0.1.13 passes 9 of 9, also with a node of 0.1.10. `tests/panel.sh`: 120 of 120.
Only the panel's own connections are covered. Not tested on a real line; the way of the join command over GitHub was not tested.

# Test results of 0.1.8

New is *Find the best tunnel*; protocols and engine are those of 0.1.6. Run on 0.1.8:

| Test | Passed | Failed |
|---|---|---|
| `cargo test` | 177 | 0 |
| `tests/panel.sh` | 120 | 0 |
| `tests/fleet.sh find`, VM: 70 ms round trip, 0.5% loss each way, 40 Mbit/s, all UDP dropped | 12 | 0 |
| `tests/browser.sh find`, `widths`, `work` | 10, 49, 54 | 0 |
| `tests/upgrade.sh`, VM: 0.1.7 to 0.1.8 and back | 34 | 0 |

On the bad line TITAN UDP, ESP and VIP UDP got no connection and were named; TCP was recommended (37 Mbit/s, 81 ms), Raw TCP and WS were the alternatives, and the tunnel made from the advice connected.
Without a limit, between two namespaces of one machine, HEKATON was recommended for downloads in one run and TCP in another while the machine was busy: the advice is about the moment of the test. These are tests of the program, not promises of speed. **Not tested on a real line between two countries.**

# Test results of 0.1.7

0.1.7 changes the installer and what `titan` shows; protocols and engine are those of 0.1.6. Run again on 0.1.7:

| Test | Passed | Failed |
|---|---|---|
| `cargo test` | 170 | 0 |
| `tests/menu.sh` (new), `backup.sh`, `reverse.sh hekaton`, `ip.sh vipudp vip`, `fallback.sh cut tcp hekaton` | 4, 11, 48, 61, 17 | 0 |
| `tests/panel.sh`, three runs | 117, 117, 115 | 0, 0, 2: the test asked for the export before enough minutes were stored |
| `tests/install_ask.py`, VM: *No* changes nothing, first installation with questions, upgrade; then `titan`: address, new password, restart of the panel | all | 0 |
| `tests/upgrade.sh`, VM: 0.1.6 to 0.1.7 and back | 34 | 0 |
| Install and update from GitHub, VM: through a pipe, on a terminal, *No*, unknown version, not root | all | 0 |

# Test results of 0.1.6

| Test, run on 0.1.6 | Passed | Failed |
|---|---|---|
| `cargo test`, `cargo clippy -D warnings` | 170, clean | 0 |
| `tests/fallback.sh loss tcp hekaton ws`: 12 % of the packets of the first tunnel are dropped, new users change after 22 s; the second is cut off, the third takes over; back 85 s after the line is good | 21 | 0 |
| `... loss ws hekaton`, `loss hekaton tcp`: change after 22 to 24 and 16 s | 17, 17 | 0 |
| `... loss udp rawtcp`, `loss vipudp viptcp`, 30 % dropped because error correction repairs less: change after 7 to 16 and 7 s | 17, 14 (without the wait for the return) | 0 |
| `... cut tcp hekaton ws`, `cut udp rawtcp`, `cut vipudp viptcp`: change after 5, 8 and 9 s | 21, 17, 17 | 0 |
| The same with 0.1.5 on the foreign server: `loss tcp hekaton`, `cut tcp hekaton`, `loss vipudp viptcp` | 14, 14, 14 | 0, see below |
| `tests/balancer.sh`, `tests/backup.sh` | 38, 11 | 0 |
| `tests/reverse.sh tcp`, `wss`, `hekaton` | 48 each | 0 |
| `tests/ip.sh udp`, `rawtcp`, `vipudp vip`, `viptcp` | 57, 57, 61, 54 | 0 |
| `tests/forward.sh icmp`, `tests/rules.sh hekaton` | 48, 37 | 0 |
| `tests/legacy.sh` with 0.1.5 as the old end: ICMP and TCP, WS and HEKATON | 14, 14 | 0 |
| `tests/fleet.sh base link failures balance` | 52, 15, 14, 21 | 0 |
| `tests/panel.sh`, `tests/menu.sh` | 117, 17 | 0 |
| `tests/browser.sh work`: add, order, loss limit, the first tunnel stops, remove, a new tunnel with fallback | 54 | 0 |
| `tests/browser.sh widths motion compare`, WebKit | 49, 6, 16, 13 | 0 |
| `tests/upgrade.sh`, VM: 0.1.5 to 0.1.6 and back, broken packages, a rollback with a loss limit set, GRE without a lost echo | 36 | 0 |

One run of `loss vipudp viptcp` with 0.1.5 at the other end changed only after 52 s instead of within 45: error correction kept the loss just below the limit of 5 %. The next run took 7 s; the
test now drops 40 %.

`tests/upgrade.sh` found a real fault before the release: going back to 0.1.5 with a loss limit set went through, and the ports of that balancer stayed closed. Now the rollback stops and says what to do.

WebKit: in one of four runs the page Ports was 8 pixels too wide at 390 px while its cards were still moving in, and one of three runs started at the same time ended because the browser hung. The other runs were clean.

**Not done:** a real line, real blocking, a real server. The kernel methods GRE, IPIP and ESP have no run of their own as first tunnel of a fallback.

# Results of 0.1.5

0.1.5 changes the sign-in page only. The engine, the node agent and the backend of the panel are those of 0.1.4 apart from the version number, so their long suites were not run again; see the
results of 0.1.4 below.

| Test, run on 0.1.5 | Passed | Failed |
|---|---|---|
| `cargo test`, `cargo clippy -D warnings` | 166, clean | 0 |
| `tests/panel.sh`, `tests/menu.sh` | 117, 17 | 0 |
| `tests/browser.sh work`: wrong password, show the password, sign in while the tab is left, sign in again, reduced motion, and all pages as before | 50 | 0 |
| `tests/browser.sh widths`: also the sign-in page with a long password at every width | 37 | 0 |
| `tests/browser.sh motion`, WebKit | 6, 13 | 0 |
| `tests/upgrade.sh`, VM: 0.1.4 to 0.1.5 and back, broken packages, GRE without a lost echo | 32 | 0 |

**Not done:** password managers of real browsers, Safari on a real iPhone, a real server.

# Results of 0.1.4

| Test, run on 0.1.4 | Passed | Failed |
|---|---|---|
| `cargo test`, `cargo clippy -D warnings` | 166, clean | 0 |
| `tests/fec.sh vipudp`, `udp`: real loss on the path, data intact, repaired packets counted, off, strong, clean line adds nothing | 18, 18 | 0 |
| `tests/fec.sh vipudp OLD`: 0.1.3 at the other end, works without error correction | 6 | 0 |
| `tests/mtu.sh vipudp`, `udp`: the path gets narrower without a message and wide again while the tunnel runs; a chosen MTU stays | 10, 10 | 0 |
| `tests/backup.sh`: UDP is blocked between the servers, new users go over TCP after 12 s, back when the block is gone | 11 | 0 |
| `tests/balancer.sh`, with the new strategies | 38 | 0 |
| `tests/ip.sh` with each of the six VIP profiles | 54 each | 0 |
| `tests/ip.sh udp`, `udp nft`, `rawtcp`, `icmp`, `vipudp vip` | 57, 64, 57, 54, 61 | 0 (flow offload not on this kernel: skipped) |
| `tests/reverse.sh tcp`, `wss`, `hekaton` | 48 each | 0 |
| `tests/ip.sh gre`, `ipip`, `esp` (kernel methods), VM with Linux 6.8 | 50, 50, 55 | 0 |
| `tests/vip-beside.sh`, VM | 18 | 0 |
| `tests/legacy.sh` with 0.1.3 as the old end: ICMP, TCP, WS, HEKATON, one end new, both new, and back | 24 | 0 |
| `tests/fleet.sh base link ip failures balance cli` | 52, 15, 41, 14, 21, 16 | 0 |
| `tests/panel.sh`, `tests/menu.sh` | 117, 17 | 0 |
| `tests/browser.sh work widths motion`, WebKit | 47, 31, 6, 13 | 0 |
| `tests/browser.sh compare`: twelve protocols tested one after another from the page | 16 | 0 |
| `tests/upgrade.sh`, VM: 0.1.3 to 0.1.4 and back, broken packages, a rollback with a setting 0.1.3 does not know, GRE without a lost echo | 34 | 0 |

In one of two WebKit runs the page System was one pixel too wide at 768 px while it was still moving; the next run was clean.

Found by these tests and corrected: a backup made from the panel was connected, but the foreign server had not been told to accept its ports. The browser test now demands that, and a second one
makes a backup fail half-way and compares with the state before. The suites of the engine, the VM and the fleet ran on the build before this correction, which concerns `src/panel/backup.rs` only.

**Not done:** a real network, a line that really loses packets, a real block by a provider, ARM hardware (compiled only), a run longer than some minutes.

# Results of 0.1.3

0.1.3 adds the category VIP. What it touches was run again; everything else below is the result of the version named there.

| Test, run on 0.1.3 | Passed | Failed |
|---|---|---|
| `cargo test`, `cargo clippy -D warnings` | 157, clean | 0 |
| `tests/ip.sh` with each of the six VIP profiles: make, connect, data inside, ports, access list, offload off, peer gone and back, restart, delete | 54 each | 0 |
| `tests/ip.sh PROFILE vip` with each of the six: three ciphers, encryption off, ends that differ, own PSK, health port, tuning profiles, heartbeat, no automatic reconnect, two tunnels beside each other | 61, ICMP 64 | 0 |
| `tests/ip.sh viptcp nft`; `rawtcp`; `udp`; `icmp` | 61, 57, 57, 54 | 0 (flow offload not on this kernel: skipped) |
| `tests/fleet.sh link ip failures compare paths cli` | 15, 39, 14, 25, 14, 16 | 0 |
| `tests/legacy.sh` with 0.1.2 as the old end: ICMP, TCP, WS, HEKATON, one end new, both new, and back | 24 | 0 |
| `tests/panel.sh`, `tests/menu.sh` | 117, 17 | 0 |
| `tests/browser.sh work widths motion`, WebKit | 44, 31, 6, 13 | 0 |
| `tests/browser.sh compare`: twelve protocols tested one after another from the page | 16 | 0 |
| `tests/vip-beside.sh`, VM with Linux 6.8: Direct and VIP of GRE, IPIP and ICMP at the same time between the same two servers | 18 | 0 |
| `tests/upgrade.sh`, VM: 0.1.2 to 0.1.3 and back, broken packages, a rollback with a VIP tunnel, 1535 echoes over GRE during the upgrade, none lost | 33 | 0 |
| All six VIP profiles under the installed, sandboxed service, VM; host-wide kernel settings compared before and after | connected, unchanged | 0 |

0.1.2 refuses a configuration with a VIP tunnel and names it (`check-config`), so a rollback stops before anything is changed. Settings and secrets of VIP are files with mode 600.

**Not done with VIP:** a real network, a server behind a provider's firewall, ARM hardware (compiled only), a run longer than some minutes.

# Results of 0.1.2


0.1.2 adds Raw TCP and the new look of the panel. Only what these two touch was run again; everything else below is the result of 0.1.1.

| Test, run on 0.1.2 | Passed | Failed |
|---|---|---|
| `cargo test`, `cargo clippy -D warnings` | 153, clean | 0 |
| `tests/ip.sh rawtcp` / `rawtcp nft` / `udp` | 57 / 64 / 57 | 0 (flow offload not on this kernel: skipped) |
| `tests/fleet.sh ip` / `mixed`: Raw TCP made through the panel; a node of alpha.8 says "Upgrade required" | 39 / 12 | 0 |
| `tests/fleet.sh cli`; `tests/legacy.sh` with 0.1.1 as the old end: TCP, WS and HEKATON, one end new, both new, and back | 16, 19 | 0 |
| `tests/panel.sh`, `tests/menu.sh` | 117, 16 | 0 |
| `tests/browser.sh work compare widths motion`, WebKit | 43, 16, 31, 6, 13 | 0 |

Raw TCP in the lab (one machine, both ends, no loss): one connection 4.4 Gbit/s down and 3.6 up through the TITAN engine, eight connections 4.3. That is the limit of the processor there, not a
promise for a line. **Not done with Raw TCP:** a real network, ARM (compiled only), a lossy path, a run longer than some minutes, the virtual machine with systemd.

# Results of 0.1.1

Three things are kept apart: **compiled**, **run on that architecture**, **run on a real network**.

| | amd64 | arm64 |
|---|---|---|
| Compiled, locked (`cargo ... --locked`) | yes | yes |
| Run | yes: Linux 6.18 (namespaces) and Ubuntu 24.04 with Linux 6.8 (virtual machine, systemd) | yes, **emulated processor only**: Ubuntu 24.04, Linux 6.8, HEKATON and TITAN UDP with 50 MB intact through a port; no ARM hardware |
| Real network between two countries | **no** | **no** |

All labs are short and local. No external server was contacted, the reference's programs were not run.

## Results

| Test | What | Passed | Failed |
|---|---|---|---|
| `cargo test` | library 136, panel 17 | 153 | 0 |
| `cargo clippy -D warnings` | all targets | clean | - |
| `tests/ip.sh udp` / `icmp`, host | make, connect, TCP and UDP inside, ports, access list, settings, offload off, peer gone and back, restart, delete, others untouched | 57 / 54 | 0 |
| `tests/ip.sh udp nft` / `haproxy` / `socks` | the forwarding engines and SOCKS5 | 64 / 57 / 47 | 0 (flow offload not on this kernel: skipped, tested on the VM) |
| `tests/ip.sh gre` / `ipip` / `esp`, VM | the same for the kernel methods | 50 / 50 / 55 | 0 |
| `tests/ip.sh gre nft` / `esp nft` / `udp nft`, VM | nftables with flow offload | 29 / 31 / 31 | 0 |
| `tests/host.sh`, VM | the package under the sandboxed service: five IP methods, no kernel setting changed, profiles and restore, forwarding, engines, services, removal | 31 | 0 |
| `tests/upgrade.sh`, VM | 0.1.0-alpha.8 to 0.1.1 and back, broken packages, GRE keeps passing (1250 echoes, none lost) | all | 0 |
| `tests/legacy.sh` | ten old kinds, one end alpha.8 and one end 0.1.1, then both, then back; files unchanged; no new ones | 60 | 0 |
| `tests/fleet.sh base link balance cli` | panel with four nodes | 52, 15, 21, 16 | 0 |
| `tests/fleet.sh ip failures compare paths` | the methods through the panel, failures and cancel, Connection Tests, several paths | 38, 14, 25, 14 | 0 |
| `tests/fleet.sh mixed` | a node of alpha.8: "Upgrade required", others not affected | 12 | 0 |
| `tests/browser.sh work compare widths motion`, WebKit | panel in Chromium and WebKit; 360, 390, 430 to 1440 px | 43, 16, 31, 6, 13 | 0 |
| `tests/reverse.sh tcp / wss / hekaton` | the three reverse protocols | 48 / 48 / 48 | 0 |
| `hekaton authorize strangers forward rules balancer spread restart ratelimit edit resources` | HEKATON, pairing, foreign guests, ports, balancer, modes, restarts, limits, resources given back | 19, 42, 12, 48, 74, 30, 6, 6, 14, 1, 5 | 0 |
| `panel.sh`, `menu.sh` | panel service, terminal menu | 118, 16 | 0 |

Some lines ran on builds a few corrections before the last one; what was corrected is below, and the test that found it was run again. Counts of `ip.sh` on the VM are from before the case
"offload off" was added; that case concerns TITAN UDP and ICMP only.

## Acceptance list

| | Result |
|---|---|
| A nine places, no old kind through a side door | passed: catalog tests, `cli`, `ip`, `legacy.sh`. Raw TCP and Reverse TCP have separate ids and are never exchanged |
| B old configurations, way back with backup | passed: `legacy.sh`, `upgrade.sh` |
| C each usable method | passed for 5 of 6 IP methods and 3 reverse; Raw TCP blocked then, works since 0.1.2 |
| E queues, GSO, engines before and after | `docs/PERFORMANCE-REPORT.md` |
| F panel and CLI, narrow screens, long errors, single choice, cancel | passed |
| G interoperation with other products | **not done**; no method is called compatible |
| H existing tests, locked build | passed; new architecture and network separated above |

## Faults found by these tests, corrected

* `offload=false`: almost no data passed.
* Start with the server for HAProxy and danted on Debian and Ubuntu was refused inside the service's sandbox.
* A measurement straight after the connection failed while HAProxy was still starting.
* While comparisons waited, the panel named the number of paths as the number of comparisons.
* The change log did not say what had been changed; the winner card and the page head shared a style.
* Older test scripts made kinds that can no longer be made; they use the three reverse protocols now.

## Not tested

Real servers and distances; ARM64 hardware; other distributions than Ubuntu 24.04 for the service (22.04 and Debian 12 had alpha.8 and the same installer); a real Dante configuration; network cards;
ESP behind NAT (not supported); interoperation with the reference; anything longer than minutes.
