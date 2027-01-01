# Changelog

## 0.1.21 - EXPERIMENTAL, NOT PRODUCTION READY

* **TITAN FUSION**, a new Direct method: one tunnel that uses ESP, AH, GRE, L2TP and ICMP at the
  same time. Both servers send small probes on every path and tell each other what arrived. A path
  that is blocked, also in one direction only, is left within a fraction of a second and used
  again when it is back; the tunnel stays connected as long as one of the five passes.
    * Every connection keeps to one path, so that its packets stay in order; different
      connections use different paths. A path that is more than 15 ms slower than the best, or
      that loses more than the others, is kept in reserve.
    * Parity packets travel on another path than the packets they repair. When there is little
      traffic every packet has one, and small packets of UDP (calls, games) are sent twice.
    * `titan status NAME` and the panel show each path: in use, ready, resting or down.
    * In the menu: *Make a tunnel*, *Direct*, **2**. In the panel: *Direct*, *TITAN FUSION*. The
      number behind the other methods of the menu went up by one. Both servers need 0.1.21.
    * Keys and encryption are those of TITAN UDP. It is not a disguise, and it does not add up the
      speed of the five protocols: they share one line.

## 0.1.20 - EXPERIMENTAL, NOT PRODUCTION READY

* **Protocol scan**, in the menu under entry **0** and as `titan protoscan PEER_IP`: run on both
  servers, it shows in half a minute which of 24 IP protocol numbers the line lets through in each
  direction. Besides those TITAN has tunnels for it tries WESP, ENCAP, 94, IPX-in-IP, Ethernet,
  NSH, Homa, 253 and 254; `--routing` adds VRRP, PIM, RSVP, EIGRP, OSPF and IS-IS. Both servers
  need 0.1.20. It makes no tunnel; the numbers without one are marked.

## 0.1.19 - EXPERIMENTAL, NOT PRODUCTION READY

* **Ten more Direct methods**, for lines that let only some IP protocols through: AH (51),
  EtherIP (97), L2TP (115), 6in4 (41), SCTP (132), DCCP (33), IPComp (108), UDP-Lite (136),
  HIP (139) and MPLS-in-IP (137). Each carries the encrypted packets of TITAN UDP behind a
  well-formed header of that protocol; they work between two TITAN servers only and need no open
  port. In the menu, the panel and `titan create`. Both servers need 0.1.19.
* **The connection test tries them too**, twenty paths in about a minute. Both servers need
  0.1.19 for it; an older version is not understood.
* Fixed: the bandwidth probe of the connection test counted as arrived packets, so a line with
  losses could be shown as 100 % and GOOD.
* *Compare* and *Find the best tunnel* leave the ten out unless they are chosen by name.

## 0.1.18 - EXPERIMENTAL, NOT PRODUCTION READY

* **Find the best tunnel** stays as it was: TITAN tries the protocols between your two servers
  and recommends one, with its reasons.
* **A clearer menu.** The main menu is grouped into *Tests*, *Tunnels* and *Server*, with a
  short note beside every entry; the connection test stays entry **0**.
* **The connection test covers more paths.** It now also tries the Reverse WS and HEKATON
  paths - ten paths in all - and after the protocol checks each path that passed gets a short
  bandwidth probe, both ways at once, shown as DOWN/UP Mbps in the table. It is a quick guide,
  not a promise of speed.

## 0.1.17 - EXPERIMENTAL, NOT PRODUCTION READY

* **Find the best tunnel** stays as it was: TITAN tries the protocols between your two servers
  and recommends one, with its reasons.
* **A tidier menu.** The connection test is now entry **0** on the main menu. Creating a tunnel
  asks for the tunnel port and the forwarded ports separately, and for the mode, with the same
  choices and defaults as the web panel.
* **A second tunnel to the same server no longer collides with the first.** It takes the next
  free inner subnet, tunnel port and key slot by itself.
* **Nodes ride out short interruptions.** A brief silence no longer drops the management
  connection, reconnection is quick, and the panel shows *Reconnecting* instead of dead.
  Tunnels keep running while a node is away.
* Creating a tunnel in the panel no longer hangs at the *Servers* step waiting for a server
  that does not answer; it moves on and the settings check reports the exact problem.
* Tunnels made from the command line also show in the web panel, where they can be edited,
  started, stopped and speed-tested.

## 0.1.16 - EXPERIMENTAL, NOT PRODUCTION READY

* **A tunnel from the menu now takes one code.** *Tunnels* asks where you are: on the Iran server
  you choose the method and get a code; on the foreign server you paste it, and it connects. Works
  for every method, also those without keys (GRE, IPIP, ICMP). A code that was not copied completely is refused.
* **ESP no longer needs UDP.** Its key exchange travels inside IP protocol 50 like the data, and
  only falls back to the UDP port. Before, ESP stayed in *Waiting* on lines that block UDP. Both
  servers need 0.1.16 for that; with an older one it goes on over UDP.
* **Connection test in the menu** and as `titan conntest PEER_IP`: run on both servers, it shows
  which of eight protocols the line lets through in each direction, latency, and the methods that suit.
* *My tunnels* has ping and speed test.

## 0.1.15 - EXPERIMENTAL, NOT PRODUCTION READY

* **The CLI tunnel menu is now organised by family, like the web panel's own groups.** Creating a
  tunnel first asks Reverse, Direct, VIP or Spoof, then the method inside it, each with a one-line
  note. The manager also gained *Restart* and *Ports: list and add*, next to create, status and
  logs, start, stop and delete. Same engine as the panel; a tunnel made here is managed here.

## 0.1.14 - EXPERIMENTAL, NOT PRODUCTION READY

* **The `titan` menu is now a full tunnel manager, next to the web panel.** On the Iran
  server, a node and a plain server alike, a *Tunnels* entry lists the tunnels and can
  create, show (status and recent logs), start, stop and delete them from the command line.
  Creating still walks through the protocol, ports and addresses and prints the ready command
  for the foreign server. The panel is unchanged; a tunnel made here is managed here (it shows
  in `titan list`, not in the panel's own list).

## 0.1.13 - EXPERIMENTAL, NOT PRODUCTION READY

* **The menu of `titan` can now build a tunnel from the command line.** It is for a foreign
  server the panel cannot reach, as on a line that lets only some protocols through: it asks for
  the protocol (VIP ICMP, Spoof, TITAN UDP, Raw TCP, Reverse, or any other), the ports and the
  addresses, makes the Iran end, and prints the ready command for the foreign server. Everything
  the panel does is unchanged; this is only a way in when the panel's own path to the node is blocked.

## 0.1.12 - EXPERIMENTAL, NOT PRODUCTION READY

* **New tunnel no longer hangs at *Servers* on paths that swallow large packets.** The
  panel and its nodes talk in small segments. Updating the panel is enough.
* A node that was removed from the panel and keeps calling no longer locks its server
  out (error 429 of the join command).
* The join command shows its progress, gives up on a stalled download and then takes the
  same package from GitHub, checked against the panel's checksum.
* `titan node join` and the installer also take the whole command where a code is asked for.

## 0.1.11 - EXPERIMENTAL, NOT PRODUCTION READY

* The experimental Direct protocol can now also be created from the command line
  (`titan create`); it checks the settings and prints the matching command for the
  other server.
* A node that already belongs to a panel is no longer silently taken over when a
  join command from another panel is run on it; moving it on purpose needs
  `--force`. Rejoining the same panel keeps its identity.
* A temporary lockout after failed node connections is cleared once the node is
  recognised, and dropped node connections are written to the panel log.
* In the panel, the Advanced section of a new tunnel is collapsed by default.
* *Find the best tunnel*, as in 0.1.10.

## 0.1.10 - EXPERIMENTAL, NOT PRODUCTION READY

* The experimental Direct protocol gained more packet shapes, chosen in the panel.
* *Find the best tunnel*, as in 0.1.9.

## 0.1.9 - EXPERIMENTAL, NOT PRODUCTION READY

* *Find the best tunnel*, as in 0.1.8, with the full release notes; also a new
  experimental Direct protocol. No other functional change from 0.1.8.

## 0.1.8 - EXPERIMENTAL, NOT PRODUCTION READY

* **New protocol Spoof** (Direct, `ip.spoof`), after ParsaKSH/spoof-tunnel: the sealed
  packets of TITAN UDP in UDP datagrams whose source address is forged, mutually, to the
  real address of the other server. The forged addresses of both ends are set per tunnel
  (`spoof_ips`, `peer_spoof_ips`, several in turn, `spoof_port`); encryption, error
  correction, fallback and port forwarding are those of TITAN UDP. Both servers must be
  able to send spoofed packets. It is made by hand in the panel or with `titan create`;
  *Find the best tunnel* does not try it, because a test cannot invent the addresses.
* **Find the best tunnel.** Say what the tunnel is for (everyday, downloads, games and calls, small server). TITAN looks at the hardware of both servers, really tries the protocols between them, tries the best three again and recommends one, with its reasons and two alternatives.
  *Install this tunnel* makes it with the very settings that were tested, and the next ones as its fallback. On the pages Overview, Tunnels and Tests and at the start of *New tunnel*.
* Hardware decides how the tunnels are set up (links, profile, cipher); which protocol is best is decided by the measurement alone. Tunnels without encryption are tried only on request.
* Tests show how busy the CPU of the busier server was.
* A foreign server with an older version works; update it too, so that its hardware and CPU use are known.

## 0.1.7 - EXPERIMENTAL, NOT PRODUCTION READY

* **Everything is in the web panel.** The long menu of `titan` is gone. It shows the address of the panel and has only what cannot be done there: new password, restart of the panel, update, removal.
* **One line installs and updates**: `install.sh` started from GitHub gets the latest release, checks it and sets up the panel, or makes a backup and updates.
* The installer no longer asks which of six kinds to install. The panel has the command for updating.
* Tunnels, protocols and settings are the same as in 0.1.6; both versions work together. The `titan` commands for scripts are kept (`docs/CLI.md`).

## 0.1.6 - EXPERIMENTAL, NOT PRODUCTION READY

* **Fallback for Reverse, Direct and VIP.** If a tunnel is cut off **or loses more packets than allowed**, new users go over the next protocol by themselves, for example TCP, then HEKATON, then WS.
  Up to four protocols in an order of your own and a loss limit (5% unless changed). A switch when a tunnel is made, *Add fallback* and *Remove fallback* in the menu of an existing one. Replaces *Add a backup protocol*.
* They return after a quiet minute. If the tunnel fails again soon the wait doubles, so that users are not thrown to and fro.
* **Packet loss of Reverse tunnels is measured**, in both directions: from what their TCP connections send again. Direct and VIP are measured with small probes inside the tunnel.
* A Reverse tunnel whose control connection is silent for 9 seconds gets no new users where another tunnel can take them.
* The balancer and the overview name the tunnel in use and the reason. `titan balancer save ... --strategy failover --max-loss 5`.
* **A new VIP page.** It asks first what the tunnel is made for (Everyday, Full power, Quick, Light); the rest is filled in, and *More settings* is sorted by subject. The profile BIP is called Bare IP.
  Setting names in files and in `titan set`, and all existing tunnels, are unchanged.
* The dialog *New tunnel* uses the full width of a phone.
* **A rollback checks the balancers too.** It stops with an explanation if the older version could not read one; before, its ports would have stayed closed.
* Foreign servers with 0.1.5 go on working; update them too, so that the loss of downloads through Reverse tunnels is seen.

## 0.1.5 - EXPERIMENTAL, NOT PRODUCTION READY

* **New sign-in page.** The drawing of the tunnel stands above the fields, and the edge of the fields is a thread that gives way under what is typed. A right password is thrown into the tunnel
  and the panel opens; a wrong one falls out of the page, with the reason below. The password can be shown, and Caps Lock is named. A touch or a key skips the drawing; with *reduced motion* there is none.
* Nothing else changed: engine, tunnels, node agent and API are those of 0.1.4. Nodes with 0.1.4 need no update.

## 0.1.4 - EXPERIMENTAL, NOT PRODUCTION READY

* **Error correction** for TITAN UDP and all VIP profiles: repair packets (Reed-Solomon) bring back what the line loses, without waiting a round trip. *Automatic* measures the loss, adds only
  what is needed and nothing on a clean line. Active when both servers have 0.1.4; with a 0.1.3 server at the other end the tunnel works as before, without it. Setting `error_correction`: auto, strong, off.
* **Backup protocol.** *Add a backup protocol* in the menu of a tunnel builds a second tunnel with another protocol beside it and puts both behind one balancer. If one protocol is blocked,
  new connections go over the other, and back when it returns. If building it fails, everything is put back as it was.
* **Balancers choose by quality:** new strategies *Best quality* (round trip, jitter and loss together), *Least packet loss* and *Most speed per user* (from the real traffic, no test traffic).
  A tunnel that stops to answer gets no new users even before it is given up.
* **The MTU follows the path.** Automatic MTU is measured again every 30 minutes and at once when large packets stop to pass. A chosen MTU is left alone.
* **Kernel settings that hold the speed back** (cubic, small buffers) are named on the overview, with what would change, one button to fix it and one to take it back. Nothing is changed without that button.
* **A calmer panel.** Five entries in the bar, Balancers beside Ports, everything about a server in *System*. Lists show what differs from the usual; the rest is one click away. Nothing was removed.

## 0.1.3 - EXPERIMENTAL, NOT PRODUCTION READY

* **New category VIP** beside Reverse and Direct: ICMP, IPIP, UDP, TCP, GRE and BIP. One encrypted IP tunnel engine of TITAN in six outer forms,
  with its own check of the connection, three ciphers, an optional extra secret, tuning profiles and socket settings. Both ends must be TITAN 0.1.3.
* **New tunnel** starts with the category. VIP then has one page with everything filled in, and *Advanced Settings* behind a click.
* VIP in the menu, `titan create`, `set`, Connection Tests, port forwarding (TITAN, nftables, HAProxy), statistics, logs, backup and the API.
* Existing Direct and Reverse tunnels, their files and their formats are unchanged.
* Documentation corrected: the nftables engine can be **much slower** than the TITAN engine on a long line that loses packets (`docs/PERFORMANCE-REPORT.md`).

## 0.1.2 - EXPERIMENTAL, NOT PRODUCTION READY

* **Raw TCP (method 05) works.** An encrypted IP tunnel over real TCP connections on one port, for networks that block or slow down UDP. Same keys, proof of data, settings and forwarding
  engines as TITAN UDP. It is TITAN's own format: no imitation of packets, no made-up addresses. Both servers need 0.1.2.
* **New look of the panel:** black, one accent red, the drawing of the connection, softer motion. The red cord takes it from black to light. No function was removed; some moved into a menu
  (Restart, Share, Settings of a port) or behind *Details* and *Options*.
* Fixed: a Reverse tunnel with a name and port typed by hand was refused with "Something has changed on the servers" when more than a second passed before *Create tunnel*.
* Nothing else changed. Existing tunnels, ports, nodes and settings stay as they are.

## 0.1.1 - EXPERIMENTAL, NOT PRODUCTION READY, and incomplete: method 05, Raw TCP, has no engine

Program and package carry the same number now; HEKATON has no version of its own any more. Archives are called `TITAN-v0.1.1-...`; `titan update` of every older version takes them.

Methods

* Nine methods in two groups everywhere: TITAN UDP, ESP, IPIP, GRE, Raw TCP (not available, with the reason), ICMP; TCP, WS, HEKATON. All others can no longer be created or tested.
  Existing tunnels go on as **Legacy** and can be moved to one of the nine, with a preview and a way back.
* New: **TITAN UDP**, an encrypted IP tunnel over one UDP port, and **ESP**, standard IPsec in the kernel with keys renewed every three minutes.
* ICMP was rewritten: several queues, checks of integrity and direction, no automatic answers of the kernel that double the traffic.
* An IP tunnel is *Connected* only after data has passed in both directions. New states Preparing, Verifying, Degraded, Reconnecting.
* Settings for both ends: role, mode (Throughput, Gaming, Throughput-Gaming), workers, busy polling, name of the interface, network card, list of source addresses, fixed source, learning the client's address, SOCKS5 proxy.
* Two more engines for the ports of IP tunnels: nftables with optional flow table, and HAProxy.

Tests

* Four winners: download, upload, round trip, balanced. 5 seconds per direction by default. Further tests wait in a queue.

Server

* Profiles Fast, Balance and Latency for kernel settings, only on request, with preview, memory of the values before and a way back.
* Control of HAProxy, danted and sockd; regular loss check; iperf3 through a tunnel; live monitor in the terminal; change log.
* `titan update ARCHIVE --check` is a dry run. `titan update --rollback --old-config` goes back when the old version cannot read the present configuration.

Panel

* New assistant, tunnel page with stored and active settings of both ends, pages Services and License, light look.

## 0.1.0-alpha.2.hekaton.8, containing HEKATON 0.1.0-alpha.8 - EXPERIMENTAL, NOT PRODUCTION READY

Speed

* Three modes for reverse tunnels: normal, strong and very strong. A large transfer of one user runs over up to 4 or 8 links at once, which helps where every
  single connection is limited or loses packets. More processor, memory and connections in return (`docs/MODES.md`).
* QUIC no longer collapses on a path with loss: its connections use the congestion control of TITAN instead of CUBIC.
* TCPMux and WSS: the receive window of a user connection goes on growing on a path with loss, so a single download is not held at its first size.
* The page of a tunnel can say what limits real users: their line, the way between the servers, a processor, a device or the service.

Fixed

* A foreign server that died while it was opening many links could be locked out by its own Iran server for up to a minute. Now it is back at once.

New

* Balancers: one public port over several tunnels, also with different protocols and foreign servers. Five strategies, weights, users and rates per
  tunnel; in the panel, the menu and as `titan balancer`.
* Reverse protocols HTTP/2, gRPC, HTTP Upgrade and WSS Pool. Direct protocols WireGuard (encrypted), VXLAN and GENEVE. 21 in all.
* Connection Tests: 10 seconds to 5 minutes per direction, every step of the real tunnel is shown live, one connection alone is measured as well, and the mode can be chosen.
* Panel: a new tunnel shows both servers finding each other and connecting; numbers, pages and the navigation move smoothly. All of it respects *reduced motion*.

Works together with alpha.7. Modes, balancers and the new protocols need alpha.8 on the servers that use them; the panel says so.

## 0.1.0-alpha.2.hekaton.7, containing HEKATON 0.1.0-alpha.7 - EXPERIMENTAL, NOT PRODUCTION READY

Fixed

* UDP of users through TCP, TCPMux and WSS tunnels lost up to 17 % at 200 Mbit/s on a path without loss, while the stream was starting or waiting. Such
  datagrams now wait for a limited time and leave at a limited rate.
* A connection that waits for data no longer holds copy buffers: 35-86 % less memory with 500 open connections.
* The engine returns memory to the system after many users have left: 10-24 MB instead of 18-147 MB.

Changed

* TCPMux and WSS use frames of 64 KiB instead of 16 KiB: about 10 % less CPU per byte.
* New lab test `tests/profile.sh`: speed, CPU, memory and descriptors before, during and after load, for one protocol in about 45 seconds.

No setting, protocol or page was changed. Works together with alpha.6.

## 0.1.0-alpha.2.hekaton.6, containing HEKATON 0.1.0-alpha.6 - EXPERIMENTAL, NOT PRODUCTION READY

Fixed

* Slow downloads of a single user although the test between the servers is fast. The Iran server sent to users with the system's default
  congestion control, usually CUBIC, which gives up most of a fast line after a trace of loss. Users' TCP connections now use BBR, for reverse and
  direct tunnels, only on TITAN's own sockets; no system setting is changed. If the server default is something other than CUBIC or Reno, it stays.
* `titan bench` showed anything from 0 to far too much for the upload when the servers were fast, because confirmations of the receiver were read too
  late. Needs the new version on both servers. The Connection Tests of the panel did not have this fault.
* New lab test `tests/user-path.sh` measures the whole way: user, access line, Iran server, tunnel, service.

## 0.1.0-alpha.2.hekaton.5, containing HEKATON 0.1.0-alpha.5 - EXPERIMENTAL, NOT PRODUCTION READY

Speed

* HEKATON accelerator, corrected. Next to other traffic it gave way at every loss, also at losses the others caused, and kept as little
  as a quarter of the line. It now holds close to its share; BBR still takes more there. The start doubles its speed every round trip, as TCP does, and stops
  one round trip after the limit is reached; before, it went on through 60-80 % loss when the line was already in use.
* An update or rollback now replaces an accelerator that is in use. Before, the old one stayed until the next boot.
* TLS links read 64 KB instead of 4 KB at a time from the kernel, forwarded connections copy up to 64 KB at a time.
* `titan diagnose` and `titan bench` report when TCP reaches the kernel's memory limit for all connections (`net.ipv4.tcp_mem`).

Security

* A server that has a peer ends the handshake of every other certificate at once, before it checks its signature.
* One address can only have 16 handshakes under way, all strangers together 128. The connected peer has its own 256.
* No TLS session is resumed: every link proves both identities with fresh keys.
* The SQLite library of the panel was updated for CVE-2026-119375 (needs write access to the panel's directory, which only root has).

## 0.1.0-alpha.2.hekaton.4, containing HEKATON 0.1.0-alpha.4 - EXPERIMENTAL, NOT PRODUCTION READY

Fixed

* Speed over long distances. Each connection between the servers could only have as much data under way as the default socket buffers
  of Linux allow, about 290 Mbit/s per connection at 92 ms. TCP, TCPMux and WSS links and the forwarded ports of direct tunnels now size
  their own sockets to the path, without changing any system setting. **Update both servers**: each one decides what the other may send.
  TCP keeps 8, TCPMux and WSS 4 and HEKATON 16 connections unless a tunnel has its own `links` setting.
* Tests measured the start of a connection instead of its speed: 60 MB per direction were used up while TCP was still speeding up.
* "The foreign server of this tunnel is not a node of this panel" for direct tunnels that were made by hand or before the node joined
  again. The panel now finds the node by itself, and only accepts it after an answer through the tunnel with a fresh key. **Link node**
  and `titan panel link` are there for the rest. Addresses alone never link anything.
* RAPTOR and QUIC try again after 4 and 6 seconds from a new port if the first packets are lost, instead of once after 10. A failed
  connection says whether packets reached the Iran server at all.

Changed

* No byte limits any more in speed tests, comparisons, `titan bench`, their API and nodes. Tests are chosen in seconds.
  The old options `--megabytes` and `--budget` are accepted and have no effect.
* Connection Tests: one list during and after a test, with rank, variant, live speeds, latency, score, peak and samples. It contains only the
  protocols that were chosen; those that cannot run on a path are listed under Diagnostics.
* Speed test of a tunnel: live download, upload, round trip and bytes in one small card. Errors are under Details.

## 0.1.0-alpha.2.hekaton.3, containing HEKATON 0.1.0-alpha.3 - EXPERIMENTAL, NOT PRODUCTION READY

Added

* New look of the whole panel, "Polar": mountain backdrop, glass cards, one bar for the five main sections (at the bottom on phones),
  a live chart, and motion that respects "reduce motion". Fonts and picture are part of the panel; nothing is loaded from elsewhere.
* "View as": the whole panel limited to one server.
* Ports: search, filter by direction, duplicate, copy the address for users, a small history of each port.
* Additional Iran servers as nodes. One panel manages all; tunnels between two nodes do not pass its server.
* Connection Tests: all protocols between two servers, measured in temporary tunnels, with four awards and Create tunnel at each result.
  Several Iran and foreign servers at once: up to 24 paths, tested one after another, in one ranking.
* Speed test and MTU check of a tunnel; a new MTU is verified on both ends and taken back if it does not work.
* Forwarded ports through **direct** tunnels too, TCP and UDP, also to services on 127.0.0.1 of the foreign server.
* Assistant for new tunnels: names, ports and inner addresses are chosen and checked on both servers, with five free ones for each conflict.
* The same on the command line: `titan panel tunnels | tunnel add | test | speed | mtu | tests`, `titan node add NAME --iran`.

Changed

* Totals of the panel count each tunnel once, at its Iran end; the load of a server is shown apart from them.
* A node that is offline makes its tunnels "Unknown", with the time of the last report.
* `titan update --rollback` also works after an update that changes only the panel or the agent, for example a newer package of the same version.
* Nodes that run alpha.2 stay managed, but need the update for new tunnels and tests.


## 0.1.0-alpha.2.hekaton.2, containing HEKATON 0.1.0-alpha.2 - EXPERIMENTAL, NOT PRODUCTION READY

Added

* Web panel for the Iran server (`titan-panel`) and a small agent for foreign servers (`titan-agent`). See `docs/PANEL.md`.
* Port forwarding as rules of their own: names, on/off, edit, traffic and users per rule. `titan port`. Adding or
  removing a rule no longer interrupts users of the others.
* Kernel compatibility check and optional, confirmed kernel upgrade: `titan kernel`.
* Installer with modes for Iran server, foreign node, command line only, upgrade, repair and removal.
* `titan update`, `titan backup`, `titan restore`, `titan uninstall`. 24-hour observation with CSV and JSON export.
* New menu with submenus for all of this. Existing commands are unchanged.

Changed

* `titan bench` leaves the warm-up out of the result, reports sustained and peak rate, percentiles of the latency idle and
  under load, CPU, memory, retransmissions, real and estimated traffic, and why the test ended.

Fixed

* The old benchmark averaged the start of a transfer into the result and showed too little on long, fast paths.
* Editing the settings of a running HEKATON server tunnel could fail with "tunnel port is already in use"
  (never released; found before this release).

## 0.1.0-alpha.2.hekaton.1, containing HEKATON 0.1.0-alpha.1 - EXPERIMENTAL, NOT PRODUCTION READY

Added

* Reverse transport `hekaton` ("HEKATON (experimental)" in the menu).
  * Every user connection has its own TCP connection with mutual TLS 1.3, taken from a warm pool and reused.
  * Express lane: bursts up to 64 KB are also sent as encrypted UDP datagrams with Reed-Solomon parity, at most
    about 10 % of the traffic. User UDP uses the same lane. Where UDP is blocked, everything goes over TCP.
  * `titan status` shows the congestion control of the links and the state of the express lane.
* Optional accelerator for Linux 6.0 and later, a TCP congestion control in BPF. Installed but not loaded:
  `titan accel enable`, or `install.sh --accel`.
* Fixed for all TCP based reverse transports: a single lost keepalive probe ended an idle connection.
* Defects of earlier HEKATON builds, fixed before this release: a burst that overtook more than 8 MB of TCP data ended the
  connection (long, fast, lossy paths); an authenticated peer could make the other end remember bursts without limit.
* Fixed for all reverse transports: on a very slow server, link handshakes of the connected peer that timed out were counted as
  attacks, and after ten of them the peer was locked out for up to a minute.
  Links of the connected peer now have 30 s instead of 10 s, and no request for a link is lost when many users come at once.
* Rollback and failed upgrades also remove files that the older version does not have.

Unchanged: all other transports, their wire formats and their configuration.
A tunnel of the new kind must be deleted before a rollback to 0.1.0-alpha.2, which does not know it.
