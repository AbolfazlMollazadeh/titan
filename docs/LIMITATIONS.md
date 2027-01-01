# Known limitations of 0.1.21

**Experimental, not a production release.** All results come from network emulation and virtual
machines, none from a real line between two countries.

Methods
* **Raw TCP is TITAN's own format.** IP packets, sealed as in TITAN UDP, travel in real TCP connections of the kernel, one for each
  worker of the client. Nothing imitates TCP and no address is made up. It only works between two TITAN servers of version 0.1.2 or later.
* Raw TCP carries TCP inside TCP. On a lossy line one lost segment holds everything behind it on the same connection, so TITAN UDP is usually faster there. Use Raw TCP where UDP is
  blocked or slowed down. Its connections use BBR where the kernel has it, for these sockets only.
* With *Follow the other server to a new address*, strangers can open connections to the port of Raw TCP. Without the keys they get no data through and are closed after 15 seconds, but at
  most 128 connections are held at a time.
* No compatibility with another tunnel product is claimed or was tested, see `docs/TRANSPORT-COMPATIBILITY.md`.
* Except for Spoof, TITAN never uses a source address the server does not have. Spoof forges its source addresses on purpose, both ways: it needs root or CAP_NET_RAW, IPv4, the forged addresses of both ends configured on both, and providers that let spoofed packets out and in. Behind NAT it does not work, because the forged packets cannot be answered to the real address through the NAT. It was not tested on a real line.
* **VIP works between two TITAN servers only** (0.1.3 or later); its packets are its own. VIP TCP is TCP packets without a connection; firewalls and providers that track
  connections drop it. VIP IPIP, GRE and Bare IP need the whole IP protocol to be let through. VIP was tested in a lab only, never between two real servers, and not on an ARM machine.

Error correction (TITAN UDP, Spoof and VIP)
* Needs 0.1.4 on both servers. Raw TCP, ICMP, GRE, IPIP, ESP and the Reverse methods do not have it.
* It repairs scattered losses. A gap longer than the repair packets of a group stays lost, and the connection inside sends it again.
* The repair packets need bandwidth: from 3 % at very low loss to 75 % above 6 % loss. If the line loses packets because it is full, more packets do not help; switch it off there.
* A packet that comes after a lost one waits for the repair, about 12 ms at most, 4 ms in the mode Gaming.
* Measured with random loss in a lab, never on a real line.

Fallback
* **Open connections are not moved.** A TCP connection cannot change its tunnel: when a tunnel is cut off it ends or stalls and the program must connect again, over the next tunnel. On a tunnel that
  only loses packets it goes on as it is. UDP users change by themselves.
* Loss of Reverse tunnels is what their TCP connections must send again. It needs traffic, about 300 kB in 30 seconds; an idle tunnel has no figure. The direction from the foreign server to
  Iran, usually downloads, is measured by the foreign server and needs 0.1.6 there as well. With an older one only the direction from Iran is watched.
* Direct and VIP are asked with small probes inside the tunnel, one a second, ten a second after a loss. Where error correction repairs the loss, the tunnel counts as good.
* HEKATON is watched with its own figures of its connections. All protocols share one line: if the line itself loses packets, every protocol does, and the one with the least loss is used.
* A tunnel that is cut off is noticed after 5 to 9 seconds, loss after 7 to 24, in the lab. Never tested on a real line.
* Setting it up or removing it moves the ports, which ends the open connections once. Each spare tunnel needs a port of its own that the firewall lets through, and some keep-alive traffic.

VIP and IP tunnels
* With encryption off anybody on the way can read VIP packets.
* ESP has no NAT traversal: both servers need their public address on an interface of their own. It is standard IPsec in the kernel, but the keys are agreed by TITAN's own exchange over
  the Noise protocol, not by IKE, so a router or strongSwan cannot be the other end.
* AH, EtherIP, L2TP, 6in4, SCTP, DCCP, IPComp, UDP-Lite, HIP and MPLS-in-IP carry TITAN's own sealed packets behind a header of that protocol. Tested in the lab only; whether a real line lets them
  through is unknown until `titan conntest` has run on it. Many providers and most NAT routers drop them. They hide nothing: a line that looks closely can tell them from the real protocol. *Compare* and *Find the best tunnel* leave them out unless chosen by name.
* TITAN FUSION was tested in the lab only, with real delays and with paths blocked and lossy, not yet on a line that filters. When a path with much traffic on it is blocked, what was sent on it until the other server
  noticed is lost: a tenth to half a second, which TCP sends again. It needs IPv4 and no NAT between the servers, and it does not make a line faster than it is. Who looks at the line sees five protocols between two
  servers; if all five are blocked, or the address of a server is, it stops like any other. Next to a kernel ESP tunnel between the same two servers it works, tested on Linux 6.8.
* The protocol scan says whether a number passes for half a minute, not whether it stays so, and not at what speed.
* TITAN UDP, Raw TCP and ICMP run in TITAN. TITAN UDP encrypts every packet and needs far more processor time than GRE or IPIP.
* GRE, IPIP and ICMP are not encrypted and do not prove who the other end is. ICMP packets carry a checksum against damage and mixed-up tunnels, not against an attacker.
* With several workers, packets of one connection stay in order; packets of different connections may overtake each other.
* WS always uses TLS. Plain WebSocket is not offered.

Forwarding engines
* nftables: the foreign server must be allowed to route (`titan system forwarding on`), which concerns the whole server. The flow table works only if the kernel has it.
* HAProxy carries TCP only and must be installed by you. Its own limits for users apply.
* Changing the engine ends the open connections of that tunnel's ports.

HEKATON
* A single transfer with the accelerator next to a single BBR transfer on a path with a large buffer got 109 against 132 Mbit/s of 300 in
  one run of 9 seconds (alpha.4: 8 against 275), after a slow start. Against CUBIC it can take more than its share.
* The start of a transfer overshoots: about one round trip of data beyond the limit is sent again.
* Eight connections next to eight BBR connections of somebody else got 1.7 of 4 Gbit/s with the accelerator, 1.9 to 2.8 with BBR.
  On a line that is shared with much other traffic BBR can be the better choice: `titan accel disable`, then restart the tunnel.
* In the mode normal one user connection uses one link. In strong and very strong a large transfer uses up to 4 or 8.
* Links that exist when the accelerator is switched keep their congestion control until they are renewed.
* A connection interrupted by a lost link is reset, as with every TCP based transport.
* Below about 5 Mbit/s with many transfers at once it is no better than other tunnels.
* On a very slow CPU many new users at once must wait (an emulated single CPU: 56 s for the first 500 at once, `tcp`: 24 s).
* UDP over TCP, TCPMux and WSS still loses datagrams when the path itself loses packets: 5-8 % at 200 Mbit/s with 0.1 % loss. Use HEKATON, QUIC or RAPTOR for it.
* QUIC, RAPTOR and EoIP (all Legacy) need about one core per 2 Gbit/s, 3 to 5 times as much as TCP and HEKATON.

Modes
* Strong and very strong help where each connection is limited or loses packets. They do not make a line faster than it is, and they
  cannot help if the line of the user, the processor or the service is the limit.
* They cost more memory, processor time and connections, see `docs/MODES.md`. More links also take a larger share from
  other traffic on the same line; use them on lines you may use like that.
* QUIC and RAPTOR gain little from them: they already share one congestion control or their own lanes.

Balancers
* Each connection stays on the tunnel it started on. A balancer adds up many connections, it does not split a single one.
* If a tunnel fails, its connections end and must connect again; new ones take the others.
* All tunnels of a balancer end on the same Iran server. The services behind them must be able to serve the same users.
* UDP users stay on their tunnel until they are silent for the idle time.

Protocols
* WS and the older HTTP/2, gRPC and HTTP Upgrade use a self-signed certificate that both servers know. They are not meant to go
  through a CDN and were not tested with one.
* WireGuard, VXLAN and GENEVE need the kernel modules; existing tunnels only. GENEVE and WireGuard were tested in
  a virtual machine (Ubuntu 24.04), VXLAN on the build host.

Panel and nodes
* One administrator account. No automatic certificates (ACME): self-signed or your own files.
* Browsers show a warning for the self-signed certificate; compare the fingerprint once.
* Nodes are updated by running a command on them. There is no remote update, on purpose.
* One panel per node. The panel itself has no standby; tunnels do not need it.
* With the TITAN engine, forwarded ports of IP tunnels pass through a program on both servers and are slower than what a kernel tunnel (GRE, IPIP, ESP) itself
  can carry: the limit is the copying in user space, not the tunnel. nftables avoids it. Packets routed through the tunnel are not affected.
* Ports forwarded through GRE, IPIP and ICMP are not encrypted between the servers.
* Live values during a test, and the check which node a direct tunnel leads to, need this version on both nodes. The full
  speed over long distances needs it on both ends, too: each server decides how much it lets the other one send.
* The panel does not order, open or check firewalls between servers. A blocked tunnel port shows as "Waiting".

Connection Tests
* A test measures between the two servers only. The access line of a user, and the program that serves the users, are not part of it.
* A result is a snapshot of the chosen time between two servers. It is not a promise for the evening or for next week.
* A quick test has one round and cannot show how much values vary. Use the full test before a decision.
* Tests have no byte limit. They send as much as the path carries for the chosen time; mind the volume your provider allows.
* Tests measure protocols one by one, not a balancer.
* The mode of a test applies to its Reverse protocols. Both nodes need 0.1.1 or later for tests.
* Direct protocols without a key (IPIP and the others of its family) fit once between two servers. If such a tunnel exists, it is
  measured itself, next to its users, and marked.
* The path MTU is found with echo requests. Networks that drop them give "inconclusive", not a guess.
* TITAN measures only while a test runs. Tests use real traffic of both servers; the bytes received are shown while they run.
* History is sampled every 10 seconds; shorter peaks are averaged.
* After a return to a version without panel (0.1.0-alpha.1), tunnels made without ports must be deleted or given one first.

General
* Archives have checksums, no signatures. No external security audit.
* Debian 12 and ARM64 hardware were not tested, only their kernel series and emulated ARM64.
* Traffic is encrypted, not hidden; no claim is made that it cannot be recognised.
