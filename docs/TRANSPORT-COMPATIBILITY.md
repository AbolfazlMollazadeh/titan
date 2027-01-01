# The methods

**Every method works between two TITAN servers.** GRE and IPIP are the standard formats of the Linux kernel and also work with iproute2, GRE with RouterOS as well. No compatibility with another tunnel product is claimed or was tested.

Except for Spoof, TITAN sends only from addresses that belong to the server. ESP is real IPsec, Raw TCP is real TCP connections. Spoof, after ParsaKSH/spoof-tunnel, forges the source address of its UDP packets, mutually, to the real address of the other server. A tunnel is called Connected only after data has passed both ways.

## What each method is

| | Outer packets | Between the servers | Identity of the peer | Protection | Runs in |
|---|---|---|---|---|---|
| TITAN UDP | UDP, one port | `Noise_IKpsk2_25519_AESGCM_SHA256`, then a 16 byte header, the packet and a 16 byte tag | static key and pre-shared key, both ends | AES-256-GCM, replay window, new keys every 180 s | TITAN |
| Raw TCP | TCP, one port, one connection for each worker | the packets of TITAN UDP, each with its length (16 bits) in front | as TITAN UDP | as TITAN UDP | TITAN |
| ESP | IP protocol 50, also for the keys (UDP port as second way) | RFC 4303 with extended sequence numbers, `rfc4106(gcm(aes))` | same handshake | AES-256-GCM by the kernel, replay window 2048, new keys every 180 s | kernel, keys by TITAN |
| IPIP | IP protocol 4 | RFC 2003 | outer address only | none | kernel |
| GRE | IP protocol 47 | RFC 2784, optional key RFC 2890 | outer address only | none; the key is a number, not a password | kernel |
| ICMP | echo request and reply | 12 byte header, packet | outer address, number | checksum against damage only | TITAN |
| Spoof | UDP, one port, forged source addresses | the packets of TITAN UDP | static key and pre-shared key, both ends; packets are taken only from the configured forged addresses | as TITAN UDP | TITAN |
| TITAN FUSION | IP protocol 50, 51, 47, 115 and 1 at the same time | the packets of TITAN UDP behind the header of each, and a probe of its own on every path | as TITAN UDP | as TITAN UDP; the headers protect nothing | TITAN |
| AH, EtherIP, L2TP, 6in4, SCTP, DCCP, IPComp, UDP-Lite, HIP, MPLS-in-IP | IP protocol 51, 97, 115, 41, 132, 33, 108, 136, 139, 137 | a well-formed header of that protocol, then the packets of TITAN UDP | as TITAN UDP | as TITAN UDP; the header itself protects nothing | TITAN |

**The last row is ten carriers, not ten implementations.** They exist for lines that let one of these protocol numbers through and block the rest. Only another TITAN server understands them: no IPsec gateway,
L2TP server or SCTP program does, and there is no SCTP or HIP association that a strict firewall could follow. They have no port; the number asked for as tunnel port goes into the header and only keeps two tunnels between the same servers apart.
`titan conntest` shows which of them your line lets through.

**Why GRE itself can be fast and a port through it slower.** Packets routed through GRE never leave the kernel. A forwarded port with the TITAN engine ends the user's TCP connection on the Iran
server, copies the data through a program there and through another one on the foreign server. That copying, not GRE, is then the limit. With nftables the ports stay in the kernel as well.
`docs/PERFORMANCE-REPORT.md` has the same line measured both ways. A `rate_limit` set on the tunnel holds for both and is named in the result.

**Raw TCP is not the reverse method TCP.** That one ends each user connection and carries its data over TLS links. Raw TCP carries whole IP packets between two interfaces.

**TITAN UDP is not RAPTOR or QUIC under a new name.** Those are reverse protocols: they carry *connections* and repeat lost data. TITAN UDP carries *IP packets* and repeats nothing; TCP inside it does.

## What was tested between TITAN servers

`docs/TEST-RESULTS.md`. In short: TITAN UDP and ICMP on Linux 6.18 and 6.8, ESP, IPIP and GRE on 6.8 (the build host's kernel has no such devices), all of them under the sandboxed service of the package. No real network between two countries.
