# HEKATON 0.1.0-alpha.8

**EXPERIMENTAL - NOT PRODUCTION READY.** Test it next to your existing tunnels, not in place of them.

HEKATON is a reverse transport like TCP or QUIC in the same menu. The Iran server listens, the foreign server
connects. It is made for long and lossy paths.

## Install

See `docs/INSTALL.md`. With the panel, **Tunnels > New tunnel > HEKATON** sets up both servers; what follows is the way without it.

## Configure

Menu: `sudo titan`, `Tunnels > Create Tunnel > Iran Server > HEKATON`, then the same with
`Foreign Server` on the other one. Or by command. **1. Iran server**, here for users on ports 443 and 8443:

    sudo titan create --transport hekaton --role iran --port 7000 --forward 443,8443

It prints a pairing token (valid once, 24 hours). **2. Foreign server**, with the address of the Iran server:

    sudo titan create --transport hekaton --role foreign --server IRAN_IP --port 7000 --token -

Paste the token, press Enter and then Ctrl-D. **3.** Firewall of the Iran server: allow **TCP and UDP** port 7000 and
the forwarded ports. TITAN does not change the firewall. Without UDP the tunnel works, but without its express lane.

Users connect to `IRAN_IP:443`; the foreign server passes that to `127.0.0.1:443`. Other forms: `443=8443` (listen =
target), `8000-8010`, `53/udp`, `443/both`. All settings: `docs/CLI.md`. Files as they look after pairing:
`config/hekaton/`.

## Check

    sudo titan status hekaton-1

| Line | Meaning |
|---|---|
| `Status : Connected` | the peer has proved its identity and answers |
| `Express lane : active` | UDP passes in both directions |
| `Express lane : no UDP from the peer, using TCP` | UDP is blocked somewhere; everything uses TCP |
| `Express lane : resting, using TCP` | bursts did not arrive; tried again after 30 s to 8 min |
| `Link control` | congestion control of the TCP links, see below |

## Optional accelerator

**Which one is faster depends on the line, so try both.** On a line of its own the accelerator loses fewer packets and is about as fast
as BBR, which starts faster; on a line full of other traffic BBR takes more. To compare: test, `titan accel disable` and `titan restart NAME` on both servers,
test again. `titan status NAME` shows which one is in use.

Without it every link uses the kernel's BBR (`cubic` if the kernel has no BBR; TITAN asks for BBR per connection and
does not change the system default, but the kernel may load its `tcp_bbr` module). The accelerator replaces BBR for
HEKATON links by one shared model of the path. In the lab it kept the delay under load much lower and was faster on
lossy paths; see the benchmark report.

    sudo titan accel enable      # load now and at every boot
    sudo titan accel             # state
    sudo titan accel disable

* Needs Linux 6.0 or later with BTF, see `docs/KERNEL.md`. Tested on 6.1, 6.8 and 6.18 (AMD64) and 6.8 (ARM64). **Ubuntu 22.04 with kernel 5.15 does not**;
  the command says so and the tunnel goes on with BBR.
* It runs inside the kernel as verified BPF, adds one TCP congestion control named `hekaton`, changes no setting, and
  other programs do not use it unless they ask for that name. It is never loaded without this command
  or `install.sh --accel`.
* Each server decides for the traffic it *sends*. For downloads the foreign server matters most.
* Links made before keep their old congestion control. `sudo titan restart hekaton-1` renews them.

## Test on two servers

1. On the foreign server: `iperf3 -s -p 5201`, and `sudo titan set hekaton-1 allow_ports=443,8443,5201`.
2. On the Iran server: `sudo titan set hekaton-1 forward=443,8443,5201`.
3. From a third machine or the Iran server: `iperf3 -c IRAN_IP -p 5201 -t 20 -R` (download), without `-R` (upload),
   `-P 8` for eight connections. **This uses real traffic**: 20 s at 500 Mbit/s are 1.25 GB.
4. Without iperf3: `sudo titan bench hekaton-1 --seconds 5` on the Iran server.
5. Delay under load: `ping`-like measurements through the tunnel while 3. runs, for example repeated `curl` requests.
6. Compare with the tunnel you use now at the same hour, several times and alternating. Paths change by the minute.
7. Remove the test port again: `forward=443,8443` and `allow_ports=443,8443`.

Useful when reporting a problem: `titan status hekaton-1`, `titan logs hekaton-1`, `uname -r`. They contain no secrets,
but do contain addresses.

## Remove, roll back

    sudo titan delete hekaton-1                                   # only this tunnel, on each server
    sudo titan update --rollback                                # back to the TITAN version before
    sudo /usr/local/lib/titan/uninstall.sh                        # everything; add --purge for the configuration

Delete HEKATON tunnels before a rollback: the older version does not know them, and the rollback refuses to start
until they are gone. All three also work with the accelerator loaded; the last two unload it.

## Limits

See `docs/LIMITATIONS.md`.
