# Installation

The short way, as root on a server that reaches GitHub:

    bash <(curl -fsSL https://raw.githubusercontent.com/AbolfazlMollazadeh/titan/main/install.sh)

It gets the latest release, checks its SHA-256 against the file next to it on GitHub, and starts the installer below. `iran` or `node` with their options can follow
the command. Where TITAN is installed already it makes a backup in `/root` and updates. `TITAN_VERSION=0.1.21` before `bash` chooses a version.

What follows is the way with an archive you copied yourself: nothing is compiled and nothing is downloaded from the internet. Needs systemd and glibc 2.31 or later on AMD64 or ARM64.

## 1. Iran server: web panel and engine

Copy the archive for the CPU (`uname -m`: `x86_64` = amd64, `aarch64` = arm64) and its `.sha256` file to the server, then:

    sha256sum -c TITAN-v0.1.21-linux-amd64.tar.gz.sha256
    tar xzf TITAN-v0.1.21-linux-amd64.tar.gz
    cd TITAN-v0.1.21-linux-amd64
    sudo ./install.sh iran

It asks for the server address, the panel port, a user name, a password, the secret path and the certificate, and offers
the accelerator if this kernel can run it. Enter accepts the suggestion each time. At the end it shows the address of the
panel. **Save the password; it is not shown again.** `sudo ./install.sh` without a word does the same.

Open the panel port (TCP) and the tunnel ports (TCP, for HEKATON also UDP) in your firewall. TITAN never changes it.

Without questions, for scripts:

    printf '%s\n' 'YOUR-PASSWORD' | sudo ./install.sh iran --port 8443 --user admin --password-stdin --address YOUR.IP --yes

Certificate: self-signed by default (the browser warns once; compare the fingerprint the installer shows), or your own
with `--cert FILE --key FILE`. The panel does not request certificates by itself and never touches ports 80 and 443.

## 2. Foreign server or additional Iran server: lightweight node

Only one Iran server has the panel. In the panel: **Nodes > Add node**, choose Foreign or Iran, enter a name, copy the
command and run it on that server. It looks like this:

    curl -fsSk --pinnedpubkey 'sha256//...' https://IRAN:PORT/join/... | sudo bash

The same from the Iran server's command line: `sudo titan node add NAME`, with `--iran` for an additional Iran server. The code decides the role;
the package and the installation are the same.

The command works once, for 30 minutes. It downloads the node package from *your* panel, checks its identity (pinned
key) and SHA-256, installs engine and agent, and connects. The node opens no port; it calls the Iran server. The panel
shows it as online after a few seconds. For servers that cannot be reached that way, copy the node package
(`nodes/titan-node-linux-ARCH.tar.gz` in the archive) by hand and run `sudo ./install.sh node`, then paste the join code.

Then create tunnels in the panel: **Add tunnel**. It sets up both servers, also when neither of them is the one with
the panel; their traffic never passes the panel's server.

## 3. A server that has TITAN already

It is connected to a panel with the code the panel shows under *Nodes > Add node > TITAN is installed there already*: `sudo titan`, *Connect this server to a panel*.
Its existing tunnels are kept and shown.

## Look before you install, repair, remove

    sudo titan update ARCHIVE.tar.gz --check   # dry run: checks archive, processor and configuration, changes nothing
    sudo ./install.sh repair                   # all program files again, configuration untouched
    sudo titan backup FILE.tar.gz              # configuration, keys, nodes, records; keep it private
    sudo titan restore FILE.tar.gz
    sudo titan panel remove                    # only the web panel; tunnels go on
    sudo titan uninstall                       # asks; keeps /etc/titan and /var/lib/titan unless you say otherwise

Upgrading: `docs/UPGRADE.md`. Going back: `docs/ROLLBACK.md`.

## What the methods need

| Method | Between the servers | On the servers |
|---|---|---|
| TITAN UDP | one UDP port, 51820 unless chosen otherwise | `/dev/net/tun` |
| ESP | IP protocol 50; the UDP port only towards versions before 0.1.16 | kernel module `xfrm_interface` and ESP; no NAT in between |
| IPIP, GRE | IP protocol 4 or 47 | kernel modules `ipip` or `ip_gre` |
| ICMP | echo messages | `/dev/net/tun` |
| AH, EtherIP, L2TP, 6in4, SCTP | IP protocol 51, 97, 115, 41, 132 | `/dev/net/tun` |
| TITAN FUSION | IP protocol 50, 51, 47, 115 and echo messages; at least one of them | `/dev/net/tun`; no NAT in between |
| DCCP, IPComp, UDP-Lite, HIP, MPLS-in-IP | IP protocol 33, 108, 136, 139, 137 | `/dev/net/tun` |
| TCP, WS, HEKATON | one TCP port on the Iran server, for HEKATON also UDP | - |

`titan methods` says for this server which of them work, and why not. Port forwarding with nftables needs `nft` and routing between
interfaces, which you switch on yourself (`titan system forwarding on`); with HAProxy it needs HAProxy 2.0 or newer. Neither is installed for you.

## Next to Nginx, Xray and others

* The installer lists the ports others use and leaves them alone. A used panel, tunnel or forwarding port is refused.
* It never stops or restarts other services, and never edits their files or the firewall. Kernel settings
  change only if you apply a profile yourself (`titan system`), and can be taken back.

## What is where

| Path | Iran with panel | Node (Iran or foreign) | Purpose |
|---|---|---|---|
| `/usr/local/bin/titan` | x | x | engine and command line |
| `/usr/local/bin/titan-panel` | x | | web panel with its pages built in |
| `/usr/local/bin/titan-agent` | installed, unused | x | management agent, no listener |
| `/usr/local/lib/titan` | x | x | scripts, accelerator; on Iran also the node packages |
| `/etc/titan` | x | x | configuration and private keys, root only |
| `/etc/titan/state` | x | x | host settings changed on request, regular checks, change log |
| `/var/lib/titan/panel.db` | x | | nodes, sessions, history, audit log |

Services: `titan` (engine), `titan-panel`, `titan-agent`, `titan-accel` (only if switched on). Stopping or losing the panel
or the agent does not affect tunnels.
