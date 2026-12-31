#!/usr/bin/env bash
# The complete product on two DISPOSABLE systemd machines: installation, enrolment with the
# command of the panel, tunnels, ports, outages, failed update, rollback, backup, removal.
# usage: IRAN="ssh ..." NODE="ssh ..." pair.sh ARCHIVE_ON_IRAN IRAN_IP NODE_IP [STAGE...]
# Further stages: migrate (OLD=archive of the version before, on Iran), refresh (OLD=earlier package of this version), compare, and roles
# (THIRD="ssh ..." THIRD_IP=...: an additional Iran server without panel).
# IRAN and NODE are commands that run their argument on that machine as root.
set -u
A=$1 I=$2 N=$3; shift 3; STAGES=${*:-install use outage update backup remove}; F=0 P=0
ok() { echo "PASS  $*"; P=$((P+1)); }; bad() { echo "FAIL  $*"; F=$((F+1)); }
i() { $IRAN "$*"; }; n() { $NODE "$*"; }
check() { local d=$1 o; shift; if o=$("$@" 2>&1); then ok "$d"; else bad "$d :: ${o:0:500}"; fi; }
refute() { local d=$1 o; shift; if o=$("$@" 2>&1); then bad "$d :: ${o:0:400}"; else ok "$d"; fi; }
has() { local d=$1 w=$2 o; shift 2; o=$("$@" 2>&1); if [[ $o == *"$w"* ]]; then ok "$d"; else bad "$d (no \"$w\") :: ${o:0:500}"; fi; }
soon() { local d=$1 w=$2 o='' _; shift 2; for _ in $(seq 25); do o=$("$@" 2>&1); [[ $o == *"$w"* ]] && { ok "$d"; return; }; sleep 2; done; bad "$d (no \"$w\") :: ${o:0:500}"; }
D=/root/pair; PW='Lab-pass-2026x'
api() { i "python3 /root/pair_api.py $I 8443 labpath1 '$PW' $*"; }
for s in $STAGES; do echo "== $s"; case $s in
install)
  i "rm -rf $D; mkdir -p $D && tar xzf $A -C $D --strip-components=1"
  for m in i n; do $m '/usr/local/lib/titan/uninstall.sh --yes --purge >/dev/null 2>&1; true'; done
  # what a used server looks like
  i "mkdir -p /etc/nginx && echo 'user www;' >/etc/nginx/nginx.conf; for p in 80 443; do systemctl is-active -q web\$p || systemd-run -q --unit web\$p python3 -m http.server \$p; done; sleep 2"
  i "md5sum /etc/nginx/nginx.conf; sysctl net.ipv4.tcp_congestion_control net.core.rmem_max net.ipv4.ip_forward" >/tmp/pair.before
  refute 'a used panel port is refused' i "printf '$PW' | $D/install.sh iran --port 443 --password-stdin --yes"
  has '...before anything is installed' none i "test -e /usr/local/bin/titan && echo there || echo none"
  refute 'node mode refuses a wrong code' i "$D/install.sh node --code rubbish"
  o=$(i "printf '%s\n' '$PW' | $D/install.sh iran --port 8443 --user admin --password-stdin --path labpath1 --address $I --yes" 2>&1) && ok 'Iran server installed' || bad "iran: $o"
  echo "$o" | sed 's/^/    /'
  has 'panel is running' ': running' i "titan panel status"
  has 'answers over HTTPS under its path only' '200 404' i "for u in labpath1/ x; do curl -sko /dev/null -w '%{http_code} ' https://127.0.0.1:8443/\$u; done"
  has 'services start at boot' "enabled
enabled" i "systemctl is-enabled titan titan-panel"
  has 'private files are private' '600 600' i "stat -c %a /etc/titan/panel.toml /var/lib/titan/panel.db | xargs"
  o=$(i "titan node add 'Lab node'"); c=$(grep -o 'curl -fsSk.*' <<<"$o" | head -n1)
  [[ -n $c ]] && ok 'panel makes a join command' || bad "node add: $o"
  o=$(n "$c" 2>&1) && ok 'join command installs and connects the node' || bad "join: $o"; echo "$o" | sed 's/^/    /'
  has 'the join command works once' 404 n "$c"
  has 'node agent is running' active n "systemctl is-active titan-agent"
  has 'no panel, page or database on the node' none n "ls -d /usr/local/bin/titan-panel /etc/systemd/system/titan-panel.service /var/lib/titan /usr/local/lib/titan/nodes 2>/dev/null; grep -c 'text/html' /usr/local/bin/titan /usr/local/bin/titan-agent | grep -v ':0' ; echo none"
  has 'the agent listens nowhere' none n "ss -Hltnup | grep titan-agent; echo none"
  soon 'panel sees the node online' connected i "titan node list"
  i "md5sum /etc/nginx/nginx.conf; sysctl net.ipv4.tcp_congestion_control net.core.rmem_max net.ipv4.ip_forward" >/tmp/pair.after
  cmp -s /tmp/pair.before /tmp/pair.after && ok 'nginx configuration and kernel settings unchanged' || bad 'changed something'
  has 'other services still run' "active
active" i "systemctl is-active web80 web443";;
migrate) # the version before with its tunnels, then this one, back, and forward again
  O=/root/pair.old; i "rm -rf $D $O; mkdir -p $D $O && tar xzf $A -C $D --strip-components=1 && tar xzf $OLD -C $O --strip-components=1"
  for m in i n; do $m '/usr/local/lib/titan/uninstall.sh --yes --purge >/dev/null 2>&1; true'; done
  o=$(i "printf '%s\n' '$PW' | $O/install.sh iran --port 8443 --user admin --password-stdin --path labpath1 --address $I --yes" 2>&1) && ok "old version installed: $(i 'titan version')" || bad "$o"
  c=$(i "titan node add 'Lab node'" | grep -o 'curl -fsSk.*' | head -n1); check 'old node joins' n "$c"; soon 'online' connected i "titan node list"
  n "systemctl is-active -q web9000 || systemd-run -q --unit web9000 --working-directory=/usr/share/doc python3 -m http.server 9000"
  has 'old: HEKATON tunnel' connected api tunnel hekaton hk 7000 8080=9000/tcp; has 'old: GRE tunnel' connected api tunnel gre gre1
  get() { i "curl -so /dev/null -m 20 -w '%{http_code}' http://$I:$1/"; }
  has 'old: user traffic' 200 get 8080
  up() { check 'upgrade of the panel server' i "titan update /root/new.tar.gz --yes"; soon '...node online' connected i "titan node list"; soon '...both tunnels' '2/2' i "echo \$(titan list | grep -c Connected)/2"; has '...user traffic' 200 get 8080; }
  i "cp $A /root/new.tar.gz; sha256sum /root/new.tar.gz >/root/new.tar.gz.sha256"
  up; has '...sign-in with the same password' 'login 200' api state
  has 'a node of the old version is told to update' 'older version' api tunnel tcp early 7005
  has '...and its ports still change' 'ok 200' api ports hk 8085=9000; has '...and work' 200 get 8085
  c=$(i "titan node update 'Lab node'" | grep -o 'curl -fsSk.*' | head -n1); check 'node updated with its command' n "$c"; soon '...online' connected i "titan node list"; soon '...tunnels' '2/2' i "echo \$(titan list | grep -c Connected)/2"
  has 'a port through the old GRE tunnel' 'ok 200' api ports gre1 8099=9000; has '...user traffic' 200 get 8099
  o=$(i "titan update --rollback --yes" 2>&1) && ok 'back to the old version' || bad "$o"; [[ $o == *'ports of DIRECT tunnels stop'* ]] && ok '...with a word about direct ports' || bad "$o"
  has '...old version' alpha.2 i "titan panel version 2>&1; titan version"; soon '...node online' connected i "titan node list"; soon '...tunnels' '2/2' i "echo \$(titan list | grep -c Connected)/2"; has '...user traffic' 200 get 8080; has '...sign-in' 'login 200' api state
  up; soon 'the direct port is back' 200 get 8099;;
hotfix) # OLDV (alpha.3 or later) with tunnels, one of them made by hand; this version; back; forward again
  O=/root/pair.old; i "rm -rf $D $O; mkdir -p $D $O && tar xzf $A -C $D --strip-components=1 && tar xzf $OLD -C $O --strip-components=1"
  for m in i n; do $m '/usr/local/lib/titan/uninstall.sh --yes --purge >/dev/null 2>&1; true'; done
  o=$(i "printf '%s\n' '$PW' | $O/install.sh iran --port 8443 --user admin --password-stdin --path labpath1 --address $I --yes" 2>&1) && ok "old version installed: $(i 'titan version')" || bad "$o"
  c=$(i "titan node add 'Lab node'" | grep -o 'curl -fsSk.*' | head -n1); check 'old node joins' n "$c"; soon 'online' connected i "titan node list"
  n "systemctl is-active -q web9000 || systemd-run -q --unit web9000 --working-directory=/usr/share/doc python3 -m http.server 9000"
  has 'old: HEKATON tunnel' connected api tunnel hekaton hk 7000 8080=9000/tcp; has 'old: GRE tunnel' connected api tunnel gre gre1
  check 'a GRE tunnel made by hand, Iran' i "titan create --transport gre --role iran --name byhand --remote $N --address 10.77.0.1/30 --peer-address 10.77.0.2 --key 77"
  check '...foreign, with another name' n "titan create --transport gre --role foreign --name other --remote $I --address 10.77.0.2/30 --peer-address 10.77.0.1 --key 77"
  if [ "${OLDV:-alpha.3}" = alpha.3 ]; then has 'old: the known error' 'not a node of this panel' api speed byhand; fi
  ACC=$(i 'titan accel enable >/dev/null 2>&1; systemctl is-active titan-accel'); one() { i 'cat /sys/fs/bpf/titan_hekaton >/dev/null 2>&1; bpftool prog show name hk_main 2>/dev/null | grep -o "tag [0-9a-f]*" | tail -n1'; }; T1=$(one)
  get() { i "curl -so /dev/null -m 20 -w '%{http_code}' http://$I:8080/"; }; has 'old: user traffic' 200 get
  all() { soon "$1 node online" connected i "titan node list"; soon "$1 all tunnels" '3/3' i "echo \$(titan list | grep -c Connected)/3"; has "$1 user traffic" 200 get; has "$1 sign-in with the same password" 'login 200' api state; }
  i "cp $A /root/new.tar.gz; sha256sum /root/new.tar.gz >/root/new.tar.gz.sha256"
  check 'upgrade of the panel server' i "titan update /root/new.tar.gz --yes"; all 'new panel, old node:'; if [ "$ACC" = active ]; then T2=$(one); if i "cmp -s $O/bin/titan-accel $D/bin/titan-accel"; then [ -n "$T1" ] && [ "$T1" = "$T2" ] && ok "same accelerator in both versions, still in use ($T2)" || bad "accelerator: $T1 $T2"
  else [ -n "$T1" ] && [ "$T1" != "$T2" ] && ok "the accelerator in use was replaced ($T1, $T2)" || bad "accelerator: $T1 $T2"; fi; fi; has '...speed test of GRE with the old node' measured api speed gre1
  c=$(i "titan node update 'Lab node'" | grep -o 'curl -fsSk.*' | head -n1); check 'node updated with its command' n "$c"; all 'both new:'
  has 'the hand-made tunnel found its node by itself' 'node Lab node' api node byhand; has '...speed test' measured api speed byhand; has 'speed test of GRE' measured api speed gre1; has 'speed test of HEKATON' measured api speed hk
  check 'rollback of the panel server' i "titan update --rollback --yes"; has '...old version' "${OLDV:-alpha.3}" i "titan version; titan-panel version"; all 'old panel, new node:'; if [ "$ACC" = active ]; then T2=$(one); [ "$T1" = "$T2" ] && ok 'the accelerator went back, too' || bad "accelerator: $T1 $T2"; fi
  check 'rollback of the node' n "titan update --rollback --yes"; all 'both old:'
  check 'forward again' i "titan update /root/new.tar.gz --yes"; all 'again new:';;
refresh) # a newer package of the same version over an installed one: OLD=that package, on Iran
  O=/root/pair.old; i "rm -rf $D $O; mkdir -p $D $O && tar xzf $A -C $D --strip-components=1 && tar xzf $OLD -C $O --strip-components=1"
  for m in i n; do $m '/usr/local/lib/titan/uninstall.sh --yes --purge >/dev/null 2>&1; true'; done
  o=$(i "printf '%s\n' '$PW' | $O/install.sh iran --port 8443 --user admin --password-stdin --path labpath1 --address $I --yes" 2>&1) && ok "earlier package installed: $(i 'titan version')" || bad "$o"
  c=$(i "titan node add 'Lab node'" | grep -o 'curl -fsSk.*' | head -n1); check 'node joins' n "$c"; soon 'online' connected i "titan node list"
  n "systemctl is-active -q web9000 || systemd-run -q --unit web9000 --working-directory=/usr/share/doc python3 -m http.server 9000"
  has 'HEKATON tunnel' connected api tunnel hekaton hk 7000 8080=9000/tcp; has 'GRE tunnel' connected api tunnel gre gre1
  user() { i "curl -so /dev/null -m 20 -w '%{http_code}' http://$I:8080/"; }; page() { i "curl -sk -o /dev/null -w '%{http_code}' https://$I:8443/labpath1/polar.webp"; }
  has 'user traffic' 200 user; has 'it has the earlier pages' 404 page
  i "cp $A /root/new.tar.gz; sha256sum /root/new.tar.gz >/root/new.tar.gz.sha256"
  check 'the new package of the same version installs over it' i "titan update /root/new.tar.gz --yes"
  has '...the new pages are there' 200 page; has '...sign-in with the same password' 'login 200' api state; soon '...node online, without a change there' connected i "titan node list"
  soon '...both tunnels' '2/2' i "echo \$(titan list | grep -c Connected)/2"; has '...user traffic' 200 user
  check 'back to the earlier package' i "titan update --rollback --yes"; has '...earlier pages' 404 page; soon '...node online' connected i "titan node list"; soon '...both tunnels' '2/2' i "echo \$(titan list | grep -c Connected)/2"; has '...user traffic' 200 user
  check 'and forward again' i "titan update /root/new.tar.gz --yes"; has '...new pages' 200 page; soon '...both tunnels' '2/2' i "echo \$(titan list | grep -c Connected)/2"; has '...user traffic' 200 user;;
compare)
  has 'all protocols between the two machines' measured api compare ${MB:-40}
  has 'nothing is left of the test' none i "titan list | grep -i lab; ip -br link | grep -i titan-lab; echo none";;
roles) # an additional Iran server: the same package and command, no panel; its tunnel avoids this server
  t() { $THIRD "$*"; }; t '/usr/local/lib/titan/uninstall.sh --yes --purge >/dev/null 2>&1; true'
  c=$(i "titan node add 'Iran two' --iran" | grep -o 'curl -fsSk.*' | head -n1); o=$(t "$c" 2>&1) && ok 'additional Iran server installed and joined' || bad "$o"
  has '...as Iran server' 'additional Iran server' echo "$o"; has '...without a panel' none t "ls /usr/local/bin/titan-panel 2>/dev/null; ss -Hltnup | grep titan-agent; echo none"
  soon '...listed with its role' 'iran     connected' i "titan node list"
  n "systemctl is-active -q web9000 || systemd-run -q --unit web9000 --working-directory=/usr/share/doc python3 -m http.server 9000"
  check 'tunnel between the two nodes' i "titan panel tunnel add 'Iran two' 'Lab node' hekaton --name far --ports 8181=9000"
  soon '...connected' connected i "titan panel tunnels | grep ^far"
  has '...user traffic' 200 i "curl -so /dev/null -m 30 -w '%{http_code}' http://$THIRD_IP:8181/"
  has '...nothing of it on the server with the panel' 'none' i "ss -Htn | grep -E ':7000|:8181' ; echo none"
  i 'systemctl stop titan-panel'; has '...works while the panel is stopped' 200 i "curl -so /dev/null -m 30 -w '%{http_code}' http://$THIRD_IP:8181/"; i 'systemctl start titan-panel'
  check 'uninstall the additional server' t "/usr/local/lib/titan/uninstall.sh --yes --purge"; has 'nothing left' none t "ls -d /usr/local/bin/titan* /etc/titan 2>/dev/null; echo none";;
use)
  n "systemctl is-active -q web9000 || systemd-run -q --unit web9000 --working-directory=/usr/share/doc python3 -m http.server 9000; systemctl is-active -q udp9001 || systemd-run -q --unit udp9001 python3 -c 'import socket
s=socket.socket(2,2);s.bind((\"0.0.0.0\",9001))
while 1:
 d,a=s.recvfrom(2000);s.sendto(d.upper(),a)'"
  has 'HEKATON tunnel on both servers from the panel' connected api tunnel hekaton hk 7000 8080=9000/tcp 8081=9001/udp
  has 'TCP tunnel from the panel' connected api tunnel tcp plain 7001 8090=9000
  has 'GRE tunnel from the panel' connected api tunnel gre gre1
  has 'ports through the GRE tunnel' 'ok 200' api ports gre1 8095=9000/tcp 8096=9001/udp
  has '...TCP' 200 i "curl -so /dev/null -w '%{http_code}' http://$I:8095/"
  has '...UDP' HELLO i "python3 -c 'import socket;s=socket.socket(2,2);s.settimeout(9);s.sendto(b\"hello\",(\"$I\",8096));print(s.recv(99))'"
  has 'user traffic through TCP port' 200 i "curl -so /dev/null -w '%{http_code}' http://$I:8080/"
  has 'user traffic through UDP port' HELLO i "python3 -c 'import socket;s=socket.socket(2,2);s.settimeout(9);s.sendto(b\"hello\",(\"$I\",8081));print(s.recv(99))'"
  has 'add a port range' 'ok 200' api ports hk 7100-7105=9000-9005
  has '...it works' 200 i "curl -so /dev/null -w '%{http_code}' http://$I:7100/"
  has 'a port of another service is refused' 400 api ports hk 443=9000
  has 'the other service still answers' 200 i "curl -so /dev/null -w '%{http_code}' http://$I:443/"
  has 'panel and command line show the same rules' 7100-7105 i "titan port list"
  has 'accelerator switched on from the panel, where the kernel allows it' ACTIVE api accel on
  has 'connections use it' hekaton i "titan restart hk >/dev/null; sleep 8; ss -tin state established '( sport = :7000 )' | grep -o hekaton | head -1"
  has 'accelerator off again' DISABLED api accel off
  has 'still in use without it' 200 i "sleep 6; curl -so /dev/null -w '%{http_code}' http://$I:8080/"
  has 'bandwidth test' ok api bench hk;;
outage)
  i "nohup python3 -c 'import socket,time
s=socket.create_connection((\"$I\",8080));print(\"open\",flush=True)
time.sleep(45);s.sendall(b\"GET / HTTP/1.0\r\n\r\n\");print(s.recv(15),flush=True)' >/tmp/held 2>&1 </dev/null &"
  i "systemctl kill -s KILL titan-panel; sleep 1"; has 'port works right after the panel was killed' 200 i "curl -so /dev/null -w '%{http_code}' http://$I:8080/"
  soon 'systemd starts the panel again' ': running' i "titan panel status"
  i "systemctl stop titan-panel"; has 'port works while the panel is stopped' 200 i "curl -so /dev/null -w '%{http_code}' http://$I:8080/"
  n "systemctl kill -s KILL titan-agent"; i "systemctl start titan-panel"
  soon 'node is back' connected i "titan node list"
  sleep 20; soon 'a user connection held through all of it' 200 i "cat /tmp/held"
  i "systemd-run -q --on-active=1 systemctl reboot"; n "systemd-run -q --on-active=1 systemctl reboot"; sleep 25
  for _ in $(seq 60); do i true 2>/dev/null && n true 2>/dev/null && break; sleep 5; done
  n "systemd-run -q --unit web9000 python3 -m http.server 9000"
  soon 'after a reboot of both: panel' ': running' i "titan panel status"
  soon 'after a reboot of both: node' connected i "titan node list"
  soon 'after a reboot of both: tunnels' '3/3' i "echo \$(titan list | grep -c Connected)/3"
  soon 'after a reboot of both: port' 200 i "curl -so /dev/null -w '%{http_code}' http://$I:8080/";;
update)
  v() { i "rm -rf $D.$1; cp -a $D $D.$1; cd $D.$1; $2; find . -type f ! -name SHA256SUMS -printf '%P\n' | xargs -d '\n' sha256sum >SHA256SUMS"; }
  i "md5sum /usr/local/bin/titan* /etc/titan/panel.toml /etc/titan/*/*.toml" >/tmp/pair.before
  v bad "printf '#!/bin/sh\nexit 1\n' >bin/titan-panel"
  refute 'an update whose panel does not start fails' i "$D.bad/install.sh upgrade </dev/null"
  i "md5sum /usr/local/bin/titan* /etc/titan/panel.toml /etc/titan/*/*.toml" >/tmp/pair.after
  cmp -s /tmp/pair.before /tmp/pair.after && ok '...programs and configuration are the old ones' || bad "$(diff /tmp/pair.before /tmp/pair.after)"
  soon '...panel runs' ': running' i "titan panel status"; soon '...node is back' connected i "titan node list"
  soon '...tunnels are up' '3/3' i "echo \$(titan list | grep -c Connected)/3"
  v new "echo >>bin/titan; echo >>bin/titan-panel"
  check 'upgrade' i "$D.new/install.sh upgrade </dev/null"
  soon '...node and panel' connected i "titan node list"; soon '...tunnels' '3/3' i "echo \$(titan list | grep -c Connected)/3"
  check 'back to the previous version' i "titan update --rollback --yes"
  has '...panel runs' ': running' i "titan panel status"; soon '...node' connected i "titan node list"
  has '...the old programs' "$(awk '/titan-panel/{print $1}' /tmp/pair.before)" i "md5sum /usr/local/bin/titan-panel"
  i "rm /usr/local/lib/titan/menu.sh"; check 'repair' i "$D/install.sh repair </dev/null"; check '...puts a missing file back' i "test -x /usr/local/lib/titan/menu.sh"
  c=$(i "titan node update 'Lab node'" | grep -o 'curl -fsSk.*' | head -n1); check 'update command for the node' n "$c"; soon '...node is back' connected i "titan node list";;
backup)
  i "rm -f /root/b.tar.gz"; check 'backup' i "titan backup /root/b.tar.gz"
  has '...is private' 600 i "stat -c %a /root/b.tar.gz"
  api ports hk 7200=9000 >/dev/null; has 'a change after it' 7200 i "titan port list"
  refute 'a foreign archive is refused' i "titan restore $A --yes"
  check 'restore' i "titan restore /root/b.tar.gz --yes"
  has '...the later change is gone' none i "titan port list | grep 7200; echo none"
  soon '...node' connected i "titan node list"; soon '...tunnels' '3/3' i "echo \$(titan list | grep -c Connected)/3"
  soon '...ports' 200 i "curl -so /dev/null -w '%{http_code}' http://$I:7100/";;
remove)
  check 'remove the panel only' i "titan panel remove"
  has '...ports still work' 200 i "curl -so /dev/null -w '%{http_code}' http://$I:8080/"
  check 'uninstall the node' n "/usr/local/lib/titan/uninstall.sh --yes --purge"
  check 'uninstall Iran' i "/usr/local/lib/titan/uninstall.sh --yes --purge"
  for m in i n; do has "nothing left ($m)" none $m "ls -d /usr/local/bin/titan* /usr/local/lib/titan /etc/titan /var/lib/titan /run/titan* /etc/systemd/system/titan* /etc/systemd/system/*/titan* 2>/dev/null; ip -o link | grep tt-; nft list tables 2>/dev/null | grep titan; echo none" | sed 's/$//'; done
  has 'nothing at all' '^none$' i "ls -d /usr/local/bin/titan* /usr/local/lib/titan /etc/titan /var/lib/titan /run/titan* 2>/dev/null; echo '^none\$'"
  has 'other services untouched' 'user www' i "cat /etc/nginx/nginx.conf";;
esac; done
echo "RESULT pass=$P fail=$F"; exit $((F > 0))
