#!/usr/bin/env bash
# Tunnels made by an older release: under one new end, two new ends, and the old release again.
# usage: legacy.sh OLD_BINARY [TRANSPORT...]
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish; [ $FAIL = 0 ]' EXIT
NEW=$BIN OLDB=$1; shift; L=("${@:-icmp eoip vxlan tcp tcpmux wss raptor quic h2 hekaton}"); read -ra L <<<"${L[*]}"
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; done
link us eth0 ir pub0; link ir eth0 fo eth0
ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
ns fo python3 "$HERE/traffic.py" serve 443 443 >/dev/null & PIDS+=($!)
BIN=$OLDB; engine ir; engine fo; i=0
for x in "${L[@]}"; do i=$((i+1)); p=$((8000+i))
  case $x in icmp|eoip|vxlan)
    t ir create --transport $x --name k$x --role iran --remote 10.50.0.2 --address 10.77.$i.1/30 --peer-address 10.77.$i.2 --key $((40+i)) >/dev/null &&
    t fo create --transport $x --name k$x --role foreign --remote 10.50.0.1 --address 10.77.$i.2/30 --peer-address 10.77.$i.1 --key $((40+i)) >/dev/null &&
    t ir port add k$x $p=443 >/dev/null && t fo set k$x allow_ports=443 >/dev/null;;
  *) T=$(t ir create --transport $x --name k$x --role iran --port $((7000+i)) --forward $p=443/tcp | awk -F': ' '/^Pairing token/{print $2}')
    t fo create --transport $x --name k$x --role foreign --server 10.50.0.1 --port $((7000+i)) --token "$T" >/dev/null;;
  esac && ok "$x made by $("$OLDB" version | cut -d' ' -f2)" || bad "$x"
done
all() { # WORD : every tunnel is connected and carries intact data
  local i=0 x; for x in "${L[@]}"; do i=$((i+1)); wait_state ir k$x Connected 45 >"$W/o" || { bad "$1: $x: $(cat "$W/o")"; continue; }
    for _ in $(seq 40); do ns us timeout 9 python3 "$HERE/traffic.py" tcp 10.60.0.1 $((8000+i)) 1 100 >/dev/null 2>&1 && break; sleep .25; done
    check "$1: $x connected, payload intact" ns us timeout 20 python3 "$HERE/traffic.py" tcp 10.60.0.1 $((8000+i)) 3 200000; done
}
sum() { (cd "$W/$1/etc" && find . -type f -path '*tunnels*' -o -type f -name '*.toml' | sort -u | xargs sha256sum); }
all 'old and old'
sum ir >"$W/a"; sum fo >"$W/b"
engine_stop ir; BIN=$NEW; engine ir; all 'new and old'
engine_stop fo; engine fo; all 'new and new'
diff <(sum ir) "$W/a" >"$W/d" && diff <(sum fo) "$W/b" >>"$W/d" && ok 'files of the tunnels are unchanged' || bad "files changed: $(cat "$W/d")"
for x in "${L[@]}"; do case $x in icmp|tcp|wss|hekaton) continue;; esac
  o=$(t ir create --transport $x --role iran --name again --port 7999 --remote 10.50.0.2 2>&1) && bad "a new $x tunnel was made" || { [[ $o == *'older versions'* ]] && ok "a new $x tunnel is refused, with the reason" || bad "$x: $o"; }; done
x=${L[0]}; t ir stop k$x >/dev/null; wait_state ir k$x Stopped >/dev/null && ok "$x stops" || bad "$x does not stop"; t ir start k$x >/dev/null; wait_state ir k$x Connected 45 >/dev/null && ok "$x starts" || bad "$x does not start"
engine_stop ir; engine_stop fo; BIN=$OLDB; engine ir; engine fo; all 'old again'
diff <(sum ir) "$W/a" >"$W/d" && ok 'still the same files' || bad "files changed: $(cat "$W/d")"
