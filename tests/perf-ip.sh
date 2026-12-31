#!/usr/bin/env bash
# One variable at a time: workers, offload and forwarding engine of an IP tunnel between two namespaces.
# usage: perf-ip.sh METHOD ENGINE [KEY=VALUE...]    settings apply to both ends. 5 s per direction. Nothing else should run.
set -u
. "$(dirname -- "$0")/lib.sh"
trap 'finish >/dev/null 2>&1' EXIT
T=$1 E=$2; shift 2; SET=$(printf ',["%s","%s"]' $(printf '%s\n' "$@" | sed 's/=/ /')); [ $# = 0 ] && SET=
for n in us ir fo; do ip netns add $P$n; ns $n ip link set lo up; ns $n sysctl -qw net.ipv4.ip_forward=1; done
link ir eth0 fo eth0; ns ir ip addr add 10.50.0.1/24 dev eth0; ns fo ip addr add 10.50.0.2/24 dev eth0
link us eth0 ir pub0; ns us ip addr add 10.60.0.2/24 dev eth0; ns ir ip addr add 10.60.0.1/24 dev pub0
engine ir; engine fo
q() { ip netns exec $P$1 python3 -I "$HERE/ctl.py" "$W/$1/run/control.sock" "$2" ${3:+"$3"}; }
o=$(q ir "{\"op\":\"create\",\"spec\":{\"role\":\"iran\",\"transport\":\"$T\",\"name\":\"d1\",\"remote\":\"10.50.0.2\",\"forward\":\"8080=443/tcp\",\"settings\":[[\"engine\",\"$E\"]$SET]}}") || { echo "$o"; exit 1; }
tok=$(python3 -I -c 'import json,sys;t=json.loads(sys.argv[1]).get("token");print(",\"token\":\"%s\""%t if t else "")' "$o")
o=$(q fo "{\"op\":\"create\",\"spec\":{\"role\":\"foreign\",\"transport\":\"$T\",\"name\":\"d1\",\"remote\":\"10.50.0.1\",\"allow_ports\":\"443\"$tok,\"settings\":[[\"engine\",\"$E\"]$SET]}}") || { echo "$o"; exit 1; }
wait_state ir d1 Connected >/dev/null || { t ir status d1; exit 1; }
A=$(q ir '{"op":"status","name":"d1"}' "d['peer_address']")
K=$(head -c32 /dev/zero | tr '\0' 'k' | base64 | tr '+/' '-_' | tr -d '=')
port=$(q fo "{\"op\":\"labserve\",\"name\":\"d1\",\"key\":\"$K\",\"id\":\"n2\",\"ttl\":60}" "str(d['port'])")
cpu() { awk '/^cpu /{print $2+$3+$4+$7+$8}' /proc/stat; }   # hundredths of a second, all processors
L="$T $E ${*:-defaults}"
for s in 1 8; do c=$(cpu)
  o=$(q ir "{\"op\":\"labmeasure\",\"name\":\"d1\",\"port\":$port,\"key\":\"$K\",\"id\":\"n2\",\"plan\":{\"warm_up\":1,\"seconds\":5,\"streams\":$s,\"probes\":50,\"upload_first\":false}}")
  python3 -I -c 'import json,sys;d=json.loads(sys.argv[1]);print("%-34s test path  %s stream(s)  down %6.0f  up %6.0f Mbit/s  RTT %.2f ms  loaded %.2f / %.2f ms  CPU %.1f s"%(sys.argv[2],sys.argv[3],d["download"]["mbps"],d["upload"]["mbps"],d["idle"]["rtt_p50_ms"],d["download"]["loaded"]["rtt_p50_ms"],d["upload"]["loaded"]["rtt_p50_ms"],int(sys.argv[4])/100))' "$o" "$L" $s $(($(cpu)-c)) || echo "$o"
done
q fo '{"op":"labstop","name":"d1"}' >/dev/null
[ -n "${PATHS:-}" ] || exit 0
# The same line by three ways: inside the tunnel without any forwarding, and a user's way through the real port.
ns fo iperf3 -s -p 443 >/dev/null 2>&1 & PIDS+=($!); sleep .5
run() { "$@" -J -P 8 -t 5 -O 1 | python3 -I -c 'import json,sys;print("%.0f"%(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6))'; }
printf '%-34s inner, no forwarding  8 stream(s)  down %6s  up %6s Mbit/s\n' "$L" "$(run ns ir iperf3 -c "$A" -p 443 -R)" "$(run ns ir iperf3 -c "$A" -p 443)"
printf '%-34s real port, from a user 8 stream(s)  down %6s  up %6s Mbit/s\n' "$L" "$(run ns us iperf3 -c 10.60.0.1 -p 8080 -R)" "$(run ns us iperf3 -c 10.60.0.1 -p 8080)"
exit 0
