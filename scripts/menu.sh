#!/usr/bin/env bash
# TITAN TUNNEL menu. A thin front end: every action is a `titan` subcommand, so the menu,
# the command line and the web panel always work on the same configuration.
set -u
T=${TITAN_BIN:-/usr/local/bin/titan}
CONF=${TITAN_CONFIG:-/etc/titan}
VER=$("$T" version 2>/dev/null | awk '{print $2}')
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  G=$'\e[38;5;117m' E=$'\e[32m' R=$'\e[31m' D=$'\e[90m' B=$'\e[1m' Z=$'\e[0m'
else G='' E='' R='' D='' B='' Z=''; fi

head1() { printf '\n%s▌ %s%s\n' "$G" "$1" "$Z"; }
err()   { printf '  %s✗ %s%s\n' "$R" "$1" "$Z"; }
good()  { printf '  %s✓%s %s\n' "$E" "$Z" "$1"; }
# ask PROMPT VAR [DEFAULT]; end of input leaves the menu
ask() {
  local _in  # must not shadow the caller's variable
  read -r -p "  ${G}›${Z} $1${3:+ [$3]}: " _in || exit 0
  _in=${_in:-${3:-}}; _in="${_in#"${_in%%[![:space:]]*}"}"; _in="${_in%"${_in##*[![:space:]]}"}"
  printf -v "$2" '%s' "$_in"
}
yes()   { local a; ask "$1 (yes/no)" a no; [[ $a == yes || $a == y ]]; }
pause() { local _; read -r -p "  ${D}Press Enter to continue${Z}" _ || exit 0; }
jget()  { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -n1; }
show()  { "$T" "$@" 2>&1 | sed 's/^/  /'; return "${PIPESTATUS[0]}"; }
# choose TITLE VAR "Label|description"... ; 0 and end of input go back
choose() {
  local _title=$1 _var=$2 _i=0 _x _n _back=${BACK:-Back}; shift 2; _n=$#
  [[ -z $_title ]] || head1 "$_title"
  for _x in "$@"; do _i=$((_i+1)); printf '  %s%d.%s %-26s %s%s%s\n' "$G" $_i "$Z" "${_x%%|*}" "$D" "$([[ $_x == *'|'* ]] && echo "${_x#*|}")" "$Z"; done
  printf '  %s0.%s %s\n' "$G" "$Z" "$_back"
  while :; do
    ask 'Select an option' "$_var"
    [[ ${!_var} =~ ^[0-9]{1,3}$ ]] && (( 10#${!_var} <= _n )) && { printf -v "$_var" '%d' "$((10#${!_var}))"; return; }
    err "Invalid choice. Enter a number between 0 and $_n."
  done
}

show_local() { # show_local [PEER]
  local o
  o=$("$T" discover "$@" 2>&1) || { err "$o"; return 1; }
  awk -F': ' '/^Interface|^Local/{print "  " $0} /^Behind NAT/ && /likely/{print "  Note            : private address, this server is behind NAT"} /^Behind/{exit}' <<<"$o"
}

# ---------------------------------------------------------------- tunnels
direct() { # role transport title
  local role=$1 tr=$2 peer out='' extra=() more=() addr paddr tok='' a side=server mode ports eng
  head1 "$3, ${role^^}"
  ask 'Peer IP' peer; [[ -n $peer ]] || return
  if [[ $tr == udp || $tr == rawtcp || $tr == esp ]] && [[ $role == foreign ]]; then ask 'Pairing token of the Iran server' tok; [[ -n $tok ]] || return; fi
  show_local "$peer" || { pause; return; }
  [[ $role == foreign ]] || side=client
  if [[ $tr != gre && $tr != ipip ]]; then
    echo '  One end waits (server), the other one calls (client). Usually the foreign server waits.'
    ask 'Role of this end (server or client)' side "$side"; more+=(--side "$side")
  fi
  echo '  Profiles: throughput, gaming (one worker, short queues), throughput-gaming'
  ask Profile mode throughput; more+=(--mode "$mode")
  if [[ $role == iran ]]; then
    ask 'Ports for users, empty for none (443, 8080=80, 5000-5010/udp)' ports
    if [[ -n $ports ]]; then
      echo '  Engines: titan, nftables (kernel, needs IP forwarding), haproxy (TCP only)'
      ask 'Forwarding engine' eng titan; more+=(--forward "$ports" --engine "$eng")
    fi
  else
    ask 'Ports that users in Iran may reach here, empty for none' ports
    [[ -z $ports ]] || more+=(--allow-ports "$ports")
    ask 'Forwarding engine chosen in Iran' eng titan; more+=(--engine "$eng")
  fi
  while :; do
    # Both servers derive the same subnet from the two endpoint addresses. That
    # is impossible behind NAT, so ask only then, or after a conflict.
    if [[ $out == *conflicts* ]] || "$T" discover "$peer" | grep -q 'likely'; then
      echo '  Tunnel addresses must be entered explicitly (use the same pair on both servers).'
      ask 'Tunnel address (CIDR)' addr; [[ -n $addr ]] || return
      ask 'Peer tunnel address' paddr; [[ -n $paddr ]] || return
      extra=(--address "$addr" --peer-address "$paddr")
    fi
    # The token goes through stdin so it never shows up in the process list.
    if out=$(printf '%s' "$tok" | "$T" create --transport "$tr" --role "$role" --remote "$peer" "${more[@]}" ${extra[@]+"${extra[@]}"} ${tok:+--token -} 2>&1); then
      sed -n '/^Tunnel address/,$p' <<<"$out" | sed "s/^/  /"
      watch_peer "$(awk -F': ' '/^Tunnel  /{print $2; exit}' <<<"$out")"
      return
    fi
    err "$out"
    [[ $out == *conflicts* ]] || { pause; return; }
  done
}

vip() { # role id title
  local role=$1 tr=$2 peer tok='' more=() out side=server v ports eng adv k
  want() { # want "PROMPT" OPTION DEFAULT : only what differs from the default is passed on
    ask "$1" v "$3"; [[ -z $v || $v == "$3" ]] || more+=("--$2" "$v")
  }
  head1 "VIP $3, ${role^^}"
  ask 'Address of the other server' peer; [[ -n $peer ]] || return
  if [[ $role == foreign ]]; then side=client; ask 'Pairing token of the Iran server' tok; [[ -n $tok ]] || return; fi
  show_local "$peer" || { pause; return; }
  ask 'This end waits or calls (server or client)' side "$side"; more+=(--side "$side")
  want 'Made for (balanced, fast, latency, resource)' tuning_profile balanced
  want 'Encryption (true or false)' enable_encryption true
  [[ $v == false ]] || want 'Cipher (aes-256-gcm, chacha20-poly1305, aes-128-gcm)' algorithm aes-256-gcm
  ask 'More settings? (yes/no)' adv no
  if [[ $adv == y* ]]; then
    want 'Repair lost packets (auto, strong, off)' error_correction auto
    [[ $tr != vip.icmp ]] || { want 'Message type' icmp_type 0; want 'Message code' icmp_code 0; }
    want 'Largest packet (MTU)' mtu 1320
    want 'Check port inside the tunnel' health_port 1234
    want 'Tunnel interface name' tun_name auto
    want 'Inside address of this server, with prefix' address auto; [[ $v == auto ]] || want 'Inside address of the other server' peer_address ''
    want 'Own address to use' local auto
    want 'Network card' nic auto
    want 'Rounds to harden the extra secret' kdf_iterations 100000
    want 'Adapt to the server (true or false)' auto_tuning true
    want 'Workers (0 = auto)' workers 0
    want 'Packets per batch' batch_size 2048
    want 'Send buffer, bytes (0 = auto)' so_sndbuf 0
    want 'Receive buffer, bytes (0 = auto)' so_rcvbuf 0
    want 'Ask the other server every (seconds)' heartbeat_interval 10
    want 'Count it as lost after (seconds)' heartbeat_timeout 25
    want 'Connect again by itself (true or false)' auto_reconnect true
    want 'Write to the log (panic, fatal, error, warn, info, debug, trace)' log_level info
    echo '  An extra secret of your own: later, under Manage Tunnels, Edit. It must be the same on both servers.'
  fi
  if [[ $role == iran ]]; then
    ask 'Ports for users, empty for none (443, 8080=80, 5000-5010/udp)' ports; k=forward
    [[ -z $ports ]] || { echo '  Forwarders: titan, nftables (kernel, needs IP forwarding), haproxy (TCP only)'; ask Forwarder eng titan; more+=(--engine "$eng"); }
  else
    ask 'Ports that users in Iran may reach here, empty for none' ports; k=allow-ports
    ask 'Forwarder chosen in Iran' eng titan; more+=(--engine "$eng")
  fi
  [[ -z $ports ]] || more+=("--$k" "$ports")
  # The token goes through stdin so it never shows up in the process list.
  out=$(printf '%s' "$tok" | "$T" create --transport "$tr" --role "$role" --remote "$peer" "${more[@]}" ${tok:+--token -} 2>&1) || { err "$out"; pause; return; }
  sed -n '/^Tunnel address/,$p' <<<"$out" | sed "s/^/  /"
  watch_peer "$(awk -F': ' '/^Tunnel  /{print $2; exit}' <<<"$out")"
}

watch_peer() { # wait for a verified peer; any key returns to the menu
  local n=$1 s i
  echo '  Waiting for peer...  (press any key to return)'
  for ((i = 0; i < 300; i++)); do
    s=$("$T" status "$n" --json 2>/dev/null | jget state)
    [[ $s == connected ]] && { good 'Tunnel connected.'; pause; return; }
    [[ $s == error ]] && { err "$("$T" status "$n" | sed -n 's/^Detail *: //p')"; pause; return; }
    read -r -s -n1 -t1 && return
  done
  echo '  Peer has not connected yet; the tunnel keeps waiting in the background.'; pause
}

reverse() { # role transport title
  local role=$1 tr=$2 port fwd srv tok out mode
  head1 "$3, ${role^^}"
  show_local || { pause; return; }
  if [[ $role == iran ]]; then
    ask 'Tunnel port' port 7000
    ask 'Forward ports' fwd 443,8443
    echo '  Modes: normal, strong (up to 4 links per transfer), max (up to 8, most bandwidth and most load)'
    ask Mode mode normal
    out=$("$T" create --transport "$tr" --role iran --port "$port" --forward "$fwd" --mode "$mode" 2>&1) || { err "$out"; pause; return; }
    sed -n '/^Pairing\|^Token/s/^/  /p' <<<"$out"
    good 'Tunnel created.'
  else
    ask 'Iran IP' srv; [[ -n $srv ]] || return
    ask 'Tunnel port' port 7000
    ask 'Pairing token' tok; [[ -n $tok ]] || return
    # The token goes through stdin so it never shows up in the process list.
    out=$(printf '%s' "$tok" | "$T" create --transport "$tr" --role foreign --server "$srv" --port "$port" --token - 2>&1) || { err "$out"; pause; return; }
    sed -n '/^Allowed ports/s/^/  /p; /^The token names/s/^/  /p' <<<"$out"
  fi
  watch_peer "$(awk -F': ' '/^Tunnel  /{print $2; exit}' <<<"$out")"
}

create() {
  local a f role c want title
  choose 'CREATE TUNNEL: THIS SERVER' a 'Iran Server|users connect here' 'Foreign Server|their traffic comes out here'
  case $a in 1) role=iran;; 2) role=foreign;; *) return;; esac
  choose 'CREATE TUNNEL: CATEGORY' f 'Reverse|the foreign server calls Iran, works behind NAT' 'Direct|known IP tunnels' 'VIP|six ways through a network, repairs lost packets'
  case $f in 1) want=reverse title=REVERSE;; 2) want=ip title=DIRECT;; 3) want=vip title=VIP;; *) return;; esac
  # The engine's own list in its order, each with the reason if it is not usable here.
  local rows=() ids=() no name id safe why
  while read -r no name id safe why; do
    [[ $id == "$want".* ]] || continue
    ids+=("$id"); rows+=("$name|$safe${why:+, $why}")
  done < <("$T" methods 2>/dev/null | sed -n 's/^ \([0-9]*\) *\(.\{10\}\) \([a-z.]*\) *\(not encrypted\|encrypted\|unknown\) *\(.*\)$/\1\t\2\t\3\t\4\t\5/p' | sed 's/ *\t/\t/g; s/ /~/g; s/\t/ /g')
  (( ${#ids[@]} )) || { err 'The engine did not list its protocols.'; pause; return; }
  rows=("${rows[@]//\~/ }")
  choose "CREATE TUNNEL: $title PROTOCOL" c "${rows[@]}"
  (( c )) || return
  name=${rows[c-1]%%|*}
  case ${ids[c-1]} in
    vip.*) vip $role "${ids[c-1]}" "$name";;
    ip.*) direct $role "${ids[c-1]#ip.}" "$name";;
    reverse.ws) reverse $role wss "$name";;
    reverse.*) reverse $role "${ids[c-1]#reverse.}" "$name";;
  esac
}

pick() { # pick TITLE VAR
  local list sel o  # must not shadow the caller's variable
  o=$("$T" list 2>&1) || { err "$o"; pause; return 1; }
  mapfile -t list < <(sed -n 's/^[0-9]*\. \([^ ]*\) *\(.*\)/\1|\2/p' <<<"$o")
  (( ${#list[@]} )) || { head1 "$1"; echo '  No tunnels yet.'; pause; return 1; }
  choose "$1" sel "${list[@]}"
  (( sel )) || return 1
  printf -v "$2" '%s' "${list[sel-1]%%|*}"
}

edit() {
  local n=$1 rows c k v tok=() i
  while :; do
    mapfile -t rows < <("$T" settings "$n"); (( ${#rows[@]} )) || return
    for i in "${!rows[@]}"; do rows[i]="${rows[i]%%=*}|${rows[i]#*=}"; done
    tok=(); "$T" status "$n" --json | grep -q '"paired"' && "$T" status "$n" --json | jget role | grep -q iran && tok=('New pairing token')
    choose "EDIT $n" c "${rows[@]}" ${tok[@]+"${tok[@]}"}
    (( c )) || return
    if (( c > ${#rows[@]} )); then show token "$n"; pause; continue; fi
    k=${rows[c-1]%%|*}
    # What nobody may see does not go through the process list.
    case $k in psk|socks_auth) show set "$n" "$k=-"; pause; continue;; esac
    ask "$k" v "${rows[c-1]#*|}"
    show set "$n" "$k=$v"; pause
  done
}

manage() {
  local n=$1 c s v
  while :; do
    s=$("$T" status "$n" --json 2>/dev/null | jget state); [[ -n $s ]] || return
    choose "TUNNEL $n" c Status Restart "$([[ $s == stopped ]] && echo Start || echo Stop)" Edit Logs Delete 'Live view' 'Ping through it' 'Stored and active settings' 'Start with the server|on or off'
    case $c in
      1) echo; show status "$n"; pause;;
      2) show restart "$n"; pause;;
      3) if [[ $s == stopped ]]; then show start "$n"; else show stop "$n"; fi; pause;;
      4) edit "$n";;
      5) show logs "$n" | tail -n 40; pause;;
      6) yes "Delete $n?" && { show delete "$n"; pause; return; };;
      7) "$T" monitor "$n";;
      8) show ping "$n" 20; pause;;
      9) show config "$n"; pause;;
      10) ask 'on or off' v on; show boot "$n" "$v"; pause;;
      *) return;;
    esac
  done
}
tunnels() { local c n; while :; do choose TUNNELS c 'Create Tunnel' 'Manage Tunnels|status, start, stop, edit, delete'; case $c in 1) create;; 2) pick 'MANAGE TUNNELS' n && manage "$n";; *) return;; esac; done; }

# ---------------------------------------------------------------- ports
ports() {
  local c n p id
  while :; do
    head1 'PORT FORWARDING'; show port list || { pause; return; }
    choose '' c 'Add ports|443, 8080=80, 5000-5010/udp' 'Change a rule' 'Switch a rule on' 'Switch a rule off' 'Delete a rule' 'Balancers|one port over several tunnels'
    (( c )) || return
    (( c == 6 )) && { balancers; continue; }
    pick 'WHICH TUNNEL?' n || continue
    if (( c == 1 )); then
      ask Ports p; [[ -n $p ]] || continue
      show port add "$n" "$p"; pause; continue
    fi
    ask 'Number of the rule (column No.)' id; [[ $id =~ ^[0-9]+$ ]] || { err 'This is not a number.'; continue; }
    case $c in
      2) ask 'New ports' p; [[ -n $p ]] && show port edit "$n" "$id" --ports "$p";;
      3) show port enable "$n" "$id";; 4) show port disable "$n" "$id";;
      5) yes "Delete rule $id of $n? Its port closes at once." && show port delete "$n" "$id";;
    esac
    pause
  done
}

balancers() {
  local c n p t s
  while :; do
    head1 'BALANCERS'; show balancer list || { pause; return; }
    choose '' c 'Create or change|one port, several tunnels' Start Stop Delete
    (( c )) || return
    ask 'Name of the balancer' n; [[ -n $n ]] || continue
    case $c in
      1) show list; ask 'Ports' p 443; ask 'Tunnels (name or name:weight, separated by commas)' t; [[ -n $t ]] || continue
         ask 'Strategy (least, round, latency, loss, quality, speed, failover, source)' s least
         show balancer save "$n" --ports "$p" --tunnels "$t" --strategy "$s";;
      2) show balancer start "$n";; 3) show balancer stop "$n";;
      4) yes "Delete balancer $n? Its ports close at once." && show balancer delete "$n";;
    esac
    pause
  done
}

# ---------------------------------------------------------------- panel and nodes
panel() {
  local c f
  if [[ -f $CONF/node.toml ]]; then head1 'WEB PANEL'; echo '  This server is a node. The panel runs on your Iran server.'; pause; return; fi
  while [[ ! -f $CONF/panel.toml ]]; do
    choose 'WEB PANEL' c 'Install Web Panel|for the Iran server; asks for port, user and password'
    (( c )) || return
    "$T" panel setup; pause
  done
  while [[ -f $CONF/panel.toml ]]; do
    choose 'MANAGE WEB PANEL' c 'Address and state' 'Change settings|address, port, path, certificate' 'New password' 'Restart|tunnels are not affected' 'Stop' '24-hour observation' 'Remove panel|tunnels stay'
    case $c in
      1) show panel status;; 2) "$T" panel setup;; 3) "$T" panel password;; 4) show panel restart;; 5) show panel stop;;
      6) show panel observe; choose '24-HOUR OBSERVATION' c 'Start for 24 hours' 'End now' 'Export to a file'
         case $c in 1) show panel observe start 24;; 2) show panel observe stop;; 3) ask 'File (.csv or .json)' f /root/titan-observation.json; show panel export "$f" 24;; *) continue;; esac;;
      7) yes 'Remove the panel, its nodes and records? Tunnels stay.' && show panel remove;;
      *) return;;
    esac
    pause
  done
}
nodes() {
  local c n
  if [[ ! -f $CONF/panel.toml ]]; then
    while :; do
      choose 'NODE OF A PANEL' c 'Connect this server to a panel|needs the join code of the panel' 'State of the connection' 'Test the connection' 'Leave the panel|tunnels stay'
      case $c in
        1) ask 'Join code' n; [[ -n $n ]] && printf '%s\n' "$n" | "$T" node join - 2>&1 | sed 's/^/  /';;
        2) show node status;; 3) show node test;; 4) yes 'Leave the panel?' && show node leave;; *) return;;
      esac; pause
    done
  fi
  while :; do
    head1 NODES; show node list || { pause; return; }
    choose '' c 'Add foreign server|makes the command for that server' 'Add Iran server|an additional one; it runs no panel' 'Update command|for a node that is connected already' 'Revoke a node|the panel refuses it from now on' 'Remove a node'
    (( c )) || return
    ask 'Name of the node' n; [[ -n $n ]] || continue
    case $c in 1) show node add "$n";; 2) show node add "$n" --iran;; 3) show node update "$n";; 4) yes "Revoke $n?" && show node revoke "$n";; 5) yes "Remove $n?" && show node remove "$n";; esac
    pause
  done
}

# ---------------------------------------------------------------- the rest
accel() {
  local c
  while :; do
    head1 'HEKATON ACCELERATOR'; show accel status
    choose '' c 'Kernel Compatibility|can this kernel run it' 'Switch on|now and at every start' 'Switch off' 'Kernel upgrade|optional, asks before it does anything'
    case $c in 1) echo; show kernel;; 2) show accel enable;; 3) show accel disable;; 4) "$T" kernel upgrade;; *) return;; esac; pause
  done
}
diagnostics() {
  local c n mb a b more=(); [[ ! -f $CONF/panel.toml ]] || more=('Compare protocols|between an Iran and a foreign server' 'Speed of a tunnel' 'MTU of a tunnel')
  while :; do
    choose 'TESTS AND DIAGNOSTICS' c 'Bandwidth Test|sends real traffic at full speed' 'Load check|five seconds, sends nothing' 'Kernel Compatibility' ${more[@]+"${more[@]}"}
    case $c in
      1) pick 'BANDWIDTH TEST' n || continue; ask 'Seconds per direction' secs 10; echo '  Measuring...'; show bench "$n" --seconds "$secs";;
      2) echo '  Watching...'; show diagnose;; 3) echo; show kernel;;
      4) show node list; ask 'Iran server (name, or 0 for this one)' a 0; ask 'Foreign server' b; [[ -n $b ]] || continue
         "$T" panel test "$a" "$b" --dry && yes 'Start this test?' && "$T" panel test "$a" "$b";;
      5) show panel tunnels; ask Tunnel n; [[ -n $n ]] && "$T" panel speed "$n";;
      6) show panel tunnels; ask Tunnel n; [[ -n $n ]] && "$T" panel mtu "$n";; *) return;;
    esac; pause
  done
}
logs() {
  local c n
  while :; do
    choose LOGS c 'Tunnel log' 'Engine log' 'Panel or agent log' 'Last errors' 'Live view of all tunnels'
    case $c in
      1) pick 'WHICH TUNNEL?' n || continue; show logs "$n" | tail -n 40;;
      2) show logs | tail -n 40;;
      3) journalctl -u titan-panel -u titan-agent -n 40 --no-pager 2>&1 | sed 's/^/  /';;
      4) show last-error;; 5) "$T" monitor; continue;; *) return;;
    esac; pause
  done
}
system() {
  local c p u a
  while :; do
    head1 'SYSTEM AND SERVICES'; show system
    choose '' c 'Look at a profile|fast, balance or latency; changes nothing' 'Apply a profile|for the whole server, asks first' 'Take the profile back' 'IP forwarding|needed by the nftables engine' \
      'Connection check|100 pings every 10 minutes' 'Services|HAProxy and SOCKS5 servers' 'Who changed what'
    case $c in
      1) ask 'Profile (fast, balance, latency)' p balance; show system preview "$p";;
      2) ask 'Profile (fast, balance, latency)' p balance; "$T" system apply "$p";;
      3) yes 'Take the profile back?' && show system restore;;
      4) ask 'on or off' p on; "$T" system forwarding "$p";;
      5) ask 'on or off' p on; show system monitor "$p";;
      6) show services; ask 'Service (haproxy, danted, sockd), empty to go back' u; [[ -n $u ]] || continue
         ask 'Action (start, stop, restart, reload, enable, disable)' a; [[ -n $a ]] && show services "$a" "$u";;
      7) show audit | tail -n 40;; *) return;;
    esac; pause
  done
}
maintain() {
  local c f
  while :; do
    choose 'UPDATE AND BACKUP' c 'Update|from a release archive on this server' 'Back to the previous version' 'Backup|configuration, keys and records in one file' 'Restore'
    case $c in
      1) ask 'Archive path' f; [[ -n $f ]] || continue; "$T" update "$f"; pause; exec "$T";;
      2) "$T" update --rollback; pause; exec "$T";;
      3) ask 'File' f "/root/titan-backup-$(date +%Y%m%d).tar.gz"; show backup "$f"; pause;;
      4) ask 'File' f; [[ -n $f ]] && { "$T" restore "$f"; pause; };;
      *) return;;
    esac
  done
}
state_line() {
  local l up n p x=''
  l=$("$T" list 2>/dev/null) || { printf '  %s✗ engine is not running: systemctl start titan%s\n' "$R" "$Z"; return; }
  n=$(grep -c '^[0-9]*\. ' <<<"$l"); up=$(grep -c 'Connected' <<<"$l"); p=$("$T" port list 2>/dev/null | grep -c ' on  ')
  if [[ -f $CONF/panel.toml ]]; then systemctl is-active --quiet titan-panel 2>/dev/null && x=' · panel on' || x=' · panel off'; fi
  [[ -f $CONF/node.toml ]] && x=' · node of a panel'
  printf '  %s%s%s %d/%d tunnels up · %d port rules%s\n' "$([[ $n -gt 0 && $up -eq $n ]] && echo "$E" || echo "$D")" '●' "$Z" "$up" "$n" "$p" "$x"
}

[[ $EUID -eq 0 ]] || { err 'Root privileges required.'; exit 1; }
trap 'echo; exit 0' INT
while :; do
  printf '\n%sTITAN TUNNEL%s\n%sv%s · INM LABS%s\n' "$G$B" "$Z" "$D" "$VER" "$Z"; state_line; echo
  BACK=Exit choose '' c 'Web Panel|install or manage it (Iran server)' 'Nodes|Iran and foreign servers of the panel' 'Tunnels|create and manage' 'Port Forwarding|add, change, switch off' \
    'HEKATON Accelerator|kernel support, on and off' 'Tests and Diagnostics|bandwidth, load, kernel' 'Logs and Live View' 'Update and Backup' Uninstall 'System and Services|profiles, IP forwarding, HAProxy, SOCKS5'
  case $c in
    1) panel;; 2) nodes;; 3) tunnels;; 4) ports;; 5) accel;; 6) diagnostics;; 7) logs;; 8) maintain;;
    9) head1 UNINSTALL; "$T" uninstall; [[ -x $T ]] || exit 0;; 10) system;; 0) exit 0;;
  esac
done
