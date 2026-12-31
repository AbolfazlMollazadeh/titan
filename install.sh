#!/usr/bin/env bash
# TITAN TUNNEL installer.
#
# From an unpacked release archive it uses the local files only and downloads nothing. Started without one,
#   bash <(curl -fsSL https://raw.githubusercontent.com/AbolfazlMollazadeh/titan/main/install.sh)
# it gets the latest release from GitHub, checks its SHA-256 and goes on from there; TITAN that is installed already is updated.
#   TITAN_VERSION=0.1.6           this version instead of the latest one
#
#   install.sh                    asks what to do (without a terminal: installs or upgrades)
#   install.sh iran [OPTIONS]     web panel and engine; OPTIONS go to 'titan panel setup'
#   install.sh node [--code CODE] foreign or additional Iran server: engine and agent, no web panel;
#                                 the join code says which of the two
#   install.sh standalone         engine and command line only
#   install.sh upgrade | repair | uninstall
#   --accel                       also switch the optional HEKATON accelerator on
#
# Everything can be repeated. If a step fails, the state before it is restored.
# Other services, firewall rules and kernel settings are never touched.
set -Eeuo pipefail

# ---------------------------------------------------------------- without an archive: get one
online() {
  local repo=https://github.com/AbolfazlMollazadeh/titan bin=/usr/local/bin/titan arch v n u have='' get n2
  stop() { echo "Error: $*" >&2; exit 1; }
  case ${1:-} in -h|--help) echo "usage: install.sh [iran|node|standalone|upgrade|repair|uninstall] [OPTIONS]; see $repo"; exit 0;; esac
  [[ $EUID -eq 0 ]] || stop 'run as root (sudo -i first)'
  for n in curl tar gzip sha256sum systemctl; do command -v "$n" >/dev/null || stop "$n is missing on this server"; done
  case $(uname -m) in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) stop "no package for $(uname -m); AMD64 and ARM64 only";; esac
  get=(curl -fL --proto '=https' --proto-redir '=https' --connect-timeout 15 --retry 3)
  v=${TITAN_VERSION:-}; v=${v#v}
  if [[ -z $v ]]; then
    u=$("${get[@]}" -sS -o /dev/null -w '%{url_effective}' "$repo/releases/latest") || stop "GitHub cannot be reached from here. Copy the archive by hand: $repo#en"
    v=${u##*/tag/v}
  fi
  [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.-]*$ ]] || stop 'no released version found'
  [[ ! -x $bin ]] || have=$("$bin" version 2>/dev/null | awk '{print $2}') || have=''
  if [[ -n $have && $# -eq 0 ]]; then
    if [[ $have == "$v" ]]; then echo "TITAN $v is installed already. Menu: titan"; exit 0; fi
    [[ $(printf '%s\n' "$have" "$v" | sort -V | tail -n1) == "$v" ]] || stop "TITAN $have is installed and newer than $v; nothing changed"
  fi
  n=TITAN-v$v-linux-$arch; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
  echo "TITAN $v for $arch"
  for u in "$n.tar.gz" "$n.tar.gz.sha256"; do
    if [[ $u == *.sha256 ]]; then "${get[@]}" -sS -o "$W/$u" "$repo/releases/download/v$v/$u"; else "${get[@]}" -# -o "$W/$u" "$repo/releases/download/v$v/$u"; fi \
      || stop "download of $u failed; nothing changed"
  done
  (cd "$W" && [[ $(awk '{print $2}' "$n.tar.gz.sha256") == "$n.tar.gz" ]] && sha256sum --quiet --strict -c "$n.tar.gz.sha256") || stop 'checksum mismatch; nothing changed'
  if [[ -n $have && $# -eq 0 ]]; then
    u=/root/titan-$have-before-$v-$(date +%Y%m%d%H%M%S).tar.gz
    echo "Update from $have to $v. Tunnels are kept; those that TITAN runs itself reconnect once."
    if [[ -t 1 ]] && : 2>/dev/null </dev/tty; then
      read -r -p 'Go on? (Y/n) ' n2 </dev/tty || n2=n
      [[ -z $n2 || ${n2,,} == y || ${n2,,} == yes ]] || { echo 'Nothing changed.'; exit 0; }
    fi
    echo "Backup, holds private keys: $u"
    "$bin" backup "$u" || stop 'the backup failed; nothing changed'
    "$bin" update "$W/$n.tar.gz" --yes || exit
    echo 'Way back: titan update --rollback. Other servers: titan node update NAME'
    exit 0
  fi
  tar xzf "$W/$n.tar.gz" -C "$W" --no-same-owner
  # Started through a pipe, the questions still go to the terminal.
  if [[ ! -t 0 && -t 1 && " $* " != *" --password-stdin "* && " $* " != *" --code - "* ]] && : 2>/dev/null </dev/tty; then bash "$W/$n/install.sh" "$@" </dev/tty; else bash "$W/$n/install.sh" "$@"; fi
  exit
}
HERE=''; [[ ! -f ${BASH_SOURCE[0]:-} ]] || HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# A git checkout holds no programs either. An archive always has at least one of these files, also when it is damaged.
if [[ -z $HERE || ! -f $HERE/SHA256SUMS && ! -f $HERE/VERSION && ! -f $HERE/bin/titan ]]; then online "$@"; fi
cd -- "$HERE"
BIN=/usr/local/bin/titan PANEL=/usr/local/bin/titan-panel AGENT=/usr/local/bin/titan-agent
LIB=/usr/local/lib/titan DOC=/usr/local/share/doc/titan SYS=/etc/systemd/system CONF=/etc/titan DATA=/var/lib/titan
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then G=$'\e[38;5;117m' E=$'\e[32m' R=$'\e[31m' Y=$'\e[33m' D=$'\e[90m' Z=$'\e[0m'; else G='' E='' R='' Y='' D='' Z=''; fi
die()  { echo "${R}Error: $*${Z}" >&2; exit 1; }
good() { echo "  ${E}✓${Z} $*"; }
warn() { echo "  ${Y}!${Z} $*"; }
head1() { printf '\n%s%s%s\n' "$G" "$1" "$Z"; }
TTY=''; [[ -t 0 && -t 1 || -n ${TITAN_ASK:-} ]] && TTY=1
ask() { local _in; read -r -p "  ${G}›${Z} $1${3:+ [$3]}: " _in || { echo; die 'cancelled; nothing was changed'; }; printf -v "$2" '%s' "${_in:-${3:-}}"; }
yes() { local a; ask "$1 (${3:-y/N})" a; a=${a:-${2:-n}}; [[ ${a,,} == y || ${a,,} == yes ]]; }

# ---------------------------------------------------------------- what to do
MODE='' ACCEL='' CODE='' ARGS=()
while (($#)); do case $1 in
  iran|node|standalone|upgrade|repair|uninstall) [[ -z $MODE ]] || die "choose one of $MODE and $1"; MODE=$1;;
  --accel) ACCEL=1;;
  --code) [[ $# -ge 2 ]] || die '--code needs a value'; CODE=$2; shift;;
  -h|--help) sed -n '2,19s/^# \{0,1\}//p' "$0"; exit 0;;
  *) [[ $MODE == iran ]] || die "unknown option $1"; ARGS+=("$1");;
esac; shift; done
[[ $EUID -eq 0 ]] || die 'run as root'
KIND=full; [[ -f bin/titan-panel ]] || KIND=node
HAVE=''; if [[ -x $BIN ]]; then HAVE=standalone; [[ ! -f $CONF/node.toml ]] || HAVE=node; [[ ! -f $CONF/panel.toml ]] || HAVE=iran; fi
# Started by the updater of an older version: no questions.
if ps -o args= -p "$PPID" 2>/dev/null | grep -q 'update\.sh'; then TTY=''; fi
if [[ -z $MODE && -n $TTY && -z $ACCEL ]]; then
  printf '\n%sTITAN TUNNEL%s  %s\n%sINM LABS%s\n' "$G" "$Z" "$(cat VERSION 2>/dev/null)" "$D" "$Z"
  [[ -z $HAVE ]] || echo "  Installed here: $("$BIN" version 2>/dev/null), $HAVE"
  head1 INSTALL
  echo '  1. Iran Server       Web panel and engine (one panel manages all servers)'
  echo '  2. Node              Foreign or additional Iran server: lightweight agent, no panel'
  echo '  3. Standalone CLI    Engine and command line only'
  echo '  4. Upgrade           Keep everything, install this version'
  echo '  5. Repair            Put all program files back and check them'
  echo '  6. Uninstall'
  echo '  0. Exit'
  while :; do
    ask 'Select an option' c
    case $c in 1) MODE=iran;; 2) MODE=node;; 3) MODE=standalone;; 4) MODE=upgrade;; 5) MODE=repair;; 6) MODE=uninstall;; 0) exit 0;;
      *) echo "  ${R}✗${Z} Invalid choice. Enter a number between 0 and 6."; continue;; esac; break
  done
fi
if [[ $MODE == uninstall ]]; then [[ -n $HAVE ]] || die 'TITAN is not installed'; exec bash ./uninstall.sh; fi
case $MODE in
  upgrade|repair) [[ -n $HAVE ]] || die 'TITAN is not installed on this server'; WHAT=$MODE; MODE=$HAVE;;
  '') WHAT=''; MODE=${HAVE:-standalone};;
  *) WHAT=setup;;
esac
[[ $MODE != iran || $KIND == full ]] || die 'this package is for nodes and holds no web panel; use the full archive'
[[ $MODE != iran || $HAVE != node ]] || die 'this server is a node of another panel; leave it first: titan node leave'
[[ $MODE != node || $HAVE != iran ]] || die 'this server runs the web panel and cannot be a node'

if [[ $CODE == - ]]; then read -r CODE || true; fi
[[ -z $CODE || $CODE == titannode[12]_* ]] || die 'this is not a join code; copy all of it, it begins with titannode1_ or titannode2_'

# ---------------------------------------------------------------- checks before anything changes
head1 CHECKS
[[ -f bin/titan && -f bin/titan-accel ]] || die 'bin/titan is missing (source-only archive? see docs/BUILD.md)'
command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] || die 'systemd is required'
[[ -f SHA256SUMS ]] || die 'SHA256SUMS is missing'
sha256sum --quiet --strict -c SHA256SUMS || die 'checksum mismatch; the archive is damaged'
good 'package is complete and undamaged'
NEW=$(mktemp -d); trap 'rm -rf "$NEW"' EXIT
install -m 0755 bin/titan "$NEW/titan"
V=$("$NEW/titan" version 2>/dev/null) || die "this binary does not run on $(uname -m)"
good "$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux}"), kernel $(uname -r), $(uname -m)"
free=$(df -Pm /usr/local | awk 'NR==2{print $4}'); ((free >= 120)) || die "only $free MB free on /usr/local; 120 MB are needed"
"$NEW/titan" discover >/dev/null 2>&1 || warn 'no default route found'
# An upgrade must understand the existing configuration before it touches anything.
if [[ -d $CONF/tunnels ]]; then
  "$NEW/titan" check-config $CONF >/dev/null || die 'the existing configuration is not valid for this version; nothing changed'
  good 'existing configuration is valid and will be kept'
fi
[[ -c /dev/net/tun ]] || warn '/dev/net/tun is missing; TITAN UDP and ICMP tunnels will not work'
if [[ $WHAT == setup ]] && command -v ss >/dev/null; then
  o=$(ss -Hltnp 2>/dev/null | sed -n 's/.*[:.]\([0-9]\{1,5\}\) .*users:(("\([^"]*\)".*/\1 \2/p' | grep -v ' titan' | sort -un | awk '{printf "%s%s (%s)", (NR>1?", ":""), $1, $2}')
  [[ -z $o ]] || good "ports used by other services, left alone: $o"
fi

for ((i = 0; i + 1 < ${#ARGS[@]}; i++)); do
  if [[ ${ARGS[i]} == --port ]] && command -v ss >/dev/null; then
    o=$(ss -Hltnp "sport = :${ARGS[i+1]}" 2>/dev/null | grep -v titan-panel | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -n1) || true
    [[ -z $o ]] || die "port ${ARGS[i+1]} is used by $o; choose another one with --port. Nothing changed"
  fi
done

# ---------------------------------------------------------------- install
UNITS=(titan titan-accel titan-agent); [[ $KIND == node ]] || UNITS+=(titan-panel)
ALL=("$BIN" "$PANEL" "$AGENT" "$LIB"/{menu.sh,update.sh,uninstall.sh,benchmark.sh,backup.sh,titan-accel} "$LIB"/nodes/titan-node-linux-{amd64,arm64}.tar.gz "$SYS"/titan{,-accel,-panel,-agent}.service)
OLD='' OLDV='' MIGRATED='' DB=''
if [[ -n $HAVE ]]; then
  OLD=$NEW/old; mkdir "$OLD"
  for f in "${ALL[@]}"; do if [[ -e $f ]]; then cp -a --parents "$f" "$OLD"; fi; done
  OLDV=$("$BIN" version 2>/dev/null | awk '{print $2}') || true
  if [[ -d $CONF ]]; then cp -a $CONF "$NEW/conf"; rm -rf "$NEW/conf/"{backup,before-restore,before-rollback}; fi
fi
put() { install -m "$1" "$2" "$3.new"; mv -f "$3.new" "$3"; } # atomic, also while it runs
healthy() { local _; for _ in 1 2 3 4 5 6 7 8 9 10; do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done; "$@" >/dev/null; }
panel_up() { "$PANEL" status | grep -q running; }
rollback() {
  trap - ERR; set +e
  echo "${R}Installation failed.${Z}" >&2
  journalctl -u titan -u titan-panel -u titan-agent -n 10 --no-pager >&2
  if [[ -n $OLD ]]; then
    systemctl stop titan-panel titan-agent 2>/dev/null
    if [[ -n $MIGRATED ]]; then cp -a "$NEW/conf/tunnels/." $CONF/tunnels/; fi
    if [[ -n $DB ]]; then rm -f $DATA/panel.db-wal $DATA/panel.db-shm; cp -a "$DB" $DATA/panel.db; fi
    for f in "${ALL[@]}"; do if [[ ! -e $OLD$f ]]; then rm -f "$f"; fi; done
    cp -a --remove-destination "$OLD/." /; systemctl daemon-reload; systemctl restart titan && echo 'Previous version restored.' >&2
    if [[ -x $PANEL && -f $CONF/panel.toml ]]; then systemctl start titan-panel; fi
    if [[ -x $AGENT && -f $CONF/node.toml ]]; then systemctl start titan-agent; fi
  else
    systemctl disable --now titan titan-panel titan-agent 2>/dev/null
    rm -f "${ALL[@]}"; rmdir "$LIB/nodes" "$LIB" 2>/dev/null; systemctl daemon-reload
    echo 'All changes were removed.' >&2
  fi
  exit 1
}
head1 "${WHAT:-install}"
trap rollback ERR
if [[ $HAVE == iran && -f $DATA/panel.db ]]; then
  systemctl stop titan-panel; "$PANEL" copy "$NEW/panel.db"; DB=$NEW/panel.db
fi
install -d -m 0755 "$LIB" "$DOC"
install -d -m 0700 $CONF $CONF/tunnels
NEWACCEL=''; if [[ -e $LIB/titan-accel ]] && ! cmp -s bin/titan-accel "$LIB/titan-accel"; then NEWACCEL=1; fi
put 0755 "$NEW/titan" "$BIN"; put 0755 bin/titan-agent "$AGENT"; put 0755 bin/titan-accel "$LIB/titan-accel"
for f in scripts/menu.sh scripts/update.sh scripts/backup.sh uninstall.sh benchmark.sh; do put 0755 "$f" "$LIB/${f##*/}"; done
for u in "${UNITS[@]}"; do put 0644 "packaging/$u.service" "$SYS/$u.service"; done
if [[ $KIND == full && $MODE != node ]]; then
  put 0755 bin/titan-panel "$PANEL"; install -d -m 0755 "$LIB/nodes"
  for f in nodes/*.tar.gz; do if [[ -f $f ]]; then put 0644 "$f" "$LIB/$f"; fi; done
else rm -f "$PANEL" "$SYS/titan-panel.service"; rm -rf "$LIB/nodes"; fi
install -m 0644 README.md LICENSE docs/*.md THIRD-PARTY-NOTICES.txt "$DOC/"
systemctl daemon-reload
systemctl enable --quiet titan
good 'program files and services installed'
if [[ $OLDV == 0.1.0-alpha.1 ]]; then
  # Kernel tunnels keep forwarding while the engine is stopped.
  systemctl stop titan; MIGRATED=1
  "$BIN" migrate-config $CONF
fi
# An accelerator that is in use would otherwise stay the old one until the next boot.
if [[ -n $NEWACCEL ]] && systemctl is-active --quiet titan-accel; then
  if systemctl restart titan-accel; then good 'the accelerator in use was replaced'; else warn 'the new accelerator did not load; HEKATON works without it (BBR)'; fi
fi
systemctl restart titan
healthy "$BIN" list
good 'engine is running'
if [[ $HAVE == iran ]]; then systemctl restart titan-panel; healthy panel_up; good 'web panel is running'; fi
if [[ $HAVE == node && -z $CODE ]]; then systemctl enable --quiet titan-agent; systemctl restart titan-agent; healthy systemctl is-active titan-agent; good 'node agent is running'; fi
trap - ERR
# Kept for: titan update --rollback
CHANGED='' # a repair with the same files keeps what is stored already
if [[ -n $OLD ]]; then for f in "$BIN" "$PANEL" "$AGENT"; do if [[ -e $OLD$f || -e $f ]] && ! cmp -s "$OLD$f" "$f"; then CHANGED=1; fi; done; fi
if [[ -n $CHANGED ]]; then
  rm -rf "$LIB/previous" $CONF/backup
  mv "$OLD" "$LIB/previous"; echo "${OLDV:-unknown}" >"$LIB/previous/VERSION"
  if [[ -d $NEW/conf ]]; then mv "$NEW/conf" $CONF/backup; chmod 0700 $CONF/backup; fi
  if [[ -n $DB ]]; then install -m 0600 "$DB" $CONF/backup/panel.db; fi
  good "version ${OLDV:-unknown} is kept; to return to it: titan update --rollback"
fi

# ---------------------------------------------------------------- the part of this server
# Optional and only on request: HEKATON works without it.
if [[ -z $ACCEL && $WHAT == setup && -n $TTY ]] && "$BIN" kernel --json 2>/dev/null | grep -q '"possible":true' && ! systemctl is-enabled --quiet titan-accel 2>/dev/null; then
  head1 'HEKATON ACCELERATOR'
  echo '  This kernel can run the optional accelerator. It adds one speed control that only'
  echo '  HEKATON tunnels use. No system setting changes, and it can be switched off any time.'
  if yes 'Switch it on?' y 'Y/n'; then ACCEL=1; fi
fi
if [[ $WHAT == setup ]] && "$BIN" kernel --json 2>/dev/null | grep -q '"possible":false'; then
  warn "kernel $(uname -r) cannot run the optional accelerator; HEKATON works without it. Reasons and options: titan kernel"
fi
if [[ -n $ACCEL ]]; then if "$BIN" accel enable; then good 'accelerator is on'; else warn 'the accelerator is not in use; HEKATON works without it (BBR)'; fi; fi
case $MODE in
  iran)
    if [[ $WHAT == setup && ( $HAVE != iran || ${#ARGS[@]} -gt 0 ) ]]; then
      [[ -n $TTY ]] || ARGS+=(--yes)
      "$PANEL" setup ${ARGS[@]+"${ARGS[@]}"} || { warn 'the engine is installed; the panel is not set up yet. Again: titan panel setup'; exit 1; }
      echo; echo "  Next: open the panel, choose Nodes, Add node, and run the command it shows on that"
      echo '  server. The same from here: titan node add NAME (--iran for an additional Iran server)'
    fi;;
  node)
    if [[ -z $CODE && $WHAT == setup && $HAVE != node && -n $TTY ]]; then
      head1 'CONNECT TO THE PANEL'; echo '  In the panel: Nodes, Add node, "TITAN is installed there already". Enter = later.'
      ask 'Join code' CODE
    fi
    if [[ -n $CODE ]]; then
      "$AGENT" join - <<<"$CODE" || { warn 'TITAN is installed, but this server is not connected to the panel yet. Again: titan node join CODE'; exit 1; }
      good 'this server is a node of the panel; everything else is done there'
    elif [[ $HAVE != node ]]; then warn 'not connected to a panel yet: titan node join CODE'; fi;;
esac
echo; echo "$V installed. Run: titan"
