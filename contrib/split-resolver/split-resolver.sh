#!/usr/bin/env bash
# split-resolver.sh — minimal per-domain DNS on macOS using /etc/resolver files.
#
# The no-daemon alternative to ItsAlwaysDNS: for each lab zone it writes an
# /etc/resolver/<zone> file pointing at that zone's DNS server(s), so the macOS
# system resolver sends those names straight to the lab servers. Everything else
# is untouched.
#
# PRECONDITION: this only works when nothing is hijacking port 53. On a Mac with
# GlobalProtect's DNS-proxy system extension ACTIVE, every port-53 query is
# captured and these files are ignored (that is the whole reason ItsAlwaysDNS and
# this script exist). It works when either:
#   - GP's system extension is disabled (unmanaged Macs), or
#   - Prisma is configured so GP does not run its DNS proxy (managed Macs).
# `status` runs a hijack check and warns.
#
# Usage:
#   ./split-resolver.sh status            [conf]   # show + test, no changes (no root needed)
#   sudo ./split-resolver.sh install      [conf]   # write /etc/resolver files, flush cache
#   sudo ./split-resolver.sh remove       [conf]   # remove the files this tool manages
#   sudo ./split-resolver.sh remove --all          # remove ALL files this tool ever wrote
#
# conf defaults to split-resolver.conf next to this script. Format (one zone/line):
#   zone                server[,server2,...]    [port]
#   lab.example         10.0.10.53
#   staging.example     10.0.20.53,10.0.20.54
#   relaylab.example    10.9.9.9                5353     # optional non-53 port
# '#' starts a comment. Each generated file carries a marker so `remove` only
# ever touches files this tool created.

set -euo pipefail

MARKER="# managed by split-resolver.sh — do not edit by hand"
RESOLVER_DIR="/etc/resolver"
HIJACK_PROBE="198.51.100.7"   # RFC 5737 TEST-NET-2: no DNS server can legitimately answer here

here() { cd "$(dirname "${BASH_SOURCE[0]}")" && pwd; }
CONF_DEFAULT="$(here)/split-resolver.conf"

err()  { printf 'error: %s\n' "$*" >&2; exit 1; }
note() { printf '%s\n' "$*"; }

need_root() {
  if [[ $EUID -ne 0 ]]; then
    err "this command writes $RESOLVER_DIR and needs root — run with: sudo $0 $ACTION ${CONF_ARG:-}"
  fi
}

valid_zone() { [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; }
valid_host() { [[ "$1" =~ ^[0-9A-Fa-f.:]+$ ]]; }   # IPv4/IPv6 literal
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 )); }

# Reads the conf and calls `row <zone> <servers_csv> <port>` for each valid line.
each_row() {
  local cb=$1 conf=$2 line zone servers port
  [[ -f "$conf" ]] || err "conf file not found: $conf"
  local n=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n+1))
    line="${line%%#*}"                       # strip comments
    # shellcheck disable=SC2206
    local f=( $line )                          # whitespace split
    [[ ${#f[@]} -eq 0 ]] && continue
    [[ ${#f[@]} -lt 2 ]] && err "conf line $n: need at least 'zone server' — got: $line"
    zone="${f[0]}"; servers="${f[1]}"; port="${f[2]:-53}"
    valid_zone "$zone" || err "conf line $n: invalid zone '$zone'"
    valid_port "$port" || err "conf line $n: invalid port '$port'"
    local s
    IFS=',' read -ra _srv <<< "$servers"
    for s in "${_srv[@]}"; do valid_host "$s" || err "conf line $n: invalid server '$s'"; done
    "$cb" "$zone" "$servers" "$port"
  done < "$conf"
}

flush_cache() { dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true; }

write_one() { # zone servers_csv port
  local zone=$1 servers=$2 port=$3 file="$RESOLVER_DIR/$1" s
  {
    echo "$MARKER"
    echo "# zone $zone -> $servers${port:+ (port $port)}"
    IFS=',' read -ra _srv <<< "$servers"
    for s in "${_srv[@]}"; do echo "nameserver $s"; done
    [[ "$port" != "53" ]] && echo "port $port"
  } > "$file"
  note "  wrote $file  ($servers${port:+:$port})"
}

cmd_install() {
  need_root
  mkdir -p "$RESOLVER_DIR"
  note "Installing per-domain resolvers from $CONF:"
  each_row write_one "$CONF"
  flush_cache
  note "Done. Verify with: $0 status"
}

cmd_remove() {
  need_root
  if [[ "${1:-}" == "--all" ]]; then
    note "Removing ALL split-resolver-managed files in $RESOLVER_DIR:"
    local f removed=0
    shopt -s nullglob
    for f in "$RESOLVER_DIR"/*; do
      [[ -f "$f" ]] && head -1 "$f" 2>/dev/null | grep -qF "$MARKER" && { rm -f "$f"; note "  removed $f"; removed=$((removed+1)); }
    done
    note "Removed $removed file(s)."
  else
    note "Removing managed resolver files for zones in $CONF:"
    each_row _rm_one "$CONF"
  fi
  flush_cache
}
_rm_one() { # zone servers port
  local file="$RESOLVER_DIR/$1"
  if [[ -f "$file" ]] && head -1 "$file" | grep -qF "$MARKER"; then
    rm -f "$file"; note "  removed $file"
  elif [[ -f "$file" ]]; then
    note "  SKIP $file (not managed by this tool)"
  else
    note "  (none) $file"
  fi
}

cmd_status() {
  note "== Hijack check (port 53 must be free for /etc/resolver to work) =="
  if command -v dig >/dev/null 2>&1; then
    if dig +time=2 +tries=1 "@$HIJACK_PROBE" example.com A >/dev/null 2>&1 \
       && dig +short +time=2 +tries=1 "@$HIJACK_PROBE" example.com A | grep -q .; then
      note "  WARNING: $HIJACK_PROBE answered — something is intercepting port 53"
      note "           (GlobalProtect DNS proxy active?). /etc/resolver will be ignored."
    else
      note "  OK: $HIJACK_PROBE did not answer — port 53 is not hijacked."
    fi
  else
    note "  (dig not found; skipping)"
  fi

  note ""; note "== Managed resolver files =="
  shopt -s nullglob
  local any=0 f
  for f in "$RESOLVER_DIR"/*; do
    [[ -f "$f" ]] && head -1 "$f" 2>/dev/null | grep -qF "$MARKER" && { any=1; note "  $f: $(grep -c '^nameserver' "$f") server(s) -> $(grep '^nameserver' "$f" | awk '{print $2}' | paste -sd, -)"; }
  done
  [[ $any -eq 0 ]] && note "  (none installed)"

  note ""; note "== Resolution test (system path — dscacheutil, not dig) =="
  [[ -f "$CONF" ]] && each_row _test_one "$CONF" || note "  (no conf: $CONF)"
}
_test_one() { # zone servers port
  local zone=$1 ip
  ip="$(dscacheutil -q host -a name "$zone" 2>/dev/null | awk '/ip_address/{print $2; exit}')"
  if [[ -n "$ip" ]]; then note "  OK   $zone -> $ip"; else note "  FAIL $zone (no answer via system resolver)"; fi
}

ACTION="${1:-}"; shift || true
# Resolve conf: a non-flag argument, else the default.
CONF_ARG=""; EXTRA=""
for a in "$@"; do case "$a" in --*) EXTRA="$a";; *) CONF_ARG="$a";; esac; done
CONF="${CONF_ARG:-$CONF_DEFAULT}"

case "$ACTION" in
  install) cmd_install ;;
  remove)  cmd_remove "$EXTRA" ;;
  status)  cmd_status ;;
  *) err "usage: $0 {install|remove|status} [conf] ; remove also takes --all" ;;
esac
