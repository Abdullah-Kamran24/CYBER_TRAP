#!/usr/bin/env bash
# Simulated docker CLI used only by tests/test_lab_isolation.py.
# It never talks to a real Docker daemon. State lives in $FD_STATE:
#   net/<name>                 "true" or "false" (the Internal flag)
#   ctr/<name>/running         "true" or "false"
#   ctr/<name>/networks        space-separated network names
#   ctr/<name>/ports           HostIp|HostPort|ContainerPort entries
#   calls.log                  every command received
#   ipcounter                  last fake attacker IP suffix
S="${FD_STATE:?}"; mkdir -p "$S/net" "$S/ctr" "$S/img"
echo "docker $*" >> "$S/calls.log"
last="${@: -1}"
case "$1" in
  info) exit 0;;
  network)
    case "$2" in
      inspect) [ -f "$S/net/$last" ] || exit 1; [ "$3" = "-f" ] && cat "$S/net/$last"; exit 0;;
      create) [ "$3" = "--internal" ] && echo true > "$S/net/$last" || echo false > "$S/net/$last"; exit 0;;
      rm) rm -f "$S/net/$last"; exit 0;;
      connect) mkdir -p "$S/ctr/$4"; echo "$(cat "$S/ctr/$4/networks" 2>/dev/null | tr -d "\n")$3 " > "$S/ctr/$4/networks"; exit 0;;
    esac;;
  container) [ -d "$S/ctr/$last" ] || exit 1; [ "$3" = "-f" ] && cat "$S/ctr/$last/running"; exit 0;;
  inspect)
    [ -d "$S/ctr/$last" ] || exit 1; t="$3"
    case "$t" in
      *PortBindings*) cat "$S/ctr/$last/ports" 2>/dev/null;;
      *IPAddress*) for n in $(cat "$S/ctr/$last/networks"); do printf '%s=172.20.0.9 ' "$n"; done;;
      *Networks*) cat "$S/ctr/$last/networks";;
    esac; exit 0;;
  image) [ -f "$S/img/$last" ]; exit $?;;
  pull) exit 0;;
  build) for a in "$@"; do [ "$prev" = "-t" ] && touch "$S/img/$a"; prev="$a"; done; exit 0;;
  run) name=""; net=""; prev=""; profile=""; aid=""; rid=""
       for a in "$@"; do [ "$prev" = "--name" ] && name="$a"; [ "$prev" = "--network" ] && net="$a"
           [ "$prev" = "--profile" ] && profile="$a"; [ "$prev" = "--attacker-id" ] && aid="$a"; [ "$prev" = "--run-id" ] && rid="$a"; prev="$a"; done
       if [ -n "$profile" ]; then
           # Simulated attacker client: report a distinct source IP like Docker would.
           n=$(( $(cat "$S/ipcounter" 2>/dev/null || echo 10) + 1 )); echo "$n" > "$S/ipcounter"
           echo "[fake client $profile on $net]"
           [ "$profile" = "broken" ] && exit 3
           printf 'CYBERTRAP_MANIFEST {"type":"attacker","run_id":"%s","attacker_id":"%s","attacker_name":"x","profile":"%s","source_ip":"172.20.0.%s","first_seen":"2026-11-30T10:00:00+00:00","last_seen":"2026-11-30T10:00:05+00:00"}\n' "$rid" "$aid" "$profile" "$n"
           exit 0
       fi
       if [ -n "$name" ]; then mkdir -p "$S/ctr/$name"; echo true > "$S/ctr/$name/running"; echo "$net " > "$S/ctr/$name/networks"; : > "$S/ctr/$name/ports"; else echo "[client run on $net]"; fi; exit 0;;
  create) name=""; net=""; prev=""; ports=""
       for a in "$@"; do [ "$prev" = "--name" ] && name="$a"; [ "$prev" = "--network" ] && net="$a"
           if [ "$prev" = "-p" ]; then IFS=: read -r hip hport cport <<< "$a"; ports="$ports$hip|$hport|$cport/tcp "; fi; prev="$a"; done
       mkdir -p "$S/ctr/$name"; echo false > "$S/ctr/$name/running"; echo "$net " > "$S/ctr/$name/networks"; echo "$ports" > "$S/ctr/$name/ports"; exit 0;;
  start) echo true > "$S/ctr/$last/running"; exit 0;;
  rm) rm -rf "$S/ctr/$last"; exit 0;;
esac
echo "fake docker: unsupported $*" >&2; exit 1
