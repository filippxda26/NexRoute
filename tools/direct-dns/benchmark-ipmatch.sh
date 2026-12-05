#!/bin/sh
# Read-only sampling on an isolated OpenWrt test router.
set -eu
[ "$#" -ge 2 ] || { echo "usage: $0 off|on domains.txt [dns-server] [rounds]" >&2; exit 2; }
mode=$1
case "$mode" in off|on) ;; *) exit 2;; esac
domains=$2
server=${3:-127.0.0.1}
rounds=${4:-5}
case "$rounds" in ''|*[!0-9]*) exit 2;; esac
[ "$rounds" -gt 0 ] || exit 2
command -v dig >/dev/null
[ -r "$domains" ]
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
sample() {
  for proc in /proc/[0-9]*; do
    exe=$(readlink "$proc/exe" 2>/dev/null || :)
    case "${exe##*/}" in nexroute-direct-dns|nexroute-direct-dns-ipmatch|sing-box|sing-box-forkop|dnsmasq) ;; *) continue;; esac
    ticks=$(awk '{sub(/^.*\) /,""); print $12+$13}' "$proc/stat" 2>/dev/null || :)
    rss=$(awk '/^VmRSS:/ {print $2}' "$proc/status" 2>/dev/null || :)
    [ -n "$ticks" ] && [ -n "$rss" ] || continue
    printf '%s %s %s %s\n' "${exe##*/}" "${proc##*/}" "$ticks" "$rss"
  done
}
sample > "$tmp/before"
: > "$tmp/times"
: > "$tmp/errors"
: > "$tmp/samples"
i=0
while [ "$i" -lt "$rounds" ]; do
  while IFS= read -r domain || [ -n "$domain" ]; do
    case "$domain" in ''|\#*) continue;; esac
    for typ in A AAAA; do
      out=$(dig "@$server" "$domain" "$typ" +tries=1 +time=3 +noall +comments +stats 2>/dev/null || :)
      t=$(printf '%s\n' "$out" | awk '/^;; Query time:/ {print $4; exit}')
      if [ -n "$t" ] && printf '%s\n' "$out" | grep -q 'status: NOERROR,'; then
        printf '%s\n' "$t" >> "$tmp/times"
      else
        printf '%s %s\n' "$domain" "$typ" >> "$tmp/errors"
      fi
      sample >> "$tmp/samples"
    done
  done < "$domains"
  i=$((i+1))
done
sample > "$tmp/after"
printf 'mode=%s success=%s errors=%s\n' "$mode" "$(wc -l < "$tmp/times")" "$(wc -l < "$tmp/errors")"
sort -n "$tmp/times" | awk '{a[NR]=$1;s+=$1} END{if(NR)printf "mean_ms=%.2f p50_ms=%d p95_ms=%d\n",s/NR,a[int((NR+1)/2)],a[int((NR*95+99)/100)]}'
awk 'FNR==NR {b[$1 FS $2]=$3;next} {k=$1 FS $2;if(k in b)print "cpu_ticks",k,$3-b[k];else print "new_process",k}' "$tmp/before" "$tmp/after"
awk '{k=$1 FS $2;if($4>m[k])m[k]=$4} END{for(k in m)print "peak_rss_kib",k,m[k]}' "$tmp/samples"
