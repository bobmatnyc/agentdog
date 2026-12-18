#!/bin/sh
# Samples the CPU time and resident memory of a running `agentdog run` for the phase A
# idle gate (#8): below 0.5% of one core on average, p95 RSS below 32 MiB.
#
# Usage:
#   scripts/sample-usage.sh sample PID CSV [INTERVAL_SECS] [DURATION_SECS]
#   scripts/sample-usage.sh report CSV
#
# `sample` appends `epoch,cpu_ticks,rss_kb` every INTERVAL_SECS (default 60) until the
# process exits or DURATION_SECS (default 86400) pass. On Linux it reads
# /proc/PID/stat fields 14+15 (utime+stime, in clock ticks) and VmRSS from
# /proc/PID/status; on macOS it reads `ps -o cputime=,rss=` and stores CPU time in
# hundredths of a second. Run it outside the monitored tree.
# `report` prints the average CPU percent of one core over the run, the p95 RSS in MiB,
# and PASS or FAIL against the gate.
set -eu

ticks_per_sec() {
	if [ -r /proc/self/stat ]; then getconf CLK_TCK; else echo 100; fi
}

read_sample() {
	pid=$1
	if [ -r "/proc/$pid/stat" ]; then
		# Fields after the command name, which can hold spaces, start after the last ')'.
		ticks=$(sed 's/.*) //' "/proc/$pid/stat" | awk '{print $12 + $13}')
		rss=$(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status")
	else
		line=$(ps -o cputime=,rss= -p "$pid") || return 1
		ticks=$(echo "$line" | awk '{
			n = split($1, t, ":"); s = 0
			for (i = 1; i <= n; i++) s = s * 60 + t[i]
			printf "%d", s * 100 }')
		rss=$(echo "$line" | awk '{print $2}')
	fi
	[ -n "$ticks" ] && [ -n "$rss" ] || return 1
	echo "$(date +%s),$ticks,$rss"
}

cmd=${1:-}
case "$cmd" in
sample)
	pid=$2
	csv=$3
	interval=${4:-60}
	duration=${5:-86400}
	end=$(($(date +%s) + duration))
	while [ "$(date +%s)" -lt "$end" ]; do
		read_sample "$pid" >>"$csv" || break
		sleep "$interval"
	done
	;;
report)
	csv=$2
	hz=$(ticks_per_sec)
	awk -F, -v hz="$hz" '
		NR == 1 { t0 = $1; c0 = $2 }
		{ t1 = $1; c1 = $2; rss[NR] = $3 }
		END {
			if (NR < 2 || t1 == t0) { print "not enough samples"; exit 2 }
			cpu = 100 * (c1 - c0) / (hz * (t1 - t0))
			n = asort_rss(rss, NR)
			idx = int(0.95 * NR + 0.999999); if (idx < 1) idx = 1
			p95 = sorted[idx] / 1024
			printf "samples=%d wall_s=%d cpu_pct=%.3f p95_rss_mib=%.1f\n", NR, t1 - t0, cpu, p95
			ok = (cpu < 0.5 && p95 < 32)
			print (ok ? "PASS" : "FAIL")
			exit (ok ? 0 : 1)
		}
		function asort_rss(a, n,   i, j, v) {
			for (i = 1; i <= n; i++) sorted[i] = a[i] + 0
			for (i = 2; i <= n; i++) {
				v = sorted[i]; j = i - 1
				while (j > 0 && sorted[j] > v) { sorted[j + 1] = sorted[j]; j-- }
				sorted[j + 1] = v
			}
			return n
		}' "$csv"
	;;
*)
	sed -n '2,15p' "$0" >&2
	exit 2
	;;
esac
