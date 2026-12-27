# Runs inside a VM (fed to sh over ssh by `vm mem`); $1 is the node name.
# One row per process, with the most it ever had resident, then the whole machine:
# used = MemTotal - MemAvailable.
node=$1

row() {
  awk -v node="$node" -v name="$1" -v pid="$2" '
    /^Rss:/ { rss = $2 }
    /^Pss:/ { pss = $2 }
    /^VmHWM:/ { peak = $2 }
    END { printf "%-7s %-28s %7s %9.1f %9.1f %9.1f\n", node, name, pid, rss / 1024, pss / 1024, peak / 1024 }
  ' "/proc/$2/smaps_rollup" "/proc/$2/status" 2>/dev/null
}

for name in vibernetes containerd; do
  for pid in $(pgrep -x "$name"); do
    row "$name" "$pid"
  done
done

# All shims together: they are per pod, and the node budget counts their sum.
cat /proc/[0-9]*/comm 2>/dev/null | grep -c '^containerd-shim' | {
  read -r shims
  [ "$shims" -gt 0 ] || exit 0
  for pid in $(pgrep containerd-shim); do
    cat "/proc/$pid/smaps_rollup" 2>/dev/null
  done | awk -v node="$node" -v n="$shims" '
    /^Rss:/ { rss += $2 }
    /^Pss:/ { pss += $2 }
    END { printf "%-7s %-28s %7s %9.1f %9.1f\n", node, "containerd-shim (" n ")", "-", rss / 1024, pss / 1024 }
  '
}

awk -v node="$node" '
  /^MemTotal:/ { total = $2 }
  /^MemAvailable:/ { available = $2 }
  END { printf "%-7s %-28s %7s %9.1f %9s  of %.0f MiB\n", node, "machine used", "-", (total - available) / 1024, "-", total / 1024 }
' /proc/meminfo
