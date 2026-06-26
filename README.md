# ptraff

A terminal UI that shows which processes are making outbound network
connections, to which destinations, at what rate, and how much total
bandwidth each has used since launch - with a scrolling per-row rate
history sparkline.

```
 ptraff  up 00:12:34  user rojo: own processes
 tx 1.2M/s rx 340K/s  total tx 154M rx 1.1G  sort:total spark:sum view:out

NAME / DEST                CONNS     TX/s     RX/s   TX TOT   RX TOT  HISTORY
v firefox x7                  34     1.2M     340K     154M     1.1G  ..::-=+*#*=-::..
    142.250.114.139:443        6     420K     120K      89M     640M  .::=**#*=-::....
    dns.google:853             1     1.2K      800     412K     280K  ................
> claude                       3      85K      12K      12M       3M  ....::--=::.....
```

Processes with the same name are grouped into one row (all of Firefox's
processes collapse into "firefox x7"); expanding a group lists its
destinations, merged across sockets and PIDs with a connection count.
Closed connections stay visible (dimmed, marked "(x)") so totals never
silently shrink.

## How it works

- Connections and per-socket byte counters come from the kernel via
  netlink `NETLINK_SOCK_DIAG` (the same interface `ss -ti` uses): TCP and
  connected-UDP sockets for IPv4/IPv6, including each socket's
  `tcp_info` byte counters, owning uid, and inode.
- Socket inodes are mapped to processes by scanning `/proc/<pid>/fd`.
  The scan is cached and only repeated when an unknown socket appears.
- Rates and totals are computed from counter deltas between samples
  (default every 1s). Totals accumulate from tool start; bytes
  transferred before launch are not credited (see
  `--include-preexisting`).
- Reverse DNS runs on background threads and never blocks the UI; rows
  show the bare IP until a name resolves.

## Build (Arch)

```
sudo pacman -S --needed rust
cd ptraff
cargo build --release
# binary at target/release/ptraff
```

## Usage

```
ptraff [options]

  -i, --interval SECS       sampling interval (default 1.0, min 0.2)
      --ascii               ASCII sparklines instead of unicode blocks
      --border-color HEX    frame color as RRGGBB (default b1b9f9, the
                            Claude Code dark theme accent)
      --no-dns              do not reverse-resolve remote addresses
      --include-preexisting credit bytes transferred before startup
                            (socket lifetime counters) to the totals
  -h, --help                show help
  -V, --version             show version
```

### Root mode (full attribution)

Unprivileged runs can only attribute sockets of your own processes.
Everything else still appears, grouped per owning user as "? (user)",
with a header hint. Run

```
sudo ./target/release/ptraff
```

to attribute every process on the system (root daemons, other users).
The header shows which mode is active.

Alternative (documented only, not configured by this project): granting
the binary `cap_sys_ptrace,cap_dac_read_search` with `setcap` allows
full attribution without sudo, at the cost of making those privileges
available to anyone who can run the binary. Prefer sudo.

## Keys

```
up/down j/k    move           pgup/pgdn   page
enter/space    toggle group   right/left  expand / collapse
e / c          expand / collapse all
d              process details popup for the selected row: PID, user,
               ppid, state, uptime, threads, rss, exe, cwd, and the
               full command line. On a destination row, only the
               process(es) owning that connection. j/k scrolls, any
               other key closes.
u              split groups by PID (separates unrelated same-name processes)
i              also show inbound (accepted) connections, marked "<-"
L              hide loopback destinations
v              sparkline source: sum / tx / rx
t / r / n      sort by total / rate / name
/              filter by process name or destination
p              pause display refresh (accounting continues)
C              clear closed (dead) rows (removes their share of the
               header totals too)
?              help overlay
q / esc        quit (Ctrl+C also exits cleanly)
```

Sparkline cells scale to each row's own recent maximum; cell color
encodes absolute rate (green < 100KB/s, yellow < 2MB/s, red above), so
shapes are per-row but colors are comparable across rows.

The interface is framed in a light blue border (--border-color to
change). The destination column sizes itself to the longest visible
hostname (up to 64 cells, taking priority over sparkline width); names
that still do not fit are shortened in the middle so the domain tail
stays readable ("ec2-44-..amazonaws.com:443").

## Limitations (by design, v1)

- UDP (including QUIC / HTTP3): listed with destination and connection
  count, but rates/totals show "-". The kernel keeps no per-UDP-socket
  byte counters; exact UDP accounting needs eBPF or packet capture.
- Connections shorter than one sampling interval can be missed
  entirely, and the final in-flight bytes of a closing connection are
  not observable.
- Totals are "since ptraff started", not process lifetime (the kernel
  only exposes per-socket counters). `--include-preexisting` credits
  the lifetime counters of sockets that were already open at launch.
- Unconnected UDP sockets (e.g. a DNS client using sendto) have no
  fixed peer and are not shown.

## Possible v2

eBPF collector (exact UDP/QUIC and sub-second flows), ASN/geo lookup,
selected-row detail pane with a large graph, config file.
