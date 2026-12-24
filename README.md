# frpc-rust

Minimal Rust frpc: TCP proxies + token auth + reconnect, compatible with
official frps (v1 wire protocol, yamux tcp_mux). Std only, no crates.
Supports use_encryption (AES-128-CFB, PBKDF2-SHA1 key, salt "frp") and
use_compression (snappy framing; encoder emits uncompressed chunks).
Reads the same INI config as official frpc (`-c path`), including
`log_file`: when set, timestamped log lines are appended there instead
of stderr. Login hostname is read from `/proc/sys/kernel/hostname`; if
that is empty or the factory default `OpenWrt` (identical on every
router), the first proxy name is reported instead, falling back to
`frpc-rust`.

Reconnect is built for CGNAT lines where the NAT mapping can die
silently and leave the control connection half-open: a watchdog
force-closes the socket if no control message (pong arrives every 30s
heartbeat) is seen for 90s, TCP keepalive is enabled (30s idle / 10s
interval / 3 probes), connect has a 10s timeout, and the reconnect
backoff (1s doubling to 30s) resets after a session that stayed up
for at least 60s.

Build (mipsel musl static, zig cc linker, .cargo/config.toml included):
```sh
cargo +nightly build -Z build-std=std,panic_abort \
  --target mipsel-unknown-linux-musl --release
```

SH measured 2026-12-23 vs official frpc 0.34.3: binary 702KB vs 2.3MB,
RSS ~0.6MB vs 12.4MB. Deployed on SH as /usr/bin/frpc (init script
unchanged), official kept at /usr/bin/frpc-go for rollback:
`cp /usr/bin/frpc-go /usr/bin/frpc && /etc/init.d/frp restart`
