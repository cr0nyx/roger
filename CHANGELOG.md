# Changelog

## 1.1

### Added

- Full IPv6 support for CONNECT, BIND, UDP, listener, tunnel, and forwarding addresses.
- Configurable server session limits and idle expiration through `max_server_sessions` and `tcp_idle_timeout`.
- Session-affine redirect backends behind one fixed gateway URL.

### Changed

- Streaming transports now use ordered `DATA`, `SHUT_WR`, and `DISCONNECT` processing with bounded cleanup for stalled connections.
- Server session setup and cleanup were hardened against stale requests, duplicate setup, and session replacement races.
- TCP writes, UDP reassembly, protocol frame sizes, and client-provided runtime settings now have stricter bounds.
- Local DNS results are checked against blacklist rules before forwarding traffic.
- Reliability and resource cleanup were improved across the Go, Node.js, PHP, JSP/JSPX, and ASPX/ASHX templates.

### Fixed

- Truncated responses during half-close BIND reverse traffic in full-duplex, HTTP/2, HTTP/3, and automatic modes.
- Multiple session lifecycle, write ordering, setup cancellation, and stale-session cleanup races.
- Several malformed UDP fragment, oversized payload, and abandoned-session handling issues.

## 1.0

Initial public release of Roger.

### Features

- Go client with local SOCKS5 proxy, local forwarding, remote forwarding, and TUN mode.
- Server templates for PHP, Go, Node.js, JSP, JSPX, ASPX, and ASHX.
- SOCKS5 CONNECT, BIND, and UDP_ASSOCIATE support, including optional local username/password authentication.
- Classic, half-duplex, full-duplex, HTTP/2, HTTP/3, and automatic transport modes.
- TCP half-close forwarding with protocol-level `SHUT_WR` support.
- UDP fragmentation, reassembly, and idle timeout handling.
- Optimal, dynamic, and smart DATA compression modes.
- Runtime protocol tuning and optional automatic tuning.
- YAML configuration with command-line overrides.
- Custom headers, cookies, upstream proxies, request templates, camouflage responses, and response extraction.
- Multiple server runtimes and load-balancing or reverse-proxy deployment support.
