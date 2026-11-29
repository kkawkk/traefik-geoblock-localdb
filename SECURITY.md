# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** on this repository
(private vulnerability reporting). Do not open a public issue.

You can expect an acknowledgement within a few days. Fixes are released as a
new patch version; the advisory is published once a release is available.

## Supported versions

Only the latest release receives fixes.

## Design notes

- Standard library only: no third-party Go modules, no `unsafe`, cgo,
  `syscall` or `os/exec` (enforced in CI).
- The client address is the TCP peer. `X-Forwarded-For` and similar headers
  are only read when the peer is listed in `trustedProxies`.
- Database downloads are https-only (redirects included), size-limited, and
  validated before they replace the working database. A failed or bad
  download never removes the current database.
- The MMDB parser bounds-checks every read and is tested against truncated
  and corrupted files.
- Configuration errors fail loudly instead of silently disabling blocking.
- CI runs `go vet`, staticcheck, gosec, govulncheck, CodeQL and Trivy, and all
  tests run both compiled and under Yaegi.
