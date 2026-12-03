# General guidance (all stacks)

**Tokens and keys.** ML-DSA signatures are 2,420 / 3,309 / 4,627 bytes (levels 44 / 65 / 87), about
3.2k / 4.4k / 6.2k characters in a JWT before header and payload. Use unbounded text columns for
signed tokens and public keys. Random opaque tokens do not grow; store a hash of them.

**Other size limits.** Cookies are typically capped near 4 KB. Check request header limits in the
application server and proxies, log columns and indexed token columns.

**JWT.** If one application both issues and verifies, HS256 with a separate random key of at least
32 bytes avoids public-key signatures. Never put that key in a client or share it with other
services. Changing algorithm or key logs users out. RFC 9964 registers ML-DSA for JWTs, but
library support varies: check the library's own release notes before planning on it.

**TLS.** The hybrid group is `X25519MLKEM768`. It needs support at both ends of each connection.
Check each leg separately: client to edge, edge to origin, application to database and to APIs.
A pass on the public host says nothing about the other legs.

**SSH.** `ssh -V`, then `ssh -vv host 2>&1 | grep "kex: algorithm"` (look for `mlkem768`).

**Secrets.** A secret that reached git history or a shipped app must be rotated, not just deleted.

## Sources

- https://thehackernews.com/2026/12/nsa-urges-immediate-post-quantum.html (secondary)
- https://blog.cloudflare.com/pq-is-still-safe/ (read through search excerpts)
- https://www.ncsc.gov.uk/guidance/pqc-migration-timelines
