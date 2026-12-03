# Other runtimes

Version statements come from secondary sources read on 3 December 2026. Verify against the
vendor's release notes before acting. Coverage for all of these is basic.

| Runtime | Hybrid TLS key exchange |
|---|---|
| Go | On by default from 1.24, unless `CurvePreferences`, an old `go` line in `go.mod` or `GODEBUG` turns it off |
| Java/Kotlin (JDK) | On by default from JDK 27. JDK 24 added ML-KEM APIs only |
| PHP, Ruby, Python | Normally follows the linked OpenSSL: needs 3.5+ (bundled copies differ) |
| .NET | Follows the operating system's TLS library: not verified here |
| Rust | Depends on the TLS crate and its version: not verified here |
| Android, B4X | Depends on the device's platform and the HTTP library: not verified here |

For mobile apps: never ship server secrets, never accept all certificates, and plan for old devices
that will not support new algorithms.
