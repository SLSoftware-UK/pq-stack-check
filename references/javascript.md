# JavaScript and TypeScript

- Node 22.20+ and 24.5+ bundle OpenSSL 3.5 and offer `X25519MLKEM768` by default. Check with
  `node -p process.versions.openssl`. A custom `ecdhCurve` can turn it off.
  Source (secondary): https://sslboard.com/blog/nodejs-post-quantum-tls-mlkem.md/
- A Node build linked to a system OpenSSL depends on that library instead.
- Browser TLS is handled by the browser; front-end code needs no change for it.
- Anything in `REACT_APP_`, `VITE_`, `NEXT_PUBLIC_` and similar variables is public.
- Keep refresh tokens in `HttpOnly`, `Secure`, `SameSite` cookies rather than web storage.
- For ML-DSA JWTs, `panva/jose` is reported to support it from v6.1.0. Verify in its release notes.
  Source (secondary): https://dev.to/jamilxt/post-quantum-readiness-for-application-security-what-to-fix-first-and-what-can-wait-1bdc
