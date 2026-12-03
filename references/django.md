# Django

- PBKDF2 is the default password hasher; Argon2 is optional. Neither uses public-key cryptography.
- Keep `SECRET_KEY` random and 50+ characters. Rotate with `SECRET_KEY_FALLBACKS`, and test
  separately what happens to JWTs.
- `simplejwt` signs with HS256 and `SECRET_KEY` unless configured. Set a separate `SIGNING_KEY`.
- As of 3 December 2026, PyJWT's ML-DSA pull request was still open
  (https://github.com/jpadilla/pyjwt/issues/1256), so upgrading `simplejwt` gives no PQ JWTs.
- Use `TextField` for stored signed tokens and public keys. Include a migration.
- `cryptography` wheels and binary `psycopg` packages carry their own OpenSSL, so a base image
  update does not change them. Update the packages too.
- Check inside the deployed container:
  `python -c "import ssl; print(ssl.OPENSSL_VERSION)"`
  `python -c "import psycopg; print(psycopg.pq.version())"`
- With production settings: `python manage.py check --deploy --settings=<module>` (runs project code).
- Check DRF default permission classes, the CORS allow-list and login rate limits.
