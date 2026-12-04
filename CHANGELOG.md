# Changelog

## 0.4.0 - 2026-12-04

- Breaking: updated to `jose` 0.4.0, which moves to `json` 0.5.0; code using the `Json` that `Jose` re-exports should follow `json`'s changelog for what replaces what.

## 0.3.0 - 2026-12-03

- Breaking: updated to `lean-libcrypto` 0.4.0, whose `ParamValue.int`, `ParamValue.uint`, `PssSaltLength.bytes`, `Kdf.derive` and `Cipher.Ctx.getOctets` take a proof that the value is in range; supply one where a literal does not.

## 0.2.1 - 2026-11-24

- Chore: bump dependencies.

## 0.2.0 - 2026-11-24

- Breaking: requires Lean `v4.36.0`; consumers must move to that toolchain.

## 0.1.2 - 2026-10-20

- Chore: bump dependencies.

## 0.1.1 - 2026-09-10

- Updated to `jose` 0.2.1.
- The Wycheproof vectors come from `jose`'s `wycheproof` package rather than a copy kept here.

## 0.1.0 - 2026-09-10

- `Backend.libcrypto`, performing every algorithm `Jose.Alg` names over OpenSSL, with keys prepared once from a JWK.
- Signing keys read from unencrypted PKCS#8 and PEM, which is where a private key comes from since a JWKS never carries one.
