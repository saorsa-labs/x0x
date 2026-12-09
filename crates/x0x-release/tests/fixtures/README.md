`v0.46.3/` holds the public production release manifest and signature, byte
for byte the same as `tests/fixtures/upgrade/v0.46.3/` at the repository root.

`main-test-key/` was made on 9 Dec 2026 with the pre-split `main` build
(3ffcd27b9): `x0x-keygen generate` made a throwaway key pair,
`x0x-keygen sign` signed `release-manifest.json`, and the secret key was
discarded. A `main` `x0x` built with `--features upgrade-test-signing` and
`X0X_UPGRADE_TEST_PUBLIC_KEY=test-signing-public-key.bin` accepted the
signature through `--verify-release-manifest`, and rejected the manifest
with one trailing space added: `signature is invalid for this binary`.

SHA-256:

- `main-test-key/release-manifest.json`: `5c65289117f6b46ff909b0e6dc0ee1a8f00eb9f8e7367470c3911ddf59cdd474`
- `main-test-key/release-manifest.json.sig`: `4c6b540903e680778c2df28df8d0c50d2503e008a2701df2aeb0065f70bc916c`
- `main-test-key/test-signing-public-key.bin`: `accc7eefd4522e5d157a403832099d7f45de02ffeb4be2149d4b07c30fd029c5`
- `v0.46.3/release-manifest.json`: `4770cb72da68f232abc164a7b20035217b99b64ff157faa333dbb729786b84c0`
- `v0.46.3/release-manifest.json.sig`: `5927a8f8705ad543155ebe5b301463a5d9ec3941fc6670559c1c2e6c1dbc6aea`
