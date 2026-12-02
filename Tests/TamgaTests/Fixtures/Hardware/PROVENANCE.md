# Provenance

Copied byte for byte from `docs/plans/2026-12-02-hardware-fingerprint/vectors/` of the tamga-sdk
planning folder on 2026-12-02, after that folder was frozen as scheme `tamga-hw-v1`.

- `FROZEN` is part of the copy. It records `manifest_sha256`, the SHA-256 of `MANIFEST.sha256`:
  `f6796fb15f20ce90a210c60dac6cd85beb766f8637addca58ed27b48859423dd`
- `MANIFEST.sha256` lists the SHA-256 of every other file here (130 entries, `generate/` included).
  Verify the copy with `shasum -a 256 -c MANIFEST.sha256` run in this folder, and
  `shasum -a 256 MANIFEST.sha256` against the value above.

These files are produced by an independent generator (`generate/`, Python standard library, no SDK
code), never by this SDK. Do not edit or regenerate them here: a change belongs in the planning
folder and bumps the scheme string. `ManifestTests` re-checks every hash on each test run.
