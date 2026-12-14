# Offline-activation vectors: provenance

`offline-request-v1.json` and `offline-bundle-v1.json` are copied byte for byte (`cp`) from the
tamga-api repository, `tests/fixtures/`, at

- repository: tamga-api (internal)
- branch: `feat/offline-activation-contract` (PR-A1: request/bundle formats and vectors)
- commit: `c2fa94720af40891e6ac97e314a0f5057f932f56`
- PR-A1 merge commit: pending (the orchestrator sends it; the files are re-compared against it
  before this branch merges)

| File | SHA-256 |
|---|---|
| `offline-request-v1.json` | `1cb9793433e4b3b94ab0297e28e149255a47914adb8817965d8926829d42ec14` |
| `offline-bundle-v1.json` | `20af33785c956817ba631df41f0096caaff156d09175b275692ed83139eb080f` |

They were produced there by an independent generator (Python `cryptography`,
`tests/fixtures/generate_ml_dsa_vectors.py`), never by this repository, and may not be regenerated
here: copy a new set over as a whole. ML-DSA signing is randomised, so every signature in them is
verify-only. `OfflineVectorProvenanceTests` pins the hashes above, so an edited copy fails.

The private key of `offline-bundle-v1.json` is published in that file. It must never appear in a
production key set: the tests use it only through `OfflineVectors`, in test code.
