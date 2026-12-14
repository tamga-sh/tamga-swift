# Offline-activation vectors: provenance

`offline-request-v1.json` and `offline-bundle-v1.json` are copied byte for byte (`cp`) from the
tamga-api repository, `tests/fixtures/`, at

- repository: tamga-api (internal)
- branch: `feat/offline-activation-contract` (PR-A1: request/bundle formats and vectors)
- commit: `c7fb0aeab97ae33968c0bc517ad54e3746cea048`
- PR-A1 merge commit: pending (the orchestrator sends it; the files are re-compared against it
  before this branch merges)

| File | SHA-256 |
|---|---|
| `offline-request-v1.json` | `1cb9793433e4b3b94ab0297e28e149255a47914adb8817965d8926829d42ec14` |
| `offline-bundle-v1.json` | `081d93ee528b37dbcfef91edf20422d23e9e36b64b640211acc18a6fa2643f6e` |

They were produced there by an independent generator (Python `cryptography`,
`tests/fixtures/generate_ml_dsa_vectors.py`), never by this repository, and may not be regenerated
here: copy a new set over as a whole. ML-DSA signing is randomised, so every signature in them is
verify-only. `OfflineVectorProvenanceTests` pins the hashes above, so an edited copy fails.

The private key of `offline-bundle-v1.json` is published in that file. It must never appear in a
production key set: the tests use it only through `OfflineVectors`, in test code.
