# Cigna FlexNet proof bundle v1

This static bundle lets a stranger verify one worked, complete FlexNet search answer without
access to the Payer repository, the Cigna source file, or the machine that produced the proof.

Files:

- `SPEC.md` — the independent implementation contract.
- `signed_head.json` — the Ed25519-signed main commitment head.
- `worked_search_example.json` — two matching `0001U` / `CPT` rows, their authenticated posting
  range, the exact right boundary, and membership paths into the main commitment.
- `proof_stranger.py` — a standalone verifier. It imports only Python's standard library plus
  `cryptography` for Ed25519.
- `MANIFEST.json` — SHA-256 and byte length of every distributed file, plus the committed
  identity and the observed local source routes used to assemble the bundle.

Verify:

```text
python proof_stranger.py --selftest
python proof_stranger.py --search-packet worked_search_example.json
```

The expected second line is:

```text
VERIFIED: COMPLETE: exactly 2 authenticated search rows
```

This proves the worked rows are members of the signed main tree and that the queried selector's
posting range is complete. It does not by itself prove fidelity to Cigna, byte-level capture or
byte reconstruction, publication time, or promotion. Those are separate receipts.

