# Cigna FlexNet public proof specification v1

## 1. Scope

This specification defines:

1. the signed main commitment over served FlexNet rows;
2. RFC 6962 membership proofs for that commitment;
3. a signed posting commitment that turns a non-contiguous search into a provably complete range;
4. the verification procedure for the worked search packet.

An implementation conforms only if it accepts the supplied honest example and refuses changes to
the signed bodies, signatures, keys, rows, coordinates, tree sizes, roots, paths, selector,
posting order, range, match count, or exact adjacent boundaries.

The proof establishes membership and measurable answer completeness under a signed commitment. It
does not, alone, establish that the commitment is faithful to the publisher. The Cigna lane's
separate byte-capture, byte-emission, seam, blinded-oracle, timestamp and promotion receipts carry
those claims.

## 2. Primitive encodings

All hashes are SHA-256. Hex encodings are lower-case and contain no prefix.

`JCS(x)` is RFC 8785 JSON Canonicalization Scheme encoded as UTF-8, with these application
restrictions:

- allowed values are JSON objects, arrays, strings, integers, booleans and null;
- floating-point values are forbidden;
- object keys are strings and are ordered by UTF-16 code units;
- strings use the shortest JSON escape for quote, reverse solidus and the standard control
  escapes; other U+0000–U+001F characters use lower-case `\u00xx`;
- no insignificant whitespace is emitted.

The signed heads use Ed25519:

```text
public_key_bytes = hex_decode(head.public_key)       # exactly 32 bytes
key_id           = hex(SHA256(public_key_bytes))[0:32]
message          = JCS(head.signed_body)
signature        = hex_decode(head.signature)        # exactly 64 bytes
```

Verification requires both `head.key_id` and `head.signed_body.key_id` to equal the derived
`key_id`, then verifies `signature` over `message` with `public_key_bytes`.

## 3. RFC 6962 Merkle tree

The tree is the history-tree construction in RFC 6962 section 2.1, without padding:

```text
MTH([])        = SHA256("")
MTH([entry])   = SHA256(0x00 || entry)
MTH(entries)   = SHA256(0x01 || MTH(entries[0:k]) || MTH(entries[k:n]))
```

For `n > 1`, `k` is the largest power of two strictly less than `n`.

Every leaf hash is `SHA256(0x00 || entry)`. Every interior hash is
`SHA256(0x01 || left_hash || right_hash)`. Audit-path elements are 32-byte hashes encoded as
hex, listed from the leaf upward.

Given leaf index `fn` and `sn = tree_size - 1`, verify a path as follows:

```text
current = leaf_hash
for sibling in proof:
    if fn is odd or fn == sn:
        current = SHA256(0x01 || sibling || current)
        while fn is even and fn != 0:
            fn >>= 1
            sn >>= 1
    else:
        current = SHA256(0x01 || current || sibling)
    fn >>= 1
    sn >>= 1
accept iff sn == 0 and current == signed_root
```

Reject an index outside `[0, tree_size)`, a non-32-byte path element, malformed hex, extra or
missing path elements, or a final hash different from the signed root.

## 4. Main served-row commitment

The main signed-body domain is exactly `cigna.flexnet.serve-root.v1`; the algorithm label is
exactly `ed25519-sha256-rfc6962`.

For each entry in `signed_body.surface_order`, in listed order, and for each surface-local ordinal
`seq` from zero through `rows - 1`, the committed entry is:

```text
JCS({"surface": surface_name, "seq": seq, "row": served_row})
```

The main tree's global index is:

```text
sum(rows for every preceding surface) + seq
```

The sum of all `surface_order[*].rows` must equal `signed_body.tree_size`. A main membership packet
is valid only if:

1. its signed head is valid;
2. packet root and tree size equal the signed body;
3. its surface exists in the signed order;
4. its `seq` is in that surface;
5. its global index equals the derived offset plus `seq`;
6. hashing the supplied row with the exact surface and `seq` equals `leaf_hash`;
7. the RFC 6962 path reaches the signed root.

The `route` and `declared` fields in each surface entry are signed metadata. They are not alternate
sources for the row count: `rows` is the commitment partition.

## 5. Authenticated search-posting commitment

The posting signed-body domain is exactly `cigna.flexnet.search-postings.v1`. It is signed with the
same Ed25519 key identity and carries:

- its own `root_sha256` and `tree_size`;
- the same `gsid`;
- `parent_root_sha256` and `parent_tree_size`, which must equal the main signed body;
- the same `key_id`;
- selector order `billing_code`, `billing_code_type`, `target_surface`, `target_seq`.

Posting records are sorted lexicographically by:

```text
(code, type, target_surface, target_seq)
```

and committed as:

```text
JCS({
  "code": code,
  "target_leaf_hash": main_leaf_hash,
  "target_seq": main_surface_seq,
  "target_surface": main_surface,
  "type": code_type
})
```

using the same RFC 6962 leaf and tree construction. Each worked packet item contains:

- `posting_index`, posting value and posting audit path;
- the target served `row`;
- its `target_proof` into the signed main tree.

The posting's target surface, sequence and leaf hash must equal the verified main target proof.

## 6. Complete search verification

Let `[lo, hi] = packet.range`, where `lo` is inclusive and `hi` is exclusive. Let the query be
`(code, type)` when `type` is present, otherwise `(code)`.

First verify both signed heads and their parent/root/size/gsid/key bindings. Then verify that the
packet-level posting root and size equal the posting head.

The packet must contain exactly these posting indices, in this order:

```text
range(max(0, lo - 1), min(posting_tree_size, hi + 1))
```

This is every matching posting plus the exact left and right adjacent postings when they exist.
For each item:

1. verify the posting leaf and its posting-tree path;
2. verify its row and `target_proof` in the main tree;
3. require posting target leaf/surface/sequence to equal the main proof.

Items with index in `[lo, hi)` are the inside range. Require:

- inside count equals `packet.matches`;
- every inside posting equals the requested selector;
- when `lo > 0`, the exact posting at `lo - 1` sorts strictly before the selector;
- when `hi < posting_tree_size`, the exact posting at `hi` sorts strictly after the selector.

Only then is the answer complete for the authenticated posting universe. Multi-page responses are
valid only after all pages are fetched and concatenated into that exact consecutive index list;
the worked example is a single complete page.

## 7. Worked example and refusal boundary

`worked_search_example.json` queries `code=0001U&type=CPT`. It contains two matching inside
postings and the exact right adjacent posting. The selector starts at posting index zero, so no
left boundary exists. Both matching rows independently verify into the signed main tree.

A reimplementation must produce:

```text
COMPLETE: exactly 2 authenticated search rows
```

It must refuse at least these mutation classes: signature, public key/key id, signed domain, gsid,
main root or size, posting-parent binding, row body, main coordinate/index/path, posting
body/index/path, omitted match, duplicated match, reordering, split range, false match count, and
missing or non-strict adjacent boundary.

