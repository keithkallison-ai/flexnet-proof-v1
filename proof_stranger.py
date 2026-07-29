"""Standalone public-math verifier for Cigna FlexNet proof packets.

This file intentionally imports no Cigna, Payer, serve, proof-index, or candidate code.  It is the
single file copied into the clean P3 workspace.  Its only non-stdlib dependency is
``cryptography`` for Ed25519.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def _string(value: str) -> str:
    short = {
        0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r",
        0x22: '\\"', 0x5C: "\\\\",
    }
    out = ['"']
    for char in value:
        code = ord(char)
        if code in short:
            out.append(short[code])
        elif code < 0x20:
            out.append("\\u%04x" % code)
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def canonical(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, float):
        raise ValueError("JSON floats are forbidden by the FlexNet wire contract")
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical(item) for item in value) + "]"
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("JSON object keys must be strings")
        items = sorted(value.items(), key=lambda item: item[0].encode("utf-16-be"))
        return "{" + ",".join(
            f"{_string(key)}:{canonical(item)}" for key, item in items
        ) + "}"
    raise ValueError(f"unsupported JSON value {type(value).__name__}")


def jcs(value) -> bytes:
    return canonical(value).encode("utf-8")


def leaf_hash(value) -> bytes:
    return hashlib.sha256(b"\x00" + jcs(value)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def verify_inclusion(leaf: bytes, index: int, tree_size: int,
                     proof_hex: list[str], root_hex: str) -> bool:
    if not 0 <= index < tree_size:
        return False
    try:
        current = leaf
        fn, sn = index, tree_size - 1
        for value in proof_hex:
            sibling = bytes.fromhex(value)
            if len(sibling) != 32:
                return False
            if fn % 2 == 1 or fn == sn:
                current = node_hash(sibling, current)
                while fn % 2 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                current = node_hash(current, sibling)
            fn >>= 1
            sn >>= 1
        return sn == 0 and current.hex() == root_hex
    except Exception:
        return False


def verify_head(head: dict) -> tuple[bool, str]:
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519

        public = bytes.fromhex(head["public_key"])
        key_id = hashlib.sha256(public).hexdigest()[:32]
        if (
            head["signed_body"]["key_id"] != key_id
            or head.get("key_id") != key_id
        ):
            return False, "key_id does not match the public key"
        ed25519.Ed25519PublicKey.from_public_bytes(public).verify(
            bytes.fromhex(head["signature"]), jcs(head["signed_body"])
        )
        return True, "signature verifies"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


def verify_row_packet(row, packet: dict, expected: dict | None = None) -> tuple[bool, str]:
    try:
        head = packet["signed_head"]
        ok, why = verify_head(head)
        if not ok:
            return False, f"signed head refused: {why}"
        body = head["signed_body"]
        if (
            packet["tree_size"] != body["tree_size"]
            or packet["root_sha256"] != body["root_sha256"]
        ):
            return False, "packet root/size differs from the signed head"
        if expected:
            for name in ("gsid", "domain", "key_id"):
                if body.get(name) != expected.get(name):
                    return False, f"signed {name} differs from expected"
        coord = packet["coordinate"]
        offset = 0
        surface = None
        for item in body["surface_order"]:
            if item["surface"] == coord["surface"]:
                surface = item
                break
            offset += item["rows"]
        if surface is None or not 0 <= coord["seq"] < surface["rows"]:
            return False, "coordinate is outside the signed surface order"
        if coord["index"] != offset + coord["seq"]:
            return False, "global index differs from signed surface offset plus seq"
        digest = leaf_hash({
            "surface": coord["surface"], "seq": coord["seq"], "row": row
        })
        if digest.hex() != packet["leaf_hash"]:
            return False, "row does not hash to the packet leaf"
        if not verify_inclusion(
            digest, coord["index"], packet["tree_size"],
            packet["proof"], packet["root_sha256"]
        ):
            return False, "inclusion path does not reach the signed root"
        return True, "row is a member of the signed main tree"
    except Exception as exc:  # noqa: BLE001
        return False, f"malformed row packet refused: {type(exc).__name__}: {exc}"


def _selector(posting: dict, typed: bool) -> tuple:
    return (
        (posting["code"], "" if posting.get("type") is None else str(posting["type"]))
        if typed else (posting["code"],)
    )


def verify_search(packet: dict) -> tuple[bool, str]:
    try:
        posting_head = packet["signed_posting_head"]
        main_head = packet["main_signed_head"]
        for label, head in (("posting", posting_head), ("main", main_head)):
            ok, why = verify_head(head)
            if not ok:
                return False, f"{label} head refused: {why}"
        post_body = posting_head["signed_body"]
        main_body = main_head["signed_body"]
        if (
            post_body["parent_root_sha256"] != main_body["root_sha256"]
            or post_body["parent_tree_size"] != main_body["tree_size"]
            or post_body["gsid"] != main_body["gsid"]
            or post_body["key_id"] != main_body["key_id"]
        ):
            return False, "posting head is not bound to the supplied main head"
        if (
            packet["posting_root_sha256"] != post_body["root_sha256"]
            or packet["posting_tree_size"] != post_body["tree_size"]
        ):
            return False, "posting packet root/size differs from its signed head"
        items = packet["items"]
        indices = [item["posting_index"] for item in items]
        lo, hi = packet["range"]
        expected_indices = list(range(
            max(0, lo - 1), min(packet["posting_tree_size"], hi + 1)
        ))
        if indices != expected_indices:
            return False, "posting range is not consecutive and fully bounded"
        code = packet["query"]["code"]
        code_type = packet["query"].get("type")
        typed = code_type is not None
        query_value = (code, str(code_type)) if typed else (code,)
        for item in items:
            posting = item["posting"]
            digest = leaf_hash(posting)
            if not verify_inclusion(
                digest, item["posting_index"], packet["posting_tree_size"],
                item["posting_proof"], packet["posting_root_sha256"]
            ):
                return False, f"posting proof failed at {item['posting_index']}"
            target = dict(item["target_proof"])
            target["signed_head"] = main_head
            ok, why = verify_row_packet(item["row"], target)
            if not ok:
                return False, f"main target refused: {why}"
            if target["leaf_hash"] != posting["target_leaf_hash"]:
                return False, "posting and main target leaf hashes differ"
            coord = target["coordinate"]
            if (
                coord["surface"] != posting["target_surface"]
                or coord["seq"] != posting["target_seq"]
            ):
                return False, "posting and main target coordinates differ"
        inside = [item for item in items if lo <= item["posting_index"] < hi]
        if len(inside) != packet["matches"]:
            return False, "inside proof count differs from claimed matches"
        if any(
            item["posting"]["code"] != code
            or (typed and item["posting"].get("type") != code_type)
            for item in inside
        ):
            return False, "an inside posting does not match the selector"
        if lo > 0:
            left = next(item for item in items if item["posting_index"] == lo - 1)
            if not _selector(left["posting"], typed) < query_value:
                return False, "left boundary does not sort before the selector"
        if hi < packet["posting_tree_size"]:
            right = next(item for item in items if item["posting_index"] == hi)
            if not _selector(right["posting"], typed) > query_value:
                return False, "right boundary does not sort after the selector"
        return True, f"COMPLETE: exactly {packet['matches']} authenticated search rows"
    except Exception as exc:  # noqa: BLE001
        return False, f"malformed search packet refused: {type(exc).__name__}: {exc}"


def verify_range(packet: dict, rows: list, key_fields: list[str],
                 key_value: list) -> tuple[bool, str]:
    """Prove a contiguous filtered answer complete using its two adjacent served rows.

    ``rows`` must align one-for-one with ``packet["items"]``.  The proof service commits the
    coordinates and hashes; the caller supplies the ordinary served row bodies it is checking.
    """
    try:
        if not key_fields or len(key_fields) != len(key_value):
            return False, "key_fields and key_value must be non-empty and equal length"
        items = packet["items"]
        if len(rows) != len(items):
            return False, "row count differs from proof item count"
        lo, hi = packet["range"]
        if lo > hi:
            return False, "range is reversed"
        surface = packet["surface"]
        if not items:
            return False, "no range or boundary proofs supplied"
        head = items[0]["signed_head"]
        body = head["signed_body"]
        surface_entry = next(
            (item for item in body["surface_order"] if item["surface"] == surface),
            None,
        )
        if surface_entry is None:
            return False, "range surface is absent from the signed head"
        if not 0 <= lo <= hi <= surface_entry["rows"]:
            return False, "range is outside the signed surface"
        expected_seqs = list(range(max(0, lo - 1), min(surface_entry["rows"], hi + 1)))
        seqs = [item["coordinate"]["seq"] for item in items]
        if seqs != expected_seqs:
            return False, "range proofs are not consecutive matches plus exact boundaries"
        if any(item["coordinate"]["surface"] != surface for item in items):
            return False, "a range proof names a different surface"
        for row, item in zip(rows, items):
            ok, why = verify_row_packet(row, item)
            if not ok:
                return False, f"row proof refused at seq {item['coordinate']['seq']}: {why}"

        def value(row) -> tuple:
            return tuple(row[field] for field in key_fields)

        wanted = tuple(key_value)
        inside = [
            (row, item) for row, item in zip(rows, items)
            if lo <= item["coordinate"]["seq"] < hi
        ]
        if len(inside) != hi - lo:
            return False, "inside proof count differs from the claimed range width"
        if any(value(row) != wanted for row, _ in inside):
            return False, "an inside row does not carry the requested key"
        if lo > 0:
            left_row = rows[0]
            if items[0]["coordinate"]["seq"] != lo - 1 or not value(left_row) < wanted:
                return False, "left boundary does not sort before the requested key"
        if hi < surface_entry["rows"]:
            right_row = rows[-1]
            if items[-1]["coordinate"]["seq"] != hi or not value(right_row) > wanted:
                return False, "right boundary does not sort after the requested key"
        return True, f"COMPLETE: exactly {hi - lo} contiguous rows carry the requested key"
    except Exception as exc:  # noqa: BLE001
        return False, f"malformed range packet refused: {type(exc).__name__}: {exc}"


def _tree_hash(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    return node_hash(_tree_hash(leaves[:split]), _tree_hash(leaves[split:]))


def _audit_path(leaves: list[bytes], index: int) -> list[bytes]:
    if len(leaves) == 1:
        return []
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    if index < split:
        return _audit_path(leaves[:split], index) + [_tree_hash(leaves[split:])]
    return _audit_path(leaves[split:], index - split) + [_tree_hash(leaves[:split])]


def selftest() -> int:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    rows = [{"v": f"row-{i}"} for i in range(37)]
    leaves = [leaf_hash({"surface": "s", "seq": i, "row": row})
              for i, row in enumerate(rows)]
    root = _tree_hash(leaves)
    key = ed25519.Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    key_id = hashlib.sha256(public).hexdigest()[:32]
    body = {
        "domain": "cigna.flexnet.serve-root.v1",
        "algorithm": "ed25519-sha256-rfc6962",
        "gsid": "gs-" + "8" * 64,
        "root_sha256": root.hex(),
        "tree_size": len(rows),
        "leaf_format": "test",
        "surface_order": [{"surface": "s", "route": "facts/s", "rows": len(rows),
                           "declared": len(rows)}],
        "key_id": key_id,
    }
    head = {
        "signed_body": body,
        "signature": key.sign(jcs(body)).hex(),
        "public_key": public.hex(),
        "key_id": key_id,
    }
    index = 19
    packet = {
        "coordinate": {"surface": "s", "seq": index, "index": index},
        "leaf_hash": leaves[index].hex(),
        "tree_size": len(rows),
        "root_sha256": root.hex(),
        "proof": [item.hex() for item in _audit_path(leaves, index)],
        "signed_head": head,
    }
    checks = [
        ("honest ragged-tree packet verifies", verify_row_packet(rows[index], packet)[0]),
        ("edited row refuses", not verify_row_packet({"v": "bad"}, packet)[0]),
    ]
    bad = json.loads(json.dumps(packet))
    bad["proof"][0] = "00" * 32
    checks.append(("edited proof refuses", not verify_row_packet(rows[index], bad)[0]))
    bad = json.loads(json.dumps(packet))
    bad["coordinate"]["index"] += 1
    checks.append(("edited index refuses", not verify_row_packet(rows[index], bad)[0]))
    checks.append(("anti-vacuity honest packet still verifies",
                   verify_row_packet(rows[index], packet)[0]))

    range_rows = [{"k": "A"}, {"k": "B"}, {"k": "B"}, {"k": "C"}]
    range_leaves = [
        leaf_hash({"surface": "r", "seq": i, "row": row})
        for i, row in enumerate(range_rows)
    ]
    range_root = _tree_hash(range_leaves)
    range_body = {
        **body,
        "root_sha256": range_root.hex(),
        "tree_size": len(range_rows),
        "surface_order": [{"surface": "r", "route": "facts/r", "rows": len(range_rows),
                           "declared": len(range_rows)}],
    }
    range_head = {
        "signed_body": range_body,
        "signature": key.sign(jcs(range_body)).hex(),
        "public_key": public.hex(),
        "key_id": key_id,
    }
    range_packet = {
        "surface": "r",
        "range": [1, 3],
        "items": [{
            "coordinate": {"surface": "r", "seq": i, "index": i},
            "leaf_hash": range_leaves[i].hex(),
            "tree_size": len(range_rows),
            "root_sha256": range_root.hex(),
            "proof": [item.hex() for item in _audit_path(range_leaves, i)],
            "signed_head": range_head,
        } for i in range(len(range_rows))],
    }
    checks.append(("honest contiguous range verifies complete",
                   verify_range(range_packet, range_rows, ["k"], ["B"])[0]))
    missing = json.loads(json.dumps(range_packet))
    missing["items"].pop(2)
    checks.append(("range with an omitted match refuses",
                   not verify_range(missing, [range_rows[0], range_rows[1], range_rows[3]],
                                    ["k"], ["B"])[0]))
    for label, ok in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}")
    print(f"{'ALL GREEN' if all(ok for _, ok in checks) else 'RED'}: "
          f"{sum(ok for _, ok in checks)}/{len(checks)}")
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--packet", type=Path)
    parser.add_argument("--row", type=Path)
    parser.add_argument("--search-packet", type=Path)
    args = parser.parse_args()
    if args.selftest:
        raise SystemExit(selftest())
    if args.search_packet:
        value = json.loads(args.search_packet.read_text(encoding="utf-8"))
        ok, why = verify_search(value)
    elif args.packet and args.row:
        value = json.loads(args.packet.read_text(encoding="utf-8"))
        row = json.loads(args.row.read_text(encoding="utf-8"))
        ok, why = verify_row_packet(row, value)
    else:
        parser.error("use --selftest, --search-packet, or --packet with --row")
    print(("VERIFIED: " if ok else "REFUSED: ") + why)
    raise SystemExit(0 if ok else 1)
