"""Core implementation of draft-ietf-plants-merkle-tree-certs-09 (MTC).

Implements:
- Section 4: Subtree validity, RFC 9162 MTH, inclusion & consistency proofs,
  efficient two-subtree interval covering (`find_subtrees`).
- Section 5: TrustAnchorIDs, Issuance Logs, MTCLogEntry wire format,
  CosignedSubtree ("subtree/v1\\n\\0") signatures.
- Section 6: X.509 Certificate & MTCProof wire format (standalone & landmark).
- Section 7 & 8: Relying Party verification (two-pass & literal single-pass),
  revoked serial ranges, trusted subtrees, TLS trust_anchors signaling.
- Local in-process simulated actors: CA, Push Witness, Pull Mirror,
  Landmark Update Service, Monitor, and Relying Party.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

from der_x509 import (
    OID_MTC_PROOF,
    LeafCertTemplate,
    ParsedX509Certificate,
    decode_relative_oid_bytes,
    der_alg_id,
    encode_relative_oid_bytes,
    parse_x509_certificate,
)
from ed25519_pure import Ed25519KeyPair, ed25519_verify

# ---------------------------------------------------------------------------
# Hash helpers
# ---------------------------------------------------------------------------

HashFn = Callable[[bytes], bytes]


def sha256_hash(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha3_256_hash(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def hash_leaf(entry: bytes, hash_fn: HashFn = sha256_hash) -> bytes:
    return hash_fn(b"\x00" + entry)


def hash_children(left: bytes, right: bytes, hash_fn: HashFn = sha256_hash) -> bytes:
    return hash_fn(b"\x01" + left + right)


# ---------------------------------------------------------------------------
# Trust Anchor IDs (Section 5.1 & draft-ietf-tls-trust-anchor-ids-08)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TrustAnchorID:
    arcs: tuple[int, ...]

    @classmethod
    def parse(cls, dotted: str) -> "TrustAnchorID":
        return cls(tuple(int(x) for x in dotted.split(".")))

    @classmethod
    def from_bytes(cls, raw: bytes) -> "TrustAnchorID":
        return cls(decode_relative_oid_bytes(raw))

    def to_bytes(self) -> bytes:
        return encode_relative_oid_bytes(self.arcs)

    def to_dotted(self) -> str:
        return ".".join(str(a) for a in self.arcs)

    def to_origin(self) -> str:
        """Section 5.3.1: 'oid/1.3.6.1.4.1.' + ASCII TrustAnchorID."""
        return f"oid/1.3.6.1.4.1.{self.to_dotted()}"

    def child(self, *extra: int) -> "TrustAnchorID":
        return TrustAnchorID(self.arcs + tuple(extra))

    def log_id(self, log_number: int) -> "TrustAnchorID":
        if not (1 <= log_number <= 65535):
            raise ValueError("log_number must be in 1..65535")
        return self.child(0, log_number)

    def landmark_id(self, log_number: int, landmark_num: int) -> "TrustAnchorID":
        return self.child(1, log_number, landmark_num)

    def landmark_group_id(self, log_number: int, landmark_num: int) -> "TrustAnchorID":
        return self.child(2, log_number, landmark_num)

    def __str__(self) -> str:
        return self.to_dotted()


def tai_sort_key(raw_tai: bytes) -> tuple[int, bytes]:
    """Section 6.2 cosigner_id ordering: shorter first, then lexicographical."""
    return (len(raw_tai), raw_tai)


# ---------------------------------------------------------------------------
# Section 4: Subtrees, Inclusion Proofs, Consistency Proofs, Interval Covering
# ---------------------------------------------------------------------------

UINT64_MAX = (1 << 64) - 1
UINT48_MAX = (1 << 48) - 1


def bit_ceil(n: int) -> int:
    if n <= 1:
        return 1
    return 1 << (n - 1).bit_length()


def largest_pow2_lt(n: int) -> int:
    if n <= 1:
        raise ValueError("n must be > 1")
    return 1 << ((n - 1).bit_length() - 1)


def is_valid_subtree(start: int, end: int) -> bool:
    """Section 4.1 exact subtree validity check."""
    if start < 0 or end < 0 or start > end or end > UINT64_MAX:
        return False
    size = end - start
    if size > (1 << 63):
        return start == 0
    return (start & (bit_ceil(size) - 1)) == 0


def mth_from_leaf_hashes(
    leaf_hashes: Sequence[bytes], hash_fn: HashFn = sha256_hash
) -> bytes:
    """RFC 9162 Section 2.1.1 MTH computed over pre-hashed leaves."""
    n = len(leaf_hashes)
    if n == 0:
        return hash_fn(b"")
    if n == 1:
        return leaf_hashes[0]
    k = largest_pow2_lt(n)
    return hash_children(
        mth_from_leaf_hashes(leaf_hashes[:k], hash_fn),
        mth_from_leaf_hashes(leaf_hashes[k:], hash_fn),
        hash_fn,
    )


def mth(entries: Sequence[bytes], hash_fn: HashFn = sha256_hash) -> bytes:
    """RFC 9162 Section 2.1.1 Merkle Tree Hash over raw entries."""
    return mth_from_leaf_hashes([hash_leaf(e, hash_fn) for e in entries], hash_fn)


class MerkleTree:
    """Memoized RFC 9162 Merkle tree supporting O(log n) subtree queries."""

    def __init__(
        self,
        entries: Iterable[bytes] = (),
        hash_fn: HashFn = sha256_hash,
        prehashed_leaves: Iterable[bytes] | None = None,
    ) -> None:
        self.hash_fn = hash_fn
        self.entries: list[bytes] = []
        self.leaf_hashes: list[bytes] = []
        self._cache: dict[tuple[int, int], bytes] = {}
        if prehashed_leaves is not None:
            for lh in prehashed_leaves:
                self.leaf_hashes.append(lh)
                self.entries.append(b"")
        else:
            for e in entries:
                self.append(e)

    @property
    def size(self) -> int:
        return len(self.leaf_hashes)

    def append(self, entry: bytes) -> int:
        idx = len(self.leaf_hashes)
        self.entries.append(entry)
        self.leaf_hashes.append(hash_leaf(entry, self.hash_fn))
        return idx

    def append_prehashed_leaf(self, leaf_hash: bytes, raw_entry: bytes = b"") -> int:
        idx = len(self.leaf_hashes)
        self.entries.append(raw_entry)
        self.leaf_hashes.append(leaf_hash)
        return idx

    def subtree_hash(self, start: int, end: int) -> bytes:
        if not (0 <= start <= end <= self.size):
            raise ValueError(f"Out of bounds subtree [{start}, {end}) for n={self.size}")
        if start == end:
            return self.hash_fn(b"")
        if end - start == 1:
            return self.leaf_hashes[start]
        key = (start, end)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        k = largest_pow2_lt(end - start)
        res = hash_children(
            self.subtree_hash(start, start + k),
            self.subtree_hash(start + k, end),
            self.hash_fn,
        )
        self._cache[key] = res
        return res

    def root_hash(self, n: int | None = None) -> bytes:
        size = self.size if n is None else n
        return self.subtree_hash(0, size)

    def inclusion_proof(self, start: int, end: int, index: int) -> list[bytes]:
        """Section 4.3 subtree inclusion proof for `index` in `[start, end)`."""
        if not is_valid_subtree(start, end) or not (start <= index < end <= self.size):
            raise ValueError(f"Invalid inclusion proof request {index} in [{start}, {end})")
        return self._path(index - start, start, end)

    def _path(self, m: int, lo: int, hi: int) -> list[bytes]:
        n = hi - lo
        if n == 1:
            return []
        k = largest_pow2_lt(n)
        if m < k:
            return self._path(m, lo, lo + k) + [self.subtree_hash(lo + k, hi)]
        return self._path(m - k, lo + k, hi) + [self.subtree_hash(lo, lo + k)]

    def consistency_proof(self, n: int, start: int, end: int) -> list[bytes]:
        """Section 4.4.1 SUBTREE_PROOF(start, end, D_n)."""
        if not is_valid_subtree(start, end) or not (end <= n <= self.size):
            raise ValueError(f"Invalid consistency proof [{start}, {end}) in n={n}")
        if start == end:
            return []
        return self._subproof(start, end, 0, n, True)

    def _subproof(
        self, start: int, end: int, lo: int, hi: int, complete: bool
    ) -> list[bytes]:
        n = hi - lo
        if start == 0 and end == n:
            return [] if complete else [self.subtree_hash(lo, hi)]
        k = largest_pow2_lt(n)
        if end <= k:
            return self._subproof(start, end, lo, lo + k, complete) + [
                self.subtree_hash(lo + k, hi)
            ]
        if k <= start:
            return self._subproof(start - k, end - k, lo + k, hi, complete) + [
                self.subtree_hash(lo, lo + k)
            ]
        # start < k < end => start == 0
        return self._subproof(0, end - k, lo + k, hi, False) + [
            self.subtree_hash(lo, lo + k)
        ]


def evaluate_inclusion_proof(
    index: int,
    entry_hash: bytes,
    start: int,
    end: int,
    inclusion_proof: Sequence[bytes],
    hash_fn: HashFn = sha256_hash,
) -> bytes | None:
    """Section 4.3.2 evaluating a subtree inclusion proof."""
    if not is_valid_subtree(start, end) or not (start <= index < end):
        return None
    fn = index - start
    sn = end - start - 1
    r = entry_hash
    for p in inclusion_proof:
        if sn == 0:
            return None
        if (fn & 1) == 1 or fn == sn:
            r = hash_children(p, r, hash_fn)
            while (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = hash_children(r, p, hash_fn)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        return None
    return r


def verify_inclusion_proof(
    index: int,
    entry_hash: bytes,
    start: int,
    end: int,
    inclusion_proof: Sequence[bytes],
    subtree_hash: bytes,
    hash_fn: HashFn = sha256_hash,
) -> bool:
    """Section 4.3.3 verifying a subtree inclusion proof."""
    expected = evaluate_inclusion_proof(
        index, entry_hash, start, end, inclusion_proof, hash_fn
    )
    return expected is not None and expected == subtree_hash


def verify_consistency_proof(
    n: int,
    start: int,
    end: int,
    proof: Sequence[bytes],
    node_hash: bytes,
    root_hash: bytes,
    hash_fn: HashFn = sha256_hash,
    *,
    fix_empty_n0_bug: bool = False,
) -> bool:
    """Section 4.4.3 verifying a subtree consistency proof.

    With `fix_empty_n0_bug=False` (default), follows draft-09 Step 2 literally:
    when `start == end`, checks only `proof == []` and `node_hash == HASH("")`
    without checking `root_hash == HASH("")` when `n == 0`.
    """
    # Step 1
    if not is_valid_subtree(start, end) or end > n or n > UINT64_MAX:
        return False
    # Step 2
    if start == end:
        empty_h = hash_fn(b"")
        if len(proof) != 0 or node_hash != empty_h:
            return False
        if fix_empty_n0_bug and n == 0 and root_hash != empty_h:
            return False
        return True
    # Step 3
    fn = start
    sn = end - 1
    tn = n - 1
    # Step 4 & 5
    if sn == tn:
        while fn != sn:
            fn >>= 1
            sn >>= 1
            tn >>= 1
    else:
        while fn != sn and (sn & 1) == 1:
            fn >>= 1
            sn >>= 1
            tn >>= 1
    # Step 6 & 7
    if fn == sn:
        fr = node_hash
        sr = node_hash
        it = proof
    else:
        if len(proof) == 0:
            return False
        fr = proof[0]
        sr = proof[0]
        it = proof[1:]
    # Step 8
    for c in it:
        if tn == 0:
            return False
        if (sn & 1) == 1 or sn == tn:
            if fn < sn:
                fr = hash_children(c, fr, hash_fn)
            sr = hash_children(c, sr, hash_fn)
            while (sn & 1) == 0:
                fn >>= 1
                sn >>= 1
                tn >>= 1
        else:
            sr = hash_children(sr, c, hash_fn)
        fn >>= 1
        sn >>= 1
        tn >>= 1
    # Step 9
    return tn == 0 and fr == node_hash and sr == root_hash


def find_subtrees(start: int, end: int) -> tuple[tuple[int, int], tuple[int, int]]:
    """Section 4.5.1 exact two-subtree covering algorithm."""
    if not (0 <= start <= end <= UINT64_MAX):
        raise ValueError("Invalid interval")
    if end - start <= 1:
        return (start, end), (end, end)
    last = end - 1
    split = (start ^ last).bit_length() - 1
    mask = (1 << split) - 1
    mid = last & ~mask
    left_split = (~start & mask).bit_length()
    left_start = start & ~((1 << left_split) - 1)
    return (left_start, mid), (mid, end)


# ---------------------------------------------------------------------------
# Section 5.2.1, 5.3.1, 6.2: Binary Wire Formats
# ---------------------------------------------------------------------------

ENTRY_TYPE_NULL = 0
ENTRY_TYPE_TBS_CERT = 1
MAX_LOG_ENTRY_BYTES = 65535


def _u8_lp(data: bytes) -> bytes:
    if not (1 <= len(data) <= 255):
        raise ValueError(f"u8 length-prefixed field out of range: {len(data)}")
    return bytes([len(data)]) + data


def _u16_lp(data: bytes) -> bytes:
    if len(data) > 65535:
        raise ValueError(f"u16 length-prefixed field out of range: {len(data)}")
    return struct.pack(">H", len(data)) + data


def _u24_lp(data: bytes) -> bytes:
    if len(data) > 0xFFFFFF:
        raise ValueError(f"u24 length-prefixed field out of range: {len(data)}")
    return len(data).to_bytes(3, "big") + data


@dataclass(frozen=True)
class MTCLogEntryExtension:
    extension_type: int
    extension_data: bytes

    def encode(self) -> bytes:
        return struct.pack(">H", self.extension_type) + _u16_lp(self.extension_data)


def encode_log_entry_extensions(
    extensions: Sequence[MTCLogEntryExtension], *, enforce_order: bool = True
) -> bytes:
    """Encode `MTCLogEntryExtension extensions<0..2^16-1>` including 2-byte length."""
    if enforce_order:
        prev = -1
        for ext in extensions:
            if ext.extension_type <= prev:
                raise ValueError(
                    f"Extensions must be strictly ascending: {ext.extension_type} <= {prev}"
                )
            prev = ext.extension_type
    body = b"".join(ext.encode() for ext in extensions)
    return _u16_lp(body)


def decode_log_entry_extensions(
    buf: bytes, pos: int = 0, *, strict_order: bool = True
) -> tuple[list[MTCLogEntryExtension], bytes, int]:
    """Decode `extensions<0..2^16-1>` returning `(list, raw_with_len, next_pos)`."""
    if pos + 2 > len(buf):
        raise ValueError("Truncated extensions length")
    ext_len = struct.unpack_from(">H", buf, pos)[0]
    end = pos + 2 + ext_len
    if end > len(buf):
        raise ValueError("Truncated extensions body")
    raw_with_len = buf[pos:end]
    cur = pos + 2
    out: list[MTCLogEntryExtension] = []
    prev_type = -1
    while cur < end:
        if cur + 4 > end:
            raise ValueError("Truncated extension header")
        ext_type, data_len = struct.unpack_from(">HH", buf, cur)
        cur += 4
        if cur + data_len > end:
            raise ValueError("Truncated extension data")
        if strict_order and ext_type <= prev_type:
            raise ValueError(
                f"Section 5.2.1 violation: non-ascending/duplicate extension_type 0x{ext_type:04x}"
            )
        prev_type = ext_type
        out.append(MTCLogEntryExtension(ext_type, buf[cur : cur + data_len]))
        cur += data_len
    return out, raw_with_len, end


@dataclass(frozen=True)
class MTCLogEntry:
    entry_type: int
    body: bytes = b""
    extensions: tuple[MTCLogEntryExtension, ...] = ()

    @classmethod
    def null_entry(cls) -> "MTCLogEntry":
        return cls(entry_type=ENTRY_TYPE_NULL, body=b"", extensions=())

    @classmethod
    def tbs_cert_entry(
        cls,
        tbs_log_entry_contents: bytes,
        extensions: Sequence[MTCLogEntryExtension] = (),
    ) -> "MTCLogEntry":
        return cls(
            entry_type=ENTRY_TYPE_TBS_CERT,
            body=tbs_log_entry_contents,
            extensions=tuple(extensions),
        )

    def encode(
        self, *, enforce_max_size: bool = True, enforce_ext_order: bool = True
    ) -> bytes:
        ext_wire = encode_log_entry_extensions(
            self.extensions, enforce_order=enforce_ext_order
        )
        raw = ext_wire + struct.pack(">H", self.entry_type) + self.body
        if enforce_max_size and len(raw) > MAX_LOG_ENTRY_BYTES:
            raise ValueError(
                f"Section 5.2.1 violation: MTCLogEntry size {len(raw)} > {MAX_LOG_ENTRY_BYTES}"
            )
        return raw

    @classmethod
    def decode(
        cls,
        raw: bytes,
        *,
        strict_size: bool = True,
        strict_ext_order: bool = True,
    ) -> "MTCLogEntry":
        if strict_size and len(raw) > MAX_LOG_ENTRY_BYTES:
            raise ValueError(
                f"Section 5.2.1 violation: MTCLogEntry size {len(raw)} > {MAX_LOG_ENTRY_BYTES}"
            )
        exts, _, pos = decode_log_entry_extensions(
            raw, 0, strict_order=strict_ext_order
        )
        if pos + 2 > len(raw):
            raise ValueError("Truncated MTCLogEntryType")
        entry_type = struct.unpack_from(">H", raw, pos)[0]
        body = raw[pos + 2 :]
        if entry_type == ENTRY_TYPE_NULL and body:
            raise ValueError("Non-empty null_entry body")
        return cls(entry_type=entry_type, body=body, extensions=tuple(exts))


@dataclass(frozen=True)
class CosignedSubtree:
    """Section 5.3.1 signed message structure."""

    cosigner_id: TrustAnchorID
    timestamp: int
    log_id: TrustAnchorID
    start: int
    end: int
    subtree_hash: bytes

    def encode(self) -> bytes:
        if not is_valid_subtree(self.start, self.end):
            raise ValueError(f"Invalid subtree [{self.start}, {self.end})")
        if self.timestamp != 0 and self.start != 0:
            raise ValueError("Non-zero timestamp requires start == 0")
        return (
            b"subtree/v1\n\x00"
            + _u8_lp(self.cosigner_id.to_origin().encode("ascii"))
            + struct.pack(">Q", self.timestamp)
            + _u8_lp(self.log_id.to_origin().encode("ascii"))
            + struct.pack(">QQ", self.start, self.end)
            + self.subtree_hash
        )


@dataclass(frozen=True)
class Cosignature:
    cosigner_id: bytes  # binary TrustAnchorID
    signature: bytes

    def encode(self) -> bytes:
        return _u8_lp(self.cosigner_id) + _u16_lp(self.signature)


@dataclass(frozen=True)
class MTCProof:
    """Section 6.2 MTCProof wire structure."""

    extensions_raw: bytes  # 2-byte length-prefixed extensions vector
    start: int
    end: int
    inclusion_proof: tuple[bytes, ...]
    signatures: tuple[Cosignature, ...]

    @classmethod
    def build(
        cls,
        start: int,
        end: int,
        inclusion_proof: Sequence[bytes],
        signatures: Sequence[Cosignature] = (),
        extensions: Sequence[MTCLogEntryExtension] = (),
        *,
        enforce_ext_order: bool = True,
    ) -> "MTCProof":
        ext_raw = encode_log_entry_extensions(
            extensions, enforce_order=enforce_ext_order
        )
        sorted_sigs = tuple(
            sorted(signatures, key=lambda cs: tai_sort_key(cs.cosigner_id))
        )
        return cls(
            extensions_raw=ext_raw,
            start=start,
            end=end,
            inclusion_proof=tuple(inclusion_proof),
            signatures=sorted_sigs,
        )

    def encode(self) -> bytes:
        if not (0 <= self.start <= UINT48_MAX and 0 <= self.end <= UINT48_MAX):
            raise ValueError("start/end exceed uint48")
        # Validate sorted unique cosigner_ids per Section 6.2
        prev_key: tuple[int, bytes] | None = None
        sig_chunks = []
        for cs in self.signatures:
            k = tai_sort_key(cs.cosigner_id)
            if prev_key is not None and k <= prev_key:
                raise ValueError("Cosignatures must be strictly ordered and unique")
            prev_key = k
            sig_chunks.append(cs.encode())
        inc_bytes = b"".join(self.inclusion_proof)
        return (
            self.extensions_raw
            + self.start.to_bytes(6, "big")
            + self.end.to_bytes(6, "big")
            + _u16_lp(inc_bytes)
            + _u24_lp(b"".join(sig_chunks))
        )

    @classmethod
    def decode(
        cls,
        raw: bytes,
        hash_size: int = 32,
        *,
        strict_ext_order: bool = False,
    ) -> "MTCProof":
        """Decode MTCProof per Section 6.2.

        Note: `strict_ext_order=False` mirrors literal Section 7.2 single-pass
        decoding where `extensions` bytes are hashed directly without enforcing
        Section 5.2.1 extension_type ordering/uniqueness.
        """
        _, ext_raw, pos = decode_log_entry_extensions(
            raw, 0, strict_order=strict_ext_order
        )
        if pos + 12 + 2 > len(raw):
            raise ValueError("Truncated MTCProof header")
        start = int.from_bytes(raw[pos : pos + 6], "big")
        end = int.from_bytes(raw[pos + 6 : pos + 12], "big")
        pos += 12
        inc_len = struct.unpack_from(">H", raw, pos)[0]
        pos += 2
        if pos + inc_len + 3 > len(raw):
            raise ValueError("Truncated MTCProof inclusion_proof")
        if inc_len % hash_size != 0:
            raise ValueError("inclusion_proof length not a multiple of hash_size")
        inc_raw = raw[pos : pos + inc_len]
        inc_proof = tuple(
            inc_raw[i : i + hash_size] for i in range(0, inc_len, hash_size)
        )
        pos += inc_len
        sigs_len = int.from_bytes(raw[pos : pos + 3], "big")
        pos += 3
        sigs_end = pos + sigs_len
        if sigs_end != len(raw):
            raise ValueError("Trailing or truncated data in MTCProof signatures")
        sigs: list[Cosignature] = []
        prev_key: tuple[int, bytes] | None = None
        while pos < sigs_end:
            if pos + 1 > sigs_end:
                raise ValueError("Truncated cosigner_id length")
            cid_len = raw[pos]
            pos += 1
            if cid_len == 0 or pos + cid_len + 2 > sigs_end:
                raise ValueError("Invalid cosigner_id")
            cid = raw[pos : pos + cid_len]
            pos += cid_len
            sig_len = struct.unpack_from(">H", raw, pos)[0]
            pos += 2
            if pos + sig_len > sigs_end:
                raise ValueError("Truncated signature")
            sig = raw[pos : pos + sig_len]
            pos += sig_len
            k = tai_sort_key(cid)
            if prev_key is not None and k <= prev_key:
                raise ValueError(
                    "Section 6.2 violation: duplicate or out-of-order cosigner_id"
                )
            prev_key = k
            sigs.append(Cosignature(cid, sig))
        return cls(
            extensions_raw=ext_raw,
            start=start,
            end=end,
            inclusion_proof=inc_proof,
            signatures=tuple(sigs),
        )


# ---------------------------------------------------------------------------
# Section 7.2 entry_hash computations (two-pass and literal single-pass)
# ---------------------------------------------------------------------------


def compute_entry_hash_single_pass(
    cert: ParsedX509Certificate,
    extensions_raw_with_len: bytes,
    hash_fn: HashFn = sha256_hash,
) -> bytes:
    """Literal Section 7.2 lines 2776-2815 single-pass streaming entry_hash."""
    spki_hash = hash_fn(cert.spki_tlv)
    assert len(spki_hash) <= 127
    buf = bytearray()
    buf.append(0x00)
    buf.extend(extensions_raw_with_len)
    buf.extend(struct.pack(">H", ENTRY_TYPE_TBS_CERT))
    buf.extend(cert.tbs_version_tlv)
    buf.extend(cert.issuer_tlv)
    buf.extend(cert.validity_tlv)
    buf.extend(cert.subject_tlv)
    buf.extend(cert.spki_alg_tlv)
    buf.append(0x04)
    buf.append(len(spki_hash))
    buf.extend(spki_hash)
    buf.extend(cert.tbs_tail_after_spki)
    return hash_fn(bytes(buf))


def reconstruct_mtc_log_entry_bytes(
    cert: ParsedX509Certificate,
    extensions_raw_with_len: bytes,
    hash_fn: HashFn = sha256_hash,
) -> bytes:
    """Reconstruct raw MTCLogEntry bytes (Steps 7-8 of Section 7.2)."""
    spki_hash = hash_fn(cert.spki_tlv)
    tbs_entry_data = (
        cert.tbs_version_tlv
        + cert.issuer_tlv
        + cert.validity_tlv
        + cert.subject_tlv
        + cert.spki_alg_tlv
        + bytes([0x04, len(spki_hash)])
        + spki_hash
        + cert.tbs_tail_after_spki
    )
    return extensions_raw_with_len + struct.pack(">H", ENTRY_TYPE_TBS_CERT) + tbs_entry_data


# ---------------------------------------------------------------------------
# Simulated Local MTC Ecosystem Actors (100% in-process, real Ed25519)
# ---------------------------------------------------------------------------


@dataclass
class CosignerKey:
    cosigner_id: TrustAnchorID
    keypair: Ed25519KeyPair
    role: str = "witness"  # "ca", "witness", "mirror"

    @property
    def id_bytes(self) -> bytes:
        return self.cosigner_id.to_bytes()

    @property
    def public_key(self) -> bytes:
        return self.keypair.public_key

    def sign_subtree(
        self,
        log_id: TrustAnchorID,
        start: int,
        end: int,
        subtree_hash: bytes,
        timestamp: int = 0,
    ) -> Cosignature:
        msg = CosignedSubtree(
            cosigner_id=self.cosigner_id,
            timestamp=timestamp,
            log_id=log_id,
            start=start,
            end=end,
            subtree_hash=subtree_hash,
        ).encode()
        sig = self.keypair.sign(msg)
        return Cosignature(self.id_bytes, sig)


@dataclass
class Landmark:
    number: int
    tree_size: int
    expiry: int


@dataclass
class Checkpoint:
    log_number: int
    tree_size: int
    root_hash: bytes
    timestamp: int
    ca_signature: Cosignature


@dataclass
class TrustedSubtree:
    log_number: int
    start: int
    end: int
    subtree_hash: bytes

    def key(self) -> tuple[int, int, int]:
        return (self.log_number, self.start, self.end)


class LocalIssuanceLog:
    """In-process issuance log supporting checkpoints, landmarks, and pruning."""

    def __init__(
        self,
        ca_id: TrustAnchorID,
        log_number: int,
        hash_fn: HashFn = sha256_hash,
    ) -> None:
        self.ca_id = ca_id
        self.log_number = log_number
        self.log_id = ca_id.log_id(log_number)
        self.hash_fn = hash_fn
        self.tree = MerkleTree(hash_fn=hash_fn)
        self.pruned_below: int = 0
        self.landmarks: list[Landmark] = [Landmark(number=0, tree_size=0, expiry=0)]

    @property
    def size(self) -> int:
        return self.tree.size

    def append_entry(self, raw_entry: bytes) -> int:
        return self.tree.append(raw_entry)

    def get_entry(self, index: int) -> bytes | None:
        if index < self.pruned_below or index >= self.size:
            return None
        return self.tree.entries[index]

    def prune_below(self, min_index: int) -> None:
        self.pruned_below = max(self.pruned_below, min_index)

    def allocate_landmark(self, expiry: int) -> Landmark:
        prev = self.landmarks[-1]
        if self.size <= prev.tree_size:
            raise ValueError("Cannot allocate landmark without new log entries")
        lm = Landmark(number=prev.number + 1, tree_size=self.size, expiry=expiry)
        self.landmarks.append(lm)
        return lm

    def landmark_subtrees(self, landmark_number: int) -> list[TrustedSubtree]:
        lm = self.landmarks[landmark_number]
        if lm.number == 0:
            empty = self.hash_fn(b"")
            return [TrustedSubtree(self.log_number, 0, 0, empty)]
        prev = self.landmarks[landmark_number - 1]
        left, right = find_subtrees(prev.tree_size, lm.tree_size)
        out: list[TrustedSubtree] = []
        for s, e in (left, right):
            if s < e:
                out.append(
                    TrustedSubtree(
                        self.log_number, s, e, self.tree.subtree_hash(s, e)
                    )
                )
        return out


class LocalCA:
    """In-process MTC CA managing issuance logs and CA cosigner signing."""

    def __init__(
        self,
        ca_id: TrustAnchorID,
        keypair: Ed25519KeyPair,
        hash_fn: HashFn = sha256_hash,
    ) -> None:
        self.ca_id = ca_id
        self.cosigner = CosignerKey(ca_id, keypair, role="ca")
        self.hash_fn = hash_fn
        self.logs: dict[int, LocalIssuanceLog] = {
            1: LocalIssuanceLog(ca_id, 1, hash_fn=hash_fn)
        }
        self.current_log_number: int = 1

    def get_log(self, log_number: int | None = None) -> LocalIssuanceLog:
        num = self.current_log_number if log_number is None else log_number
        if num not in self.logs:
            self.logs[num] = LocalIssuanceLog(self.ca_id, num, hash_fn=self.hash_fn)
        return self.logs[num]

    def append_leaf_cert(
        self,
        template: LeafCertTemplate,
        *,
        log_number: int | None = None,
        extensions: Sequence[MTCLogEntryExtension] = (),
        enforce_max_size: bool = True,
        enforce_ext_order: bool = True,
    ) -> tuple[int, int, bytes]:
        """Log a leaf cert; returns `(log_number, index, serial_number_raw_entry)`."""
        log = self.get_log(log_number)
        tbs_contents = template.encode_tbs_log_entry_contents(self.hash_fn)
        entry = MTCLogEntry.tbs_cert_entry(tbs_contents, extensions=extensions)
        raw_entry = entry.encode(
            enforce_max_size=enforce_max_size,
            enforce_ext_order=enforce_ext_order,
        )
        idx = log.append_entry(raw_entry)
        return log.log_number, idx, raw_entry

    def sign_checkpoint(self, timestamp: int, log_number: int | None = None) -> Checkpoint:
        log = self.get_log(log_number)
        root = log.tree.root_hash()
        sig = self.cosigner.sign_subtree(
            log.log_id, 0, log.size, root, timestamp=timestamp
        )
        return Checkpoint(log.log_number, log.size, root, timestamp, sig)

    def build_certificate(
        self,
        template: LeafCertTemplate,
        log_number: int,
        index: int,
        start: int,
        end: int,
        cosignatures: Sequence[Cosignature] = (),
        extensions: Sequence[MTCLogEntryExtension] = (),
        *,
        enforce_ext_order: bool = True,
    ) -> bytes:
        log = self.get_log(log_number)
        serial = (log_number << 48) | index
        inc_proof = log.tree.inclusion_proof(start, end, index)
        proof = MTCProof.build(
            start=start,
            end=end,
            inclusion_proof=inc_proof,
            signatures=cosignatures,
            extensions=extensions,
            enforce_ext_order=enforce_ext_order,
        )
        return template.encode_x509_certificate(serial, proof.encode())


class LocalPushWitness:
    """Push-based consistency-only witness (models C2SP tlog-witness)."""

    def __init__(
        self,
        cosigner_key: CosignerKey,
        ca_public_keys: dict[bytes, bytes],
        hash_fn: HashFn = sha256_hash,
        *,
        fix_empty_n0_bug: bool = False,
    ) -> None:
        self.key = cosigner_key
        self.ca_public_keys = ca_public_keys  # ca_id_bytes -> ed25519 pubkey
        self.hash_fn = hash_fn
        self.fix_empty_n0_bug = fix_empty_n0_bug
        # State per log_id_bytes: (tree_size, root_hash)
        self.state: dict[bytes, tuple[int, bytes]] = {}
        self.signed_checkpoints: list[tuple[TrustAnchorID, int, bytes, int, Cosignature]] = []

    def _verify_ca_sig(
        self,
        ca_id: TrustAnchorID,
        log_id: TrustAnchorID,
        size: int,
        root_hash: bytes,
        timestamp: int,
        ca_sig: Cosignature,
    ) -> bool:
        pub = self.ca_public_keys.get(ca_id.to_bytes())
        if pub is None or ca_sig.cosigner_id != ca_id.to_bytes():
            return False
        msg = CosignedSubtree(
            cosigner_id=ca_id,
            timestamp=timestamp,
            log_id=log_id,
            start=0,
            end=size,
            subtree_hash=root_hash,
        ).encode()
        return ed25519_verify(pub, msg, ca_sig.signature)

    def push_checkpoint(
        self,
        ca_id: TrustAnchorID,
        log_number: int,
        new_size: int,
        new_root: bytes,
        consistency_proof: Sequence[bytes],
        ca_sig: Cosignature,
        ca_timestamp: int,
        witness_timestamp: int,
    ) -> tuple[bool, str, Cosignature | None]:
        """Accept a pushed checkpoint if CA-signed & consistent with prior state."""
        log_id = ca_id.log_id(log_number)
        if not self._verify_ca_sig(
            ca_id, log_id, new_size, new_root, ca_timestamp, ca_sig
        ):
            return False, "invalid CA checkpoint signature", None

        prev_size, prev_root = self.state.get(
            log_id.to_bytes(), (0, self.hash_fn(b""))
        )
        if new_size < prev_size:
            return False, f"rollback rejected ({new_size} < {prev_size})", None

        ok = verify_consistency_proof(
            new_size,
            0,
            prev_size,
            consistency_proof,
            prev_root,
            new_root,
            hash_fn=self.hash_fn,
            fix_empty_n0_bug=self.fix_empty_n0_bug,
        )
        if not ok:
            return (
                False,
                f"consistency proof failed from size {prev_size} to {new_size}",
                None,
            )

        self.state[log_id.to_bytes()] = (new_size, new_root)
        wsig = self.key.sign_subtree(
            log_id, 0, new_size, new_root, timestamp=witness_timestamp
        )
        self.signed_checkpoints.append((log_id, new_size, new_root, witness_timestamp, wsig))
        return True, "accepted", wsig

    def cosign_subtree(
        self,
        ca_id: TrustAnchorID,
        log_number: int,
        start: int,
        end: int,
        subtree_hash: bytes,
        subtree_consistency_proof: Sequence[bytes],
    ) -> tuple[bool, str, Cosignature | None]:
        """Cosign a subtree [start, end) with timestamp=0 if consistent with state."""
        log_id = ca_id.log_id(log_number)
        cur = self.state.get(log_id.to_bytes())
        if cur is None:
            return False, "unknown log", None
        cur_size, cur_root = cur
        ok = verify_consistency_proof(
            cur_size,
            start,
            end,
            subtree_consistency_proof,
            subtree_hash,
            cur_root,
            hash_fn=self.hash_fn,
            fix_empty_n0_bug=self.fix_empty_n0_bug,
        )
        if not ok:
            return False, "subtree consistency proof failed", None
        sig = self.key.sign_subtree(log_id, start, end, subtree_hash, timestamp=0)
        return True, "cosigned", sig


class LocalPullMirror:
    """Pull-based Mirror cosigner (models C2SP tlog-mirror).

    Only fetches entries directly from configured canonical CA log endpoints,
    verifies every entry's Merkle hash & Section 5.2.1 formatting locally, and
    never trusts pushed checkpoints or unconfigured log numbers.
    """

    def __init__(
        self,
        cosigner_key: CosignerKey,
        canonical_sources: dict[tuple[bytes, int], LocalIssuanceLog],
        hash_fn: HashFn = sha256_hash,
    ) -> None:
        self.key = cosigner_key
        self.canonical_sources = canonical_sources  # (ca_id_bytes, log_num) -> log
        self.hash_fn = hash_fn
        self.mirrored_trees: dict[tuple[bytes, int], MerkleTree] = {}

    def sync_and_cosign_subtree(
        self,
        ca_id: TrustAnchorID,
        log_number: int,
        start: int,
        end: int,
        claimed_subtree_hash: bytes,
    ) -> tuple[bool, str, Cosignature | None]:
        src = self.canonical_sources.get((ca_id.to_bytes(), log_number))
        if src is None:
            return (
                False,
                f"log {log_number} not in mirror's configured canonical sources",
                None,
            )
        mt = self.mirrored_trees.setdefault(
            (ca_id.to_bytes(), log_number), MerkleTree(hash_fn=self.hash_fn)
        )
        # Pull only entries actually published by canonical CA log
        while mt.size < src.size:
            entry = src.get_entry(mt.size)
            if entry is None:
                return False, f"canonical log missing entry {mt.size}", None
            try:
                MTCLogEntry.decode(entry, strict_size=True, strict_ext_order=True)
            except ValueError as e:
                return False, f"invalid entry {mt.size}: {e}", None
            mt.append(entry)

        if end > mt.size or not is_valid_subtree(start, end):
            return (
                False,
                f"requested subtree [{start}, {end}) exceeds mirrored canonical size {mt.size}",
                None,
            )
        actual_hash = mt.subtree_hash(start, end)
        if actual_hash != claimed_subtree_hash:
            return False, "subtree hash mismatch against mirrored canonical log", None
        sig = self.key.sign_subtree(
            ca_id.log_id(log_number), start, end, actual_hash, timestamp=0
        )
        return True, "mirrored & cosigned", sig


@dataclass
class MonitorObservation:
    log_number: int
    index: int
    dns_names: list[str]
    entry_size: int


class LocalMonitor:
    """Strict Section 5.2.1 / 64 KiB-framed log monitor."""

    def __init__(self, hash_fn: HashFn = sha256_hash) -> None:
        self.hash_fn = hash_fn
        self.observations: list[MonitorObservation] = []
        self.rejected_entries: list[tuple[int, int, str]] = []
        self.skipped_pruned: list[tuple[int, int]] = []

    def scan_log(
        self,
        log: LocalIssuanceLog,
        *,
        min_serial: int | None = None,
        max_index: int | None = None,
    ) -> None:
        start_idx = 0
        if min_serial is not None:
            min_log = min_serial >> 48
            if log.log_number < min_log:
                return
            if log.log_number == min_log:
                start_idx = min_serial & UINT48_MAX
        end_idx = log.size if max_index is None else min(log.size, max_index)
        for idx in range(start_idx, end_idx):
            raw = log.get_entry(idx)
            if raw is None:
                self.skipped_pruned.append((log.log_number, idx))
                continue
            try:
                entry = MTCLogEntry.decode(raw, strict_size=True, strict_ext_order=True)
            except ValueError as e:
                self.rejected_entries.append((log.log_number, idx, str(e)))
                continue
            if entry.entry_type == ENTRY_TYPE_TBS_CERT:
                # Extract SANs from DER TBSCertificateLogEntry body
                from der_x509 import _extract_san_dns_names, read_der_tlv_slice

                pos = 0
                # version, issuer, validity, subject, spkiAlg, spkiHash
                for _ in range(6):
                    _, _, _, pos = read_der_tlv_slice(entry.body, pos)
                dns_names = _extract_san_dns_names(entry.body[pos:])
                self.observations.append(
                    MonitorObservation(log.log_number, idx, dns_names, len(raw))
                )


@dataclass
class VerificationResult:
    ok: bool
    reason: str
    mode: str  # "landmark" | "standalone" | "rejected"
    serial: int = 0
    log_number: int = 0
    index: int = 0
    matched_cosigners: list[str] = field(default_factory=list)
    dns_names: list[str] = field(default_factory=list)


class LocalRelyingParty:
    """Section 7 Relying Party supporting standalone and landmark-relative MTCs."""

    def __init__(
        self,
        ca_id: TrustAnchorID,
        ca_public_key: bytes,
        cosigners: dict[bytes, tuple[TrustAnchorID, bytes]],
        quorum_threshold: int = 1,
        hash_fn: HashFn = sha256_hash,
        min_serial: int = 1 << 48,
        max_serial: int = (2 << 48) - 1,
        max_active_landmarks: int = 169,
    ) -> None:
        self.ca_id = ca_id
        self.ca_public_key = ca_public_key
        self.cosigners = dict(cosigners)  # id_bytes -> (TrustAnchorID, pubkey)
        self.quorum_threshold = quorum_threshold
        self.hash_fn = hash_fn
        self.hash_size = len(hash_fn(b""))
        self.min_serial = min_serial
        self.max_serial = max_serial
        self.extra_revoked_ranges: list[tuple[int, int]] = []
        self.trusted_subtrees: dict[tuple[int, int, int], bytes] = {}
        self.max_active_landmarks = max_active_landmarks
        self.accepted_landmarks: list[tuple[int, int, list[TrustedSubtree]]] = []
        self.latest_landmark_per_log: dict[int, int] = {}

    def install_trusted_subtrees_from_update_service(
        self, subtrees: Sequence[TrustedSubtree], landmark_num: int | None = None
    ) -> None:
        """Section 7.4 para 7: RP trusts update service to pre-verify subtrees."""
        for st in subtrees:
            self.trusted_subtrees[st.key()] = st.subtree_hash
            if landmark_num is not None:
                prev = self.latest_landmark_per_log.get(st.log_number, 0)
                if landmark_num > prev:
                    self.latest_landmark_per_log[st.log_number] = landmark_num

    def ingest_unsigned_landmark_feed(
        self,
        log_number: int,
        ref_size: int,
        ref_root: bytes,
        ref_cosignatures: Sequence[Cosignature],
        ref_timestamp: int,
        candidate_landmarks: Sequence[
            tuple[int, int, Sequence[tuple[TrustedSubtree, Sequence[bytes]]]]
        ],
    ) -> tuple[int, int]:
        """Section 7.4: validate landmarks against cosigned ref checkpoint & cap at max_active_landmarks.

        `candidate_landmarks` is a sequence of `(landmark_num, tree_size, [(subtree, consistency_proof), ...])`
        ordered oldest to newest. Returns `(accepted_count, discarded_count)`.
        """
        log_id = self.ca_id.log_id(log_number)
        # Verify CA + witness quorum on reference checkpoint
        ca_ok = False
        valid_witnesses: set[bytes] = set()
        for cs in ref_cosignatures:
            if cs.cosigner_id == self.ca_id.to_bytes():
                msg = CosignedSubtree(
                    self.ca_id, ref_timestamp, log_id, 0, ref_size, ref_root
                ).encode()
                if ed25519_verify(self.ca_public_key, msg, cs.signature):
                    ca_ok = True
            elif cs.cosigner_id in self.cosigners:
                cid, pub = self.cosigners[cs.cosigner_id]
                msg = CosignedSubtree(
                    cid, ref_timestamp, log_id, 0, ref_size, ref_root
                ).encode()
                if ed25519_verify(pub, msg, cs.signature):
                    valid_witnesses.add(cs.cosigner_id)
        if not ca_ok or len(valid_witnesses) < self.quorum_threshold:
            return 0, len(candidate_landmarks)

        # Validate every candidate landmark's subtrees via Section 4.4.3 consistency proofs
        valid_lms: list[tuple[int, int, list[TrustedSubtree]]] = []
        for lm_num, lm_size, subtrees_with_proofs in candidate_landmarks:
            if lm_size > ref_size:
                break
            all_ok = True
            subtrees_out: list[TrustedSubtree] = []
            for st, cproof in subtrees_with_proofs:
                if not verify_consistency_proof(
                    ref_size,
                    st.start,
                    st.end,
                    cproof,
                    st.subtree_hash,
                    ref_root,
                    hash_fn=self.hash_fn,
                ):
                    all_ok = False
                    break
                subtrees_out.append(st)
            if not all_ok:
                break
            valid_lms.append((lm_num, lm_size, subtrees_out))

        # Section 7.4: "If the CA exceeds this bound, the relying party SHOULD
        # similarly discard the newest active landmarks to meet its limit."
        accepted = valid_lms[: self.max_active_landmarks]
        discarded = len(candidate_landmarks) - len(accepted)
        self.accepted_landmarks = accepted
        self.trusted_subtrees.clear()
        for lm_num, _, sts in accepted:
            for st in sts:
                self.trusted_subtrees[st.key()] = st.subtree_hash
            self.latest_landmark_per_log[log_number] = lm_num
        return len(accepted), discarded

    def tls_trust_anchors_extension(self, log_number: int = 1, stale: bool = False) -> str:
        """Section 8.2.1 TLS trust_anchors advertisement."""
        if stale or log_number not in self.latest_landmark_per_log:
            return self.ca_id.to_dotted()
        return self.ca_id.landmark_group_id(
            log_number, self.latest_landmark_per_log[log_number]
        ).to_dotted()

    def _is_serial_revoked(self, serial: int) -> bool:
        if serial < self.min_serial or serial > self.max_serial:
            return True
        for lo, hi in self.extra_revoked_ranges:
            if lo <= serial < hi:
                return True
        return False

    def verify_certificate(
        self,
        cert_der: bytes,
        *,
        now: int,
        single_pass: bool = True,
        strict_section_521: bool = False,
    ) -> VerificationResult:
        """Section 7.2 certificate verification + RFC 5280 validity check."""
        try:
            cert = parse_x509_certificate(cert_der)
        except Exception as e:
            return VerificationResult(False, f"DER parse failed: {e}", "rejected")

        # Validity window check (RFC 5280)
        if not (cert.not_before <= now <= cert.not_after):
            return VerificationResult(False, "certificate expired or not yet valid", "rejected")

        # Step 1: check id-alg-mtcProof with omitted parameters
        expected_alg = der_alg_id(OID_MTC_PROOF)
        if cert.tbs_sig_alg_tlv != expected_alg or cert.cert_sig_alg_tlv != expected_alg:
            return VerificationResult(False, "signature algorithm is not id-alg-mtcProof", "rejected")

        if cert.issuer_ca_id_bytes != self.ca_id.to_bytes():
            return VerificationResult(False, "issuer CA ID mismatch", "rejected")

        # Step 2: decode signatureValue as MTCProof
        if cert.signature_unused_bits != 0:
            return VerificationResult(False, "signatureValue not multiple of 8 bits", "rejected")
        try:
            proof = MTCProof.decode(
                cert.signature_value,
                hash_size=self.hash_size,
                strict_ext_order=strict_section_521,
            )
        except ValueError as e:
            return VerificationResult(False, f"MTCProof decode failed: {e}", "rejected")

        # Step 3-5: serial checks
        serial = cert.serial_number
        if serial < 0 or serial > UINT64_MAX:
            return VerificationResult(False, "serial out of uint64 range", "rejected")
        if self._is_serial_revoked(serial):
            return VerificationResult(
                False,
                f"serial 0x{serial:016x} revoked (min=0x{self.min_serial:016x}, max=0x{self.max_serial:016x})",
                "rejected",
                serial=serial,
            )
        index = serial & UINT48_MAX
        log_number = serial >> 48
        if log_number == 0:
            return VerificationResult(False, "log_number is zero", "rejected", serial=serial)

        # Step 6: log_id
        log_id = self.ca_id.log_id(log_number)

        # Step 7-9: entry_hash
        if strict_section_521:
            raw_entry = reconstruct_mtc_log_entry_bytes(
                cert, proof.extensions_raw, self.hash_fn
            )
            if len(raw_entry) > MAX_LOG_ENTRY_BYTES:
                return VerificationResult(
                    False,
                    f"Section 5.2.1 violation: entry size {len(raw_entry)} > {MAX_LOG_ENTRY_BYTES}",
                    "rejected",
                    serial=serial,
                    log_number=log_number,
                    index=index,
                )
            entry_hash = hash_leaf(raw_entry, self.hash_fn)
        elif single_pass:
            entry_hash = compute_entry_hash_single_pass(
                cert, proof.extensions_raw, self.hash_fn
            )
        else:
            raw_entry = reconstruct_mtc_log_entry_bytes(
                cert, proof.extensions_raw, self.hash_fn
            )
            entry_hash = hash_leaf(raw_entry, self.hash_fn)

        # Step 10: evaluate subtree inclusion proof
        expected_subtree_hash = evaluate_inclusion_proof(
            index, entry_hash, proof.start, proof.end, proof.inclusion_proof, self.hash_fn
        )
        if expected_subtree_hash is None:
            return VerificationResult(
                False,
                "inclusion proof evaluation failed",
                "rejected",
                serial=serial,
                log_number=log_number,
                index=index,
            )

        # Step 11: check trusted subtrees (landmark-relative fast path)
        st_key = (log_number, proof.start, proof.end)
        if st_key in self.trusted_subtrees:
            if self.trusted_subtrees[st_key] == expected_subtree_hash:
                return VerificationResult(
                    True,
                    "accepted via trusted subtree (landmark-relative)",
                    "landmark",
                    serial=serial,
                    log_number=log_number,
                    index=index,
                    dns_names=cert.dns_names,
                )
            return VerificationResult(
                False,
                "trusted subtree hash mismatch",
                "rejected",
                serial=serial,
                log_number=log_number,
                index=index,
            )

        # Step 12: verify cosignatures (standalone path, timestamp MUST be 0)
        ca_verified = False
        valid_cosigners: list[str] = []
        for cs in proof.signatures:
            if cs.cosigner_id == self.ca_id.to_bytes():
                msg = CosignedSubtree(
                    self.ca_id, 0, log_id, proof.start, proof.end, expected_subtree_hash
                ).encode()
                if ed25519_verify(self.ca_public_key, msg, cs.signature):
                    ca_verified = True
                    valid_cosigners.append(f"CA({self.ca_id})")
            elif cs.cosigner_id in self.cosigners:
                cid, pub = self.cosigners[cs.cosigner_id]
                msg = CosignedSubtree(
                    cid, 0, log_id, proof.start, proof.end, expected_subtree_hash
                ).encode()
                if ed25519_verify(pub, msg, cs.signature):
                    valid_cosigners.append(f"Cosigner({cid})")
            # Section 7.2 Step 12: Unrecognized cosigners MUST be ignored.

        witness_count = sum(1 for c in valid_cosigners if c.startswith("Cosigner("))
        if ca_verified and witness_count >= self.quorum_threshold:
            return VerificationResult(
                True,
                f"accepted via standalone cosignatures ({len(valid_cosigners)} valid)",
                "standalone",
                serial=serial,
                log_number=log_number,
                index=index,
                matched_cosigners=valid_cosigners,
                dns_names=cert.dns_names,
            )
        return VerificationResult(
            False,
            f"cosigner policy unsatisfied (ca_ok={ca_verified}, witnesses={witness_count}/{self.quorum_threshold})",
            "rejected",
            serial=serial,
            log_number=log_number,
            index=index,
            matched_cosigners=valid_cosigners,
        )
