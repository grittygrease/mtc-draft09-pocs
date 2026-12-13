"""Real RFC 5280 DER X.509 and MTC ASN.1 encoder/decoder (stdlib only).

Constructs genuine DER-encoded X.509 v3 Certificates, TBSCertificates,
TBSCertificateLogEntries, Ed25519 SubjectPublicKeyInfos, and Trust Anchor ID
Distinguished Names per draft-ietf-plants-merkle-tree-certs-09 and
draft-ietf-tls-trust-anchor-ids-08.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from typing import Callable

# ASN.1 DER tags
TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8_STRING = 0x0C
TAG_RELATIVE_OID = 0x0D
TAG_UTCTIME = 0x17
TAG_GENERALIZED_TIME = 0x18
TAG_SEQUENCE = 0x30
TAG_SET = 0x31

# Standard & draft-09 OIDs
OID_COMMON_NAME = (2, 5, 4, 3)
OID_KEY_USAGE = (2, 5, 29, 15)
OID_SUBJECT_ALT_NAME = (2, 5, 29, 17)
OID_BASIC_CONSTRAINTS = (2, 5, 29, 19)
OID_EXT_KEY_USAGE = (2, 5, 29, 37)
OID_EKU_SERVER_AUTH = (1, 3, 6, 1, 5, 5, 7, 3, 1)

OID_ED25519 = (1, 3, 101, 112)
OID_MTC_PROOF = (1, 3, 6, 1, 5, 5, 7, 6, 67)
OID_MTC_CA_SHA256 = (1, 3, 6, 1, 5, 5, 7, 1, 38)
OID_RDNA_TRUST_ANCHOR_ID = (1, 3, 6, 1, 5, 5, 7, 25, 3)
OID_ALG_UNSIGNED = (1, 3, 6, 1, 5, 5, 7, 6, 36)
OID_RDNA_UNSIGNED = (1, 3, 6, 1, 5, 5, 7, 25, 1)


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def der_seq(*items: bytes) -> bytes:
    return der_tlv(TAG_SEQUENCE, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return der_tlv(TAG_SET, b"".join(items))


def der_int(val: int) -> bytes:
    if val == 0:
        return der_tlv(TAG_INTEGER, b"\x00")
    if val > 0:
        nbytes = (val.bit_length() + 7) // 8
        raw = val.to_bytes(nbytes, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return der_tlv(TAG_INTEGER, raw)
    # Negative integer (two's complement)
    nbytes = ((~val).bit_length() + 8) // 8
    raw = val.to_bytes(nbytes, "big", signed=True)
    return der_tlv(TAG_INTEGER, raw)


def der_bool(val: bool) -> bytes:
    return der_tlv(TAG_BOOLEAN, b"\xff" if val else b"\x00")


def der_bit_string(data: bytes, unused_bits: int = 0) -> bytes:
    return der_tlv(TAG_BIT_STRING, bytes([unused_bits]) + data)


def der_octet_string(data: bytes) -> bytes:
    return der_tlv(TAG_OCTET_STRING, data)


def _encode_base128(n: int) -> bytes:
    if n < 0:
        raise ValueError("OID arc must be non-negative")
    if n == 0:
        return b"\x00"
    chunks = []
    while n > 0:
        chunks.append(n & 0x7F)
        n >>= 7
    chunks.reverse()
    out = bytearray()
    for i, c in enumerate(chunks):
        out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return bytes(out)


def encode_relative_oid_bytes(arcs: tuple[int, ...] | list[int]) -> bytes:
    """Encode a TrustAnchorID / RELATIVE-OID as DER content bytes."""
    if not arcs:
        raise ValueError("TrustAnchorID must have at least one arc")
    return b"".join(_encode_base128(a) for a in arcs)


def decode_relative_oid_bytes(raw: bytes) -> tuple[int, ...]:
    """Decode DER RELATIVE-OID content bytes to integer arcs."""
    if not raw:
        raise ValueError("Empty TrustAnchorID")
    arcs: list[int] = []
    i = 0
    while i < len(raw):
        if raw[i] == 0x80:
            raise ValueError("Non-canonical base-128 leading 0x80")
        val = 0
        while True:
            if i >= len(raw):
                raise ValueError("Truncated base-128 integer")
            b = raw[i]
            i += 1
            val = (val << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
        arcs.append(val)
    return tuple(arcs)


def der_oid(arcs: tuple[int, ...]) -> bytes:
    if len(arcs) < 2:
        raise ValueError("OID requires >= 2 arcs")
    first = _encode_base128(40 * arcs[0] + arcs[1])
    rest = b"".join(_encode_base128(a) for a in arcs[2:])
    return der_tlv(TAG_OID, first + rest)


def der_time(unix_ts: int) -> bytes:
    dt = datetime.datetime.fromtimestamp(unix_ts, tz=datetime.timezone.utc)
    if 1950 <= dt.year <= 2049:
        return der_tlv(TAG_UTCTIME, dt.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return der_tlv(TAG_GENERALIZED_TIME, dt.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def der_explicit(tag_num: int, inner: bytes) -> bytes:
    return der_tlv(0xA0 | tag_num, inner)


def der_alg_id(oid: tuple[int, ...]) -> bytes:
    """AlgorithmIdentifier with omitted parameters (Ed25519, id-alg-mtcProof, etc.)."""
    return der_seq(der_oid(oid))


def der_ed25519_spki(public_key_32: bytes) -> bytes:
    if len(public_key_32) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return der_seq(der_alg_id(OID_ED25519), der_bit_string(public_key_32))


def der_tai_name(tai_bytes: bytes) -> bytes:
    """PKIX Name for a TrustAnchorID (draft-ietf-tls-trust-anchor-ids Section 4.1)."""
    return der_seq(
        der_set(
            der_seq(
                der_oid(OID_RDNA_TRUST_ANCHOR_ID),
                der_tlv(TAG_RELATIVE_OID, tai_bytes),
            )
        )
    )


def der_cn_name(common_name: str | None = None) -> bytes:
    if not common_name:
        return der_seq()
    return der_seq(
        der_set(
            der_seq(
                der_oid(OID_COMMON_NAME),
                der_tlv(TAG_UTF8_STRING, common_name.encode("utf-8")),
            )
        )
    )


def der_san_extension(dns_names: list[str], critical: bool = True) -> bytes:
    gen_names = b"".join(
        der_tlv(0x82, name.encode("ascii")) for name in dns_names
    )
    parts = [der_oid(OID_SUBJECT_ALT_NAME)]
    if critical:
        parts.append(der_bool(True))
    parts.append(der_octet_string(der_seq(gen_names)))
    return der_seq(*parts)


def der_eku_extension(ekus: list[tuple[int, ...]], critical: bool = False) -> bytes:
    parts = [der_oid(OID_EXT_KEY_USAGE)]
    if critical:
        parts.append(der_bool(True))
    parts.append(der_octet_string(der_seq(*(der_oid(e) for e in ekus))))
    return der_seq(*parts)


def der_key_usage_extension(digital_signature: bool = True, key_cert_sign: bool = False) -> bytes:
    # RFC 5280 KeyUsage BIT STRING: bit 0 = digitalSignature (0x80), bit 5 = keyCertSign (0x04)
    byte0 = 0
    if digital_signature:
        byte0 |= 0x80
    if key_cert_sign:
        byte0 |= 0x04
    # Compute unused trailing zero bits
    unused = 0
    v = byte0
    if v == 0:
        ku_bits = der_bit_string(b"", 0)
    else:
        while (v & 1) == 0:
            unused += 1
            v >>= 1
        ku_bits = der_bit_string(bytes([byte0]), unused)
    return der_seq(der_oid(OID_KEY_USAGE), der_bool(True), der_octet_string(ku_bits))


def der_basic_constraints_extension(is_ca: bool) -> bytes:
    body = der_seq(der_bool(True)) if is_ca else der_seq()
    return der_seq(
        der_oid(OID_BASIC_CONSTRAINTS),
        der_bool(True),
        der_octet_string(body),
    )


def der_mtc_ca_extension(
    sig_alg_oid: tuple[int, ...], min_serial: int, max_serial: int
) -> bytes:
    """Section 5.5 id-pe-mtcCertificationAuthority-SHA256 critical extension."""
    val = der_seq(der_alg_id(sig_alg_oid), der_int(min_serial), der_int(max_serial))
    return der_seq(der_oid(OID_MTC_CA_SHA256), der_bool(True), der_octet_string(val))


def build_unsigned_mtc_ca_cert(
    ca_id_bytes: bytes,
    ca_public_key_32: bytes,
    not_before: int,
    not_after: int,
    min_serial: int,
    max_serial: int,
) -> bytes:
    """Build an unsigned X.509 CA certificate per Section 5.5 & RFC 9925."""
    unsigned_issuer = der_seq(
        der_set(der_seq(der_oid(OID_RDNA_UNSIGNED), der_tlv(TAG_UTF8_STRING, b"")))
    )
    exts = der_explicit(
        3,
        der_seq(
            der_key_usage_extension(digital_signature=False, key_cert_sign=True),
            der_basic_constraints_extension(is_ca=True),
            der_mtc_ca_extension(OID_ED25519, min_serial, max_serial),
        ),
    )
    tbs = der_seq(
        der_explicit(0, der_int(2)),  # v3
        der_int(1),
        der_alg_id(OID_ALG_UNSIGNED),
        unsigned_issuer,
        der_seq(der_time(not_before), der_time(not_after)),
        der_tai_name(ca_id_bytes),
        der_ed25519_spki(ca_public_key_32),
        exts,
    )
    return der_seq(tbs, der_alg_id(OID_ALG_UNSIGNED), der_bit_string(b""))


# --- Strict DER reader for parsing X.509 Certificates & single-pass hashing ---


def read_der_tlv(buf: memoryview | bytes, pos: int = 0) -> tuple[int, bytes, int, int]:
    """Read one DER TLV at `pos`.

    Returns `(tag, value_bytes, next_pos, total_tlv_end)` where raw TLV bytes
    are `buf[pos:next_pos]`.
    """
    mv = memoryview(buf)
    n = len(mv)
    if pos >= n:
        raise ValueError("Unexpected EOF in DER")
    tag = mv[pos]
    if (tag & 0x1F) == 0x1F:
        raise ValueError("High-tag-number form not supported")
    pos += 1
    if pos >= n:
        raise ValueError("Truncated DER length")
    first = mv[pos]
    pos += 1
    if first < 0x80:
        length = first
    else:
        num_octets = first & 0x7F
        if num_octets == 0 or pos + num_octets > n:
            raise ValueError("Invalid/indefinite DER length")
        length = int.from_bytes(mv[pos : pos + num_octets], "big")
        if length < 0x80 or mv[pos] == 0:
            raise ValueError("Non-canonical DER length")
        pos += num_octets
    end = pos + length
    if end > n:
        raise ValueError("Truncated DER value")
    return tag, bytes(mv[pos:end]), end, end


def read_der_tlv_slice(buf: bytes, pos: int) -> tuple[int, bytes, bytes, int]:
    """Return `(tag, full_tlv_bytes, content_bytes, next_pos)`."""
    tag, content, nxt, _ = read_der_tlv(buf, pos)
    return tag, buf[pos:nxt], content, nxt


def decode_der_int(content: bytes) -> int:
    if not content:
        raise ValueError("Empty INTEGER")
    return int.from_bytes(content, "big", signed=True)


def decode_der_time(tag: int, content: bytes) -> int:
    s = content.decode("ascii")
    if tag == TAG_UTCTIME:
        yy = int(s[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        dt = datetime.datetime(
            year, int(s[2:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]),
            tzinfo=datetime.timezone.utc,
        )
        return int(dt.timestamp())
    if tag == TAG_GENERALIZED_TIME:
        dt = datetime.datetime(
            int(s[0:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]), int(s[12:14]),
            tzinfo=datetime.timezone.utc,
        )
        return int(dt.timestamp())
    raise ValueError(f"Invalid time tag 0x{tag:02x}")


@dataclass
class LeafCertTemplate:
    """High-level inputs to create a DER X.509 MTC leaf certificate & log entry."""

    ca_id_bytes: bytes
    subject_public_key_32: bytes
    dns_names: list[str]
    not_before: int
    not_after: int
    common_name: str | None = None
    extra_extensions: list[bytes] = field(default_factory=list)

    def _der_version(self) -> bytes:
        return der_explicit(0, der_int(2))

    def _der_issuer(self) -> bytes:
        return der_tai_name(self.ca_id_bytes)

    def _der_validity(self) -> bytes:
        return der_seq(der_time(self.not_before), der_time(self.not_after))

    def _der_subject(self) -> bytes:
        return der_cn_name(self.common_name)

    def _der_spki(self) -> bytes:
        return der_ed25519_spki(self.subject_public_key_32)

    def _der_spki_alg(self) -> bytes:
        return der_alg_id(OID_ED25519)

    def _der_extensions(self) -> bytes:
        ext_list = [
            der_key_usage_extension(digital_signature=True, key_cert_sign=False),
            der_eku_extension([OID_EKU_SERVER_AUTH], critical=False),
            der_san_extension(self.dns_names, critical=not bool(self.common_name)),
            *self.extra_extensions,
        ]
        return der_explicit(3, der_seq(*ext_list))

    def encode_tbs_log_entry_contents(
        self, hash_fn: Callable[[bytes], bytes]
    ) -> bytes:
        """Return `tbs_cert_entry_data` (DER contents of TBSCertificateLogEntry)."""
        spki_hash = hash_fn(self._der_spki())
        return b"".join(
            [
                self._der_version(),
                self._der_issuer(),
                self._der_validity(),
                self._der_subject(),
                self._der_spki_alg(),
                der_octet_string(spki_hash),
                self._der_extensions(),
            ]
        )

    def encode_tbs_certificate(self, serial_number: int) -> bytes:
        """Return DER-encoded X.509 TBSCertificate with id-alg-mtcProof."""
        return der_seq(
            self._der_version(),
            der_int(serial_number),
            der_alg_id(OID_MTC_PROOF),
            self._der_issuer(),
            self._der_validity(),
            self._der_subject(),
            self._der_spki(),
            self._der_extensions(),
        )

    def encode_x509_certificate(self, serial_number: int, mtc_proof_bytes: bytes) -> bytes:
        """Return full DER-encoded X.509 Certificate carrying `MTCProof`."""
        tbs = self.encode_tbs_certificate(serial_number)
        return der_seq(tbs, der_alg_id(OID_MTC_PROOF), der_bit_string(mtc_proof_bytes))


@dataclass
class ParsedX509Certificate:
    """Parsed DER X.509 Certificate preserving exact field slices for Section 7.2."""

    raw_cert: bytes
    raw_tbs: bytes
    tbs_version_tlv: bytes
    serial_number: int
    tbs_sig_alg_tlv: bytes
    issuer_tlv: bytes
    issuer_ca_id_bytes: bytes
    validity_tlv: bytes
    not_before: int
    not_after: int
    subject_tlv: bytes
    spki_tlv: bytes
    spki_alg_tlv: bytes
    tbs_tail_after_spki: bytes
    cert_sig_alg_tlv: bytes
    signature_unused_bits: int
    signature_value: bytes
    dns_names: list[str]


def _extract_ca_id_from_name(name_content: bytes) -> bytes:
    tag, _, rdn_content, nxt = read_der_tlv_slice(name_content, 0)
    if tag != TAG_SET or nxt != len(name_content):
        raise ValueError("Issuer Name is not a single-RDN TrustAnchorID")
    tag, _, atv_content, nxt = read_der_tlv_slice(rdn_content, 0)
    if tag != TAG_SEQUENCE or nxt != len(rdn_content):
        raise ValueError("Invalid RDN AttributeTypeAndValue")
    tag, oid_tlv, _, pos = read_der_tlv_slice(atv_content, 0)
    if oid_tlv != der_oid(OID_RDNA_TRUST_ANCHOR_ID):
        raise ValueError("Issuer OID is not id-rdna-trustAnchorID")
    tag, _, val_content, nxt = read_der_tlv_slice(atv_content, pos)
    if tag != TAG_RELATIVE_OID or nxt != len(atv_content):
        raise ValueError("Issuer value is not RELATIVE-OID")
    return val_content


def _extract_san_dns_names(tail: bytes) -> list[str]:
    names: list[str] = []
    pos = 0
    while pos < len(tail):
        tag, _, content, pos = read_der_tlv_slice(tail, pos)
        if tag == 0xA3:  # [3] EXPLICIT Extensions
            seq_tag, _, exts_body, _ = read_der_tlv_slice(content, 0)
            if seq_tag != TAG_SEQUENCE:
                continue
            ep = 0
            while ep < len(exts_body):
                _, _, ext_body, ep = read_der_tlv_slice(exts_body, ep)
                _, oid_tlv, _, p2 = read_der_tlv_slice(ext_body, 0)
                if oid_tlv == der_oid(OID_SUBJECT_ALT_NAME):
                    t2, _, c2, p2 = read_der_tlv_slice(ext_body, p2)
                    if t2 == TAG_BOOLEAN:
                        t2, _, c2, p2 = read_der_tlv_slice(ext_body, p2)
                    if t2 == TAG_OCTET_STRING:
                        _, _, san_body, _ = read_der_tlv_slice(c2, 0)
                        sp = 0
                        while sp < len(san_body):
                            gt, _, gc, sp = read_der_tlv_slice(san_body, sp)
                            if gt == 0x82:  # dNSName
                                names.append(gc.decode("ascii", errors="replace"))
    return names


def parse_x509_certificate(der_bytes: bytes) -> ParsedX509Certificate:
    """Strictly parse a DER X.509 Certificate for Section 7.2 verification."""
    tag, _, cert_body, nxt = read_der_tlv_slice(der_bytes, 0)
    if tag != TAG_SEQUENCE or nxt != len(der_bytes):
        raise ValueError("Certificate is not a single DER SEQUENCE")

    pos = 0
    t_tbs, raw_tbs, tbs_body, pos = read_der_tlv_slice(cert_body, pos)
    if t_tbs != TAG_SEQUENCE:
        raise ValueError("TBSCertificate is not a SEQUENCE")
    _, cert_sig_alg_tlv, _, pos = read_der_tlv_slice(cert_body, pos)
    t_sig, _, sig_content, pos = read_der_tlv_slice(cert_body, pos)
    if t_sig != TAG_BIT_STRING or pos != len(cert_body) or len(sig_content) < 1:
        raise ValueError("Invalid signatureValue BIT STRING")
    unused_bits = sig_content[0]
    signature_value = sig_content[1:]

    # Parse TBSCertificate fields
    tp = 0
    if tbs_body[tp] == 0xA0:
        _, ver_tlv, _, tp = read_der_tlv_slice(tbs_body, tp)
    else:
        ver_tlv = b""
    t_ser, _, ser_content, tp = read_der_tlv_slice(tbs_body, tp)
    if t_ser != TAG_INTEGER:
        raise ValueError("serialNumber is not INTEGER")
    serial_number = decode_der_int(ser_content)

    _, tbs_sig_alg_tlv, _, tp = read_der_tlv_slice(tbs_body, tp)
    t_iss, issuer_tlv, issuer_content, tp = read_der_tlv_slice(tbs_body, tp)
    if t_iss != TAG_SEQUENCE:
        raise ValueError("issuer is not SEQUENCE")
    issuer_ca_id_bytes = _extract_ca_id_from_name(issuer_content)

    t_val, validity_tlv, validity_content, tp = read_der_tlv_slice(tbs_body, tp)
    if t_val != TAG_SEQUENCE:
        raise ValueError("validity is not SEQUENCE")
    t_nb, _, nb_c, vp = read_der_tlv_slice(validity_content, 0)
    t_na, _, na_c, vp = read_der_tlv_slice(validity_content, vp)
    if vp != len(validity_content):
        raise ValueError("Trailing bytes in Validity")
    not_before = decode_der_time(t_nb, nb_c)
    not_after = decode_der_time(t_na, na_c)

    _, subject_tlv, _, tp = read_der_tlv_slice(tbs_body, tp)
    t_spki, spki_tlv, spki_content, tp = read_der_tlv_slice(tbs_body, tp)
    if t_spki != TAG_SEQUENCE:
        raise ValueError("subjectPublicKeyInfo is not SEQUENCE")
    _, spki_alg_tlv, _, _ = read_der_tlv_slice(spki_content, 0)

    tbs_tail = tbs_body[tp:]
    dns_names = _extract_san_dns_names(tbs_tail)

    return ParsedX509Certificate(
        raw_cert=der_bytes,
        raw_tbs=raw_tbs,
        tbs_version_tlv=ver_tlv,
        serial_number=serial_number,
        tbs_sig_alg_tlv=tbs_sig_alg_tlv,
        issuer_tlv=issuer_tlv,
        issuer_ca_id_bytes=issuer_ca_id_bytes,
        validity_tlv=validity_tlv,
        not_before=not_before,
        not_after=not_after,
        subject_tlv=subject_tlv,
        spki_tlv=spki_tlv,
        spki_alg_tlv=spki_alg_tlv,
        tbs_tail_after_spki=tbs_tail,
        cert_sig_alg_tlv=cert_sig_alg_tlv,
        signature_unused_bits=unused_bits,
        signature_value=signature_value,
        dns_names=dns_names,
    )
