// PoC for WGLC Issue #3: Underspecified Cosignature.signature wire encodings
// and FIPS 204 ctx in draft-ietf-plants-merkle-tree-certs-09 (Sec 5.3.1, 5.3.3, 6.2).
//
// Zero external dependencies; uses Go 1.27 standard library cryptography only.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
)

type sigProfile uint8

const (
	profileMLDSA44 sigProfile = iota + 1
	profileECDSAP256
	profileEd25519
)

type cosignature struct {
	cosignerID []byte
	signature  []byte
}

type mtcProof struct {
	extensions     []byte
	start          uint64
	end            uint64
	inclusionProof []byte
	signatures     []cosignature
}

// buildCosignedSubtree builds the Section 5.3.1 CosignedSubtree signed message.
func buildCosignedSubtree(cosignerName string, timestamp uint64, logOrigin string, start, end uint64, subtreeHash [32]byte) ([]byte, error) {
	if len(cosignerName) == 0 || len(cosignerName) > 255 {
		return nil, fmt.Errorf("invalid cosigner_name length %d", len(cosignerName))
	}
	if len(logOrigin) == 0 || len(logOrigin) > 255 {
		return nil, fmt.Errorf("invalid log_origin length %d", len(logOrigin))
	}
	if timestamp != 0 && start != 0 {
		return nil, errors.New("non-zero timestamp requires start == 0")
	}

	var buf bytes.Buffer
	buf.WriteString("subtree/v1\n\x00")
	buf.WriteByte(byte(len(cosignerName)))
	buf.WriteString(cosignerName)
	_ = binary.Write(&buf, binary.BigEndian, timestamp)
	buf.WriteByte(byte(len(logOrigin)))
	buf.WriteString(logOrigin)
	_ = binary.Write(&buf, binary.BigEndian, start)
	_ = binary.Write(&buf, binary.BigEndian, end)
	buf.Write(subtreeHash[:])
	return buf.Bytes(), nil
}

func appendUint48(dst []byte, v uint64) []byte {
	return append(dst,
		byte(v>>40), byte(v>>32), byte(v>>24),
		byte(v>>16), byte(v>>8), byte(v),
	)
}

func readUint48(b []byte) uint64 {
	return uint64(b[0])<<40 | uint64(b[1])<<32 | uint64(b[2])<<24 |
		uint64(b[3])<<16 | uint64(b[4])<<8 | uint64(b[5])
}

// marshalMTCProof encodes the Section 6.2 MTCProof wire format.
func marshalMTCProof(p mtcProof) ([]byte, error) {
	if len(p.extensions) > 0xffff || len(p.inclusionProof) > 0xffff {
		return nil, errors.New("extensions or inclusion_proof exceeds uint16")
	}
	var sigsBuf bytes.Buffer
	for _, cs := range p.signatures {
		if len(cs.cosignerID) == 0 || len(cs.cosignerID) > 255 {
			return nil, fmt.Errorf("invalid cosigner_id length %d", len(cs.cosignerID))
		}
		if len(cs.signature) > 0xffff {
			return nil, fmt.Errorf("signature exceeds uint16: %d", len(cs.signature))
		}
		sigsBuf.WriteByte(byte(len(cs.cosignerID)))
		sigsBuf.Write(cs.cosignerID)
		_ = binary.Write(&sigsBuf, binary.BigEndian, uint16(len(cs.signature)))
		sigsBuf.Write(cs.signature)
	}
	if sigsBuf.Len() > 0xffffff {
		return nil, errors.New("signatures vector exceeds uint24")
	}

	var out []byte
	out = binary.BigEndian.AppendUint16(out, uint16(len(p.extensions)))
	out = append(out, p.extensions...)
	out = appendUint48(out, p.start)
	out = appendUint48(out, p.end)
	out = binary.BigEndian.AppendUint16(out, uint16(len(p.inclusionProof)))
	out = append(out, p.inclusionProof...)
	sigLen := sigsBuf.Len()
	out = append(out, byte(sigLen>>16), byte(sigLen>>8), byte(sigLen))
	out = append(out, sigsBuf.Bytes()...)
	return out, nil
}

// unmarshalMTCProofDraft09 parses Section 6.2 MTCProof literally, where
// Cosignature.signature is `opaque signature<0..2^16-1>`.
func unmarshalMTCProofDraft09(raw []byte) (mtcProof, error) {
	var p mtcProof
	if len(raw) < 2+6+6+2+3 {
		return p, errors.New("truncated MTCProof")
	}
	pos := 0
	extLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if pos+extLen+12+2+3 > len(raw) {
		return p, errors.New("truncated extensions")
	}
	p.extensions = bytes.Clone(raw[pos : pos+extLen])
	pos += extLen

	p.start = readUint48(raw[pos : pos+6])
	p.end = readUint48(raw[pos+6 : pos+12])
	pos += 12

	incLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if pos+incLen+3 > len(raw) {
		return p, errors.New("truncated inclusion_proof")
	}
	p.inclusionProof = bytes.Clone(raw[pos : pos+incLen])
	pos += incLen

	sigsLen := int(raw[pos])<<16 | int(raw[pos+1])<<8 | int(raw[pos+2])
	pos += 3
	if pos+sigsLen != len(raw) {
		return p, errors.New("truncated or trailing signatures vector")
	}
	for pos < len(raw) {
		if pos+1 > len(raw) {
			return p, errors.New("truncated cosigner_id length")
		}
		cidLen := int(raw[pos])
		pos++
		if cidLen == 0 || pos+cidLen+2 > len(raw) {
			return p, errors.New("invalid cosigner_id")
		}
		cid := bytes.Clone(raw[pos : pos+cidLen])
		pos += cidLen
		sigLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		pos += 2
		if pos+sigLen > len(raw) {
			return p, errors.New("truncated signature")
		}
		sig := bytes.Clone(raw[pos : pos+sigLen])
		pos += sigLen
		p.signatures = append(p.signatures, cosignature{cosignerID: cid, signature: sig})
	}
	return p, nil
}

// verifyProfiledCosignature enforces the normative Section 5.3.3 profiles:
//   - Non-empty signature (rejects 0-byte signatures for recognized cosigner profiles)
//   - ML-DSA-44: pure FIPS 204 with empty ctx="", raw 2,420-byte signature
//   - ECDSA P-256: SHA-256 + ASN.1 DER Ecdsa-Sig-Value
//   - Ed25519: pure RFC 8032 Ed25519, raw 64-byte signature
func verifyProfiledCosignature(profile sigProfile, pub any, msg, sig []byte) error {
	if len(sig) == 0 {
		return errors.New("empty 0-byte signature rejected by recognized algorithm profile")
	}
	switch profile {
	case profileMLDSA44:
		if len(sig) != 2420 {
			return fmt.Errorf("invalid ML-DSA-44 signature length %d (expected 2420)", len(sig))
		}
		pk := pub.(*mldsa.PublicKey)
		return mldsa.Verify(pk, msg, sig, nil)
	case profileECDSAP256:
		pk := pub.(*ecdsa.PublicKey)
		digest := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(pk, digest[:], sig) {
			return errors.New("invalid ASN.1 DER Ecdsa-Sig-Value signature")
		}
		return nil
	case profileEd25519:
		if len(sig) != ed25519.SignatureSize {
			return fmt.Errorf("invalid Ed25519 signature length %d (expected 64)", len(sig))
		}
		pk := pub.(ed25519.PublicKey)
		if !ed25519.Verify(pk, msg, sig) {
			return errors.New("invalid pure Ed25519 signature")
		}
		return nil
	default:
		return errors.New("unknown signature profile")
	}
}

func main() {
	fmt.Println("=== WGLC Issue #3: Cosignature.signature Wire Encodings & FIPS 204 ctx ===")

	passed, failed := 0, 0
	check := func(name string, cond bool, detail string) {
		if cond {
			passed++
			fmt.Printf("[PASS] %-66s | %s\n", name, detail)
		} else {
			failed++
			fmt.Printf("[FAIL] %-66s | %s\n", name, detail)
		}
	}

	// Deterministic subtree hash representing a 3-entry issuance subtree [0, 3).
	subtreeHash := sha256.Sum256([]byte("mtc-subtree-0-3-hash-fixture"))
	logOrigin := "oid/1.3.6.1.4.1.32473.100.0.1"
	cosignerName := "oid/1.3.6.1.4.1.32473.101"
	cosignerID := []byte{0x81, 0xfd, 0x59, 0x65} // Canonical DER RELATIVE-OID contents octets for 32473.101
	greaseID := []byte{0x81, 0xfd, 0x59, 0x7f}   // Unrecognized / GREASE cosigner_id (32473.127)

	msg, err := buildCosignedSubtree(cosignerName, 0, logOrigin, 0, 3, subtreeHash)
	if err != nil {
		panic(err)
	}

	// -------------------------------------------------------------------------
	// Case 1: FIPS 204 ML-DSA-44 (2,420 B) ctx="" vs named ctx="mtc-subtree/v1"
	// -------------------------------------------------------------------------
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		panic(err)
	}
	mlPub := mlPriv.PublicKey()

	mlSigEmptyCtx, err := mlPriv.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		panic(err)
	}
	mlWire, err := marshalMTCProof(mtcProof{
		start:      0,
		end:        3,
		signatures: []cosignature{{cosignerID: cosignerID, signature: mlSigEmptyCtx}},
	})
	if err != nil {
		panic(err)
	}
	mlParsed, err := unmarshalMTCProofDraft09(mlWire)
	if err != nil {
		panic(err)
	}
	mlSigFromWire := mlParsed.signatures[0].signature

	posML := verifyProfiledCosignature(profileMLDSA44, mlPub, msg, mlSigFromWire) == nil
	negMLNamedCtx := mldsa.Verify(mlPub, msg, mlSigFromWire, &mldsa.Options{Context: "mtc-subtree/v1"}) != nil
	check("1. ML-DSA-44 (2,420 B): ctx=\"\" passes; ctx=\"mtc-subtree/v1\" fails",
		len(mlSigFromWire) == 2420 && posML && negMLNamedCtx,
		fmt.Sprintf("sigLen=%d B, ctx=\"\"=%v, ctx=\"mtc-subtree/v1\"=%v", len(mlSigFromWire), posML, !negMLNamedCtx))

	// -------------------------------------------------------------------------
	// Case 2: ECDSA P-256 ASN.1 DER ECDSA-Sig-Value vs IEEE P1363 r || s (64 B)
	// -------------------------------------------------------------------------
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(msg)

	ecSigDER, err := ecdsa.SignASN1(rand.Reader, ecPriv, digest[:])
	if err != nil {
		panic(err)
	}
	ecR, ecS, err := ecdsa.Sign(rand.Reader, ecPriv, digest[:])
	if err != nil {
		panic(err)
	}
	ecSigP1363 := make([]byte, 64)
	ecR.FillBytes(ecSigP1363[:32])
	ecS.FillBytes(ecSigP1363[32:])

	// Confirm the P1363 signature is mathematically valid over the same digest.
	p1363MathValid := ecdsa.Verify(&ecPriv.PublicKey, digest[:], ecR, ecS)

	ecWireDER, err := marshalMTCProof(mtcProof{
		start:      0,
		end:        3,
		signatures: []cosignature{{cosignerID: cosignerID, signature: ecSigDER}},
	})
	if err != nil {
		panic(err)
	}
	ecWireP1363, err := marshalMTCProof(mtcProof{
		start:      0,
		end:        3,
		signatures: []cosignature{{cosignerID: cosignerID, signature: ecSigP1363}},
	})
	if err != nil {
		panic(err)
	}
	ecParsedDER, err := unmarshalMTCProofDraft09(ecWireDER)
	if err != nil {
		panic(err)
	}
	ecParsedP1363, err := unmarshalMTCProofDraft09(ecWireP1363)
	if err != nil {
		panic(err)
	}

	posECDER := verifyProfiledCosignature(profileECDSAP256, &ecPriv.PublicKey, msg, ecParsedDER.signatures[0].signature) == nil
	negECP1363 := verifyProfiledCosignature(profileECDSAP256, &ecPriv.PublicKey, msg, ecParsedP1363.signatures[0].signature) != nil
	check("2. ECDSA P-256: ASN.1 DER passes; valid IEEE P1363 r||s fails",
		p1363MathValid && posECDER && negECP1363,
		fmt.Sprintf("DER(%d B)=%v | P1363(%d B, mathValid=%v) DER_verify=%v",
			len(ecSigDER), posECDER, len(ecSigP1363), p1363MathValid, !negECP1363))

	// -------------------------------------------------------------------------
	// Case 3: Pure Ed25519 (64 B) vs RFC 8032 Ed25519ph (64 B)
	// -------------------------------------------------------------------------
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	edSigPure := ed25519.Sign(edPriv, msg)

	edDigest512 := sha512.Sum512(msg)
	edSigPH, err := edPriv.Sign(rand.Reader, edDigest512[:], &ed25519.Options{Hash: crypto.SHA512})
	if err != nil {
		panic(err)
	}
	phValidAsPH := ed25519.VerifyWithOptions(edPub, edDigest512[:], edSigPH, &ed25519.Options{Hash: crypto.SHA512}) == nil

	edWirePure, err := marshalMTCProof(mtcProof{
		start:      0,
		end:        3,
		signatures: []cosignature{{cosignerID: cosignerID, signature: edSigPure}},
	})
	if err != nil {
		panic(err)
	}
	edWirePH, err := marshalMTCProof(mtcProof{
		start:      0,
		end:        3,
		signatures: []cosignature{{cosignerID: cosignerID, signature: edSigPH}},
	})
	if err != nil {
		panic(err)
	}
	edParsedPure, err := unmarshalMTCProofDraft09(edWirePure)
	if err != nil {
		panic(err)
	}
	edParsedPH, err := unmarshalMTCProofDraft09(edWirePH)
	if err != nil {
		panic(err)
	}

	posEdPure := verifyProfiledCosignature(profileEd25519, edPub, msg, edParsedPure.signatures[0].signature) == nil
	negEdPH := verifyProfiledCosignature(profileEd25519, edPub, msg, edParsedPH.signatures[0].signature) != nil
	check("3. Ed25519 (64 B): pure Ed25519 passes; valid Ed25519ph fails",
		phValidAsPH && len(edSigPure) == ed25519.SignatureSize && len(edSigPH) == ed25519.SignatureSize && posEdPure && negEdPH,
		fmt.Sprintf("pure(%d B)=%v | Ed25519ph(%d B, phValid=%v) pure_verify=%v",
			len(edSigPure), posEdPure, len(edSigPH), phValidAsPH, !negEdPH))

	// -------------------------------------------------------------------------
	// Case 4: GREASE wire compatibility (<0..2^16-1>) vs recognized profile rejection
	// -------------------------------------------------------------------------
	greaseWire, err := marshalMTCProof(mtcProof{
		start: 0,
		end:   3,
		signatures: []cosignature{
			{cosignerID: cosignerID, signature: edSigPure},
			{cosignerID: greaseID, signature: []byte{}},
		},
	})
	if err != nil {
		panic(err)
	}
	greaseParsed, errGreaseParse := unmarshalMTCProofDraft09(greaseWire)
	greaseWireAccepted := errGreaseParse == nil && len(greaseParsed.signatures) == 2 && len(greaseParsed.signatures[1].signature) == 0
	recognizedEmptyRejected := verifyProfiledCosignature(profileEd25519, edPub, msg, []byte{}) != nil &&
		verifyProfiledCosignature(profileECDSAP256, &ecPriv.PublicKey, msg, []byte{}) != nil &&
		verifyProfiledCosignature(profileMLDSA44, mlPub, msg, []byte{}) != nil
	recognizedValidWithGrease := verifyProfiledCosignature(profileEd25519, edPub, msg, greaseParsed.signatures[0].signature) == nil
	check("4. GREASE framing: <0..2^16-1> preserves 0B GREASE; profiles reject 0B",
		greaseWireAccepted && recognizedValidWithGrease && recognizedEmptyRejected,
		fmt.Sprintf("greaseWireParse=%v (greaseLen=%d, recognizedOK=%v) | profileReject0B=%v",
			greaseWireAccepted, len(greaseParsed.signatures[1].signature), recognizedValidWithGrease, recognizedEmptyRejected))

	fmt.Printf("\nSUMMARY: %d PASSED, %d FAILED.\n", passed, failed)
	if failed > 0 {
		os.Exit(1)
	}
}
