package wgdemo

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// certRawSignatureAlgorithm extracts the outer Certificate.signatureAlgorithm TLV
// (equivalent to Go 1.27's x509.Certificate.RawSignatureAlgorithm).
func certRawSignatureAlgorithm(cert *x509.Certificate) []byte {
	str := cryptobyte.String(cert.Raw)
	var seq, skip, sigAlg cryptobyte.String
	if !str.ReadASN1(&seq, cbasn1.SEQUENCE) ||
		!seq.ReadASN1(&skip, cbasn1.SEQUENCE) || // tbsCertificate
		!seq.ReadASN1Element(&sigAlg, cbasn1.SEQUENCE) {
		return nil
	}
	return sigAlg
}

// ParseMTCCertGo126 parses a draft-09 (VersionPlants07) DER X.509 certificate whose
// issuer/subject RDN uses ASN.1 RELATIVE-OID (tag 13, supported by Go 1.27 x509).
// It populates the exact raw DER slices and Extensions/IsCA fields consumed by
// wgdemo.Policy.AddCA and wgdemo.VerifyMTCProof.
func ParseMTCCertGo126(der []byte) (*x509.Certificate, error) {
	str := cryptobyte.String(der)
	var certSeq, tbsElem, tbs, skip cryptobyte.String
	if !str.ReadASN1(&certSeq, cbasn1.SEQUENCE) || !str.Empty() ||
		!certSeq.ReadASN1Element(&tbsElem, cbasn1.SEQUENCE) {
		return nil, errors.New("malformed X.509 certificate")
	}
	tbsCopy := tbsElem
	if !tbsCopy.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		return nil, errors.New("malformed TBSCertificate")
	}
	tbs.SkipOptionalASN1(cbasn1.Tag(0).Constructed().ContextSpecific()) // version
	var issuerElem, subjectElem, spkiElem cryptobyte.String
	if !tbs.ReadASN1Element(&skip, cbasn1.INTEGER) || // serialNumber
		!tbs.ReadASN1Element(&skip, cbasn1.SEQUENCE) || // signature
		!tbs.ReadASN1Element(&issuerElem, cbasn1.SEQUENCE) || // issuer
		!tbs.ReadASN1Element(&skip, cbasn1.SEQUENCE) || // validity
		!tbs.ReadASN1Element(&subjectElem, cbasn1.SEQUENCE) || // subject
		!tbs.ReadASN1Element(&spkiElem, cbasn1.SEQUENCE) { // SPKI
		return nil, errors.New("malformed TBSCertificate fields")
	}
	tbs.SkipOptionalASN1(cbasn1.Tag(1).ContextSpecific())
	tbs.SkipOptionalASN1(cbasn1.Tag(2).ContextSpecific())

	out := &x509.Certificate{
		Raw:                     der,
		RawTBSCertificate:       tbsElem,
		RawIssuer:               issuerElem,
		RawSubject:              subjectElem,
		RawSubjectPublicKeyInfo: spkiElem,
	}

	var extsWrap, extsSeq cryptobyte.String
	var hasExts bool
	if !tbs.ReadOptionalASN1(&extsWrap, &hasExts, cbasn1.Tag(3).Constructed().ContextSpecific()) {
		return nil, errors.New("malformed extensions wrapper")
	}
	if hasExts {
		if !extsWrap.ReadASN1(&extsSeq, cbasn1.SEQUENCE) || !extsWrap.Empty() {
			return nil, errors.New("malformed extensions sequence")
		}
		for !extsSeq.Empty() {
			var extSeq, val cryptobyte.String
			var oid asn1.ObjectIdentifier
			var critical bool
			if !extsSeq.ReadASN1(&extSeq, cbasn1.SEQUENCE) ||
				!extSeq.ReadASN1ObjectIdentifier(&oid) {
				return nil, errors.New("malformed extension")
			}
			extSeq.ReadOptionalASN1Boolean(&critical, cbasn1.BOOLEAN, false)
			if !extSeq.ReadASN1(&val, cbasn1.OCTET_STRING) || !extSeq.Empty() {
				return nil, errors.New("malformed extension value")
			}
			out.Extensions = append(out.Extensions, pkix.Extension{
				Id:       oid,
				Critical: critical,
				Value:    val,
			})
			if oid.Equal(oidBasicConstraints) {
				var bcSeq cryptobyte.String
				var isCA bool
				if val.ReadASN1(&bcSeq, cbasn1.SEQUENCE) && bcSeq.PeekASN1Tag(cbasn1.BOOLEAN) && bcSeq.ReadASN1Boolean(&isCA) {
					out.IsCA = isCA
				}
			}
		}
	}
	return out, nil
}

// CosignedMessage exports cosignedMessage for testing without modifying upstream files.
func CosignedMessage(version DraftVersion, cosignerID, logID TrustAnchorID, timestamp, start, end uint64, hash *HashValue) ([]byte, error) {
	return cosignedMessage(version, cosignerID, logID, timestamp, start, end, hash)
}

// ParseMTCProof exports parseMTCProof for testing without modifying upstream verify_proof.go.
func ParseMTCProof(version DraftVersion, cert *x509.Certificate) (numSigs int, err error) {
	p, err := parseMTCProof(version, cert)
	if err != nil {
		return 0, err
	}
	return len(p.signatures), nil
}
