package wgdemo

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	_ "crypto/sha1"
	"crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/cryptobyte"
)

func addTrustAnchorID(b *cryptobyte.Builder, id TrustAnchorID) {
	b.AddUint8LengthPrefixed(func(child *cryptobyte.Builder) {
		child.AddBytes(id)
	})
}

func tlogOrigin(id TrustAnchorID) string {
	return fmt.Sprintf("oid/1.3.6.1.4.1.%s", id)
}

// cosignedMessage is copied verbatim from ietf-plants-wg/merkle-tree-certs/demo/cosign.go.
func cosignedMessage(version DraftVersion, cosignerID, logID TrustAnchorID, timestamp, start, end uint64, hash *HashValue) ([]byte, error) {
	if timestamp != 0 && start != 0 {
		return nil, fmt.Errorf("only a checkpoint cosignature, with start zero, has a timestamp")
	}
	b := cryptobyte.NewBuilder(nil)
	if version >= VersionPlants04 {
		b.AddBytes([]byte("subtree/v1\n\x00"))
		b.AddUint8LengthPrefixed(func(cosignerName *cryptobyte.Builder) {
			cosignerName.AddBytes([]byte(tlogOrigin(cosignerID)))
		})
		b.AddUint64(timestamp)
		b.AddUint8LengthPrefixed(func(logOrigin *cryptobyte.Builder) {
			logOrigin.AddBytes([]byte(tlogOrigin(logID)))
		})
	} else {
		if timestamp != 0 {
			return nil, fmt.Errorf("timestamped cosignatures require plants-04 or later")
		}
		b.AddBytes([]byte("mtc-subtree/v1\n\x00"))
		addTrustAnchorID(b, cosignerID)
		addTrustAnchorID(b, logID)
	}
	if !IsValidSubtree(start, end) {
		return nil, fmt.Errorf("invalid subtree")
	}
	b.AddUint64(start)
	b.AddUint64(end)
	b.AddBytes((*hash)[:])
	return b.Bytes()
}

func ecdsaParamsFromAlg(alg SignatureAlgorithm) (elliptic.Curve, crypto.Hash) {
	switch alg {
	case SignatureAlgorithmP256WithSHA256:
		return elliptic.P256(), crypto.SHA256
	case SignatureAlgorithmP384WithSHA384:
		return elliptic.P384(), crypto.SHA384
	case SignatureAlgorithmP256WithSHA1:
		return elliptic.P256(), crypto.SHA1
	}
	panic("unknown signature algorithm")
}

type Cosigner struct {
	Version            DraftVersion
	ID                 TrustAnchorID
	KeyID              [4]byte
	SignatureAlgorithm SignatureAlgorithm
	Signer             crypto.Signer
	SignerOpts         crypto.SignerOpts
}

func NewCosignerFromConfig(version DraftVersion, config *CosignerConfig) (*Cosigner, error) {
	priv, err := x509.ParsePKCS8PrivateKey(config.PrivateKey)
	if err != nil {
		return nil, err
	}

	var signer crypto.Signer
	var opts crypto.SignerOpts
	switch config.SignatureAlgorithm {
	case SignatureAlgorithmP256WithSHA256, SignatureAlgorithmP384WithSHA384, SignatureAlgorithmP256WithSHA1:
		curve, hash := ecdsaParamsFromAlg(config.SignatureAlgorithm)
		ec, ok := priv.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("not an EC key")
		}
		if ec.Curve != curve {
			return nil, fmt.Errorf("not a %s key", curve.Params().Name)
		}
		signer = ec
		opts = hash
	case SignatureAlgorithmEd25519:
		ed, ok := priv.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("not an Ed25519 key")
		}
		signer = ed
		opts = crypto.Hash(0)
	default:
		return nil, fmt.Errorf("unexpected signature algorithm %s", config.SignatureAlgorithm)
	}

	h := sha256.New()
	io.WriteString(h, tlogOrigin(config.CosignerID))
	io.WriteString(h, "\n\xffmtc-checkpoint/v1")
	keyID := *(*[4]byte)(h.Sum(nil)[:4])

	return &Cosigner{
		Version:            version,
		ID:                 config.CosignerID,
		KeyID:              keyID,
		SignatureAlgorithm: config.SignatureAlgorithm,
		Signer:             signer,
		SignerOpts:         opts,
	}, nil
}

func (c *Cosigner) Sign(logID TrustAnchorID, start, end uint64, hash *HashValue) ([]byte, error) {
	return c.sign(logID, 0, start, end, hash)
}

func (c *Cosigner) SignCheckpoint(logID TrustAnchorID, size, timestamp uint64, hash *HashValue) ([]byte, error) {
	if c.Version < VersionPlants04 {
		return c.sign(logID, 0, 0, size, hash)
	}
	sig, err := c.sign(logID, timestamp, 0, size, hash)
	if err != nil {
		return nil, err
	}
	return append(binary.BigEndian.AppendUint64(nil, timestamp), sig...), nil
}

func (c *Cosigner) sign(logID TrustAnchorID, timestamp, start, end uint64, hash *HashValue) ([]byte, error) {
	inp, err := cosignedMessage(c.Version, c.ID, logID, timestamp, start, end, hash)
	if err != nil {
		return nil, err
	}
	switch c.SignatureAlgorithm {
	case SignatureAlgorithmEd25519:
		return c.Signer.Sign(rand.Reader, inp, crypto.Hash(0))
	case SignatureAlgorithmP256WithSHA256, SignatureAlgorithmP384WithSHA384, SignatureAlgorithmP256WithSHA1:
		_, hf := ecdsaParamsFromAlg(c.SignatureAlgorithm)
		h := hf.New()
		h.Write(inp)
		return c.Signer.Sign(rand.Reader, h.Sum(nil), hf)
	default:
		return nil, fmt.Errorf("unsupported algorithm: %s", c.SignatureAlgorithm)
	}
}

type CosignerPublic struct {
	Version            DraftVersion
	ID                 TrustAnchorID
	SignatureAlgorithm SignatureAlgorithm
	PublicKey          crypto.PublicKey
}

func NewCosignerPublic(vers DraftVersion, id TrustAnchorID, sigAlg SignatureAlgorithm, pubkey crypto.PublicKey) (*CosignerPublic, error) {
	switch sigAlg {
	case SignatureAlgorithmEd25519:
		if _, ok := pubkey.(ed25519.PublicKey); !ok {
			return nil, errors.New("not an Ed25519 key")
		}
	case SignatureAlgorithmP256WithSHA256, SignatureAlgorithmP384WithSHA384, SignatureAlgorithmP256WithSHA1:
		curve, _ := ecdsaParamsFromAlg(sigAlg)
		ec, ok := pubkey.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("not an EC key")
		}
		if ec.Curve != curve {
			return nil, fmt.Errorf("not a %s key", curve.Params().Name)
		}
	default:
		return nil, fmt.Errorf("unsupported signature algorithm: %s", sigAlg)
	}
	return &CosignerPublic{Version: vers, ID: id, SignatureAlgorithm: sigAlg, PublicKey: pubkey}, nil
}

func (c *CosignerPublic) Verify(logID TrustAnchorID, start, end uint64, hash *HashValue, sig []byte) error {
	inp, err := cosignedMessage(c.Version, c.ID, logID, 0, start, end, hash)
	if err != nil {
		return err
	}
	switch c.SignatureAlgorithm {
	case SignatureAlgorithmEd25519:
		if !ed25519.Verify(c.PublicKey.(ed25519.PublicKey), inp, sig) {
			return errors.New("invalid Ed25519 signature")
		}
		return nil
	case SignatureAlgorithmP256WithSHA256, SignatureAlgorithmP384WithSHA384, SignatureAlgorithmP256WithSHA1:
		_, hash := ecdsaParamsFromAlg(c.SignatureAlgorithm)
		h := hash.New()
		h.Write(inp)
		if !ecdsa.VerifyASN1(c.PublicKey.(*ecdsa.PublicKey), h.Sum(nil), sig) {
			return errors.New("invalid ECDSA signature")
		}
		return nil
	default:
		panic(fmt.Sprintf("unexpected signature algorithm: %s", c.SignatureAlgorithm))
	}
}
