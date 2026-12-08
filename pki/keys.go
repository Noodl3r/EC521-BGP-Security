/*
 * pki/keys.go
 * Key generation and X.509 certificate issuance for the RPKI.
 *
 * Trust model: a single trust-anchor CA (the "RPKI root") issues a
 * certificate to every enrolled AS.  The certificate binds the AS
 * Number to the AS's ECDSA public key via the Subject CommonName and
 * a SPIFFE-style URI SAN (spiffe://bgp.example/AS<n>).
 */
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"time"
)

// CertLifetime is how long an issued AS certificate remains valid.
const CertLifetime = 24 * time.Hour

// GenerateKey creates a fresh ECDSA P-256 private key.
func GenerateKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// NewCA generates the trust-anchor key pair and its self-signed root
// certificate.  All relying parties (routers) trust this root.
func NewCA() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	skid := make([]byte, 32)
	if _, err := rand.Read(skid); err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "BGP-SIM RPKI Trust Anchor"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(CertLifetime),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		SubjectKeyId:          skid,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

// IssueCert issues an X.509 certificate binding asn to pub, signed by
// the trust-anchor CA.  The returned Cert carries the private key and
// must be given only to the owning AS.
func IssueCert(ca *x509.Certificate, caKey *ecdsa.PrivateKey,
	asn int, pub *ecdsa.PublicKey, key *ecdsa.PrivateKey) (*Cert, error) {

	if ca == nil || caKey == nil || pub == nil || key == nil ||
		pub.X == nil || pub.Y == nil || key.X == nil || key.Y == nil {
		return nil, fmt.Errorf("pki: CA and valid AS keys are required")
	}
	if asn <= 0 || uint64(asn) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("pki: invalid ASN %d", asn)
	}
	if pub.X.Cmp(key.X) != 0 || pub.Y.Cmp(key.Y) != 0 {
		return nil, fmt.Errorf("pki: AS public and private keys do not match")
	}

	skid := sha256.Sum256(pub.X.Bytes())
	uri, err := url.Parse(fmt.Sprintf("spiffe://bgp.example/AS%d", asn))
	if err != nil {
		return nil, err
	}
	serial := sha256.Sum256([]byte(fmt.Sprintf("AS%d", asn)))
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial[:16]),
		Subject:      pkix.Name{CommonName: fmt.Sprintf("AS%d", asn)},
		URIs:         []*url.URL{uri},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(CertLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		SubjectKeyId: skid[:],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		return nil, err
	}
	xc, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Cert{
		X509: xc,
		ASN:  asn,
		Key:  key,
		Pem:  EncodeCertPEM(der),
	}, nil
}

// ── PEM Helpers ───────────────────────────────────────────────────────────────

// EncodeCertPEM encodes a DER certificate as PEM text.
func EncodeCertPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// DecodeCertPEM decodes the first CERTIFICATE block from PEM text.
func DecodeCertPEM(s string) (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil {
		return nil, fmt.Errorf("pki: no PEM certificate found")
	}
	return x509.ParseCertificate(blk.Bytes)
}
