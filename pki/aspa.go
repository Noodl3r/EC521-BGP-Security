/*
 * pki/aspa.go
 * ASPA creation and cryptographic verification.
 *
 * CreateASPA  — an AS signs "ASN|ProviderASN|Expires" with its
 *              private key (ECDSA over SHA-256).
 * VerifyASPA  — a relying party checks:
 *              1. the embedded certificate chains to the trust anchor
 *              2. the certificate actually belongs to the claimed ASN
 *              3. the ASPA has not expired
 *              4. the ECDSA signature matches the certificate key
 *
 * Check (2) is what stops ASPA replay: a hijacker cannot copy the
 * victim's ASPA and present it as its own authorization.
 */
package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"time"
)

// ASPALifetime is how long a freshly created ASPA remains valid.
const ASPALifetime = 12 * time.Hour

// digest computes the canonical signed payload of a ROA:
//
//	SHA-256( ASN(be32) | Prefix | MaxLen(byte) | Expires(unix be64) )
func digestASPA(asn int, providerASN int, expires time.Time) []byte {
	var buf bytes.Buffer
	intString := fmt.Sprint(providerASN)
	_ = binary.Write(&buf, binary.BigEndian, uint32(asn))
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(intString)))
	buf.WriteString(intString)
	_ = binary.Write(&buf, binary.BigEndian, expires.Unix())
	sum := sha256.Sum256(buf.Bytes())
	return sum[:]
}

// CreateASPA signs a Autonomous System Provider Authorization with the AS's private
// key.  cert must be the key-holding copy issued to this AS.
func CreateASPA(cert *Cert, providerASN int) (*ASPA, error) {
	if cert == nil || cert.Key == nil {
		return nil, fmt.Errorf("pki: certificate has no private key")
	}
	if cert.X509 == nil {
		return nil, fmt.Errorf("pki: certificate has no X.509 certificate")
	}
	if cert.ASN <= 0 || uint64(cert.ASN) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("pki: invalid ASN %d", cert.ASN)
	}
	pub, ok := cert.X509.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.X == nil || pub.Y == nil || cert.Key.X == nil || cert.Key.Y == nil ||
		pub.X.Cmp(cert.Key.X) != 0 || pub.Y.Cmp(cert.Key.Y) != 0 {
		return nil, fmt.Errorf("pki: private key does not match certificate")
	}
	exp := time.Now().Add(ASPALifetime).UTC().Truncate(time.Second)
	d := digestASPA(cert.ASN, providerASN, exp)
	sig, err := ecdsa.SignASN1(rand.Reader, cert.Key, d)
	if err != nil {
		return nil, err
	}
	return &ASPA{
		ASN:     cert.ASN,
		ProviderASN:  providerASN,
		Sig:     sig,
		CertPem: cert.Pem,
		Expires: exp,
	}, nil
}

// VerifyASPA cryptographically verifies a ASPA against trust anchor ca.
// Returns nil on success; a descriptive error otherwise.
func VerifyASPA(aspa *ASPA, ca *x509.Certificate) error {
	if aspa == nil {
		return fmt.Errorf("nil ASPA")
	}
	if ca == nil {
		return fmt.Errorf("nil trust anchor")
	}
	if aspa.ASN <= 0 || uint64(aspa.ASN) > uint64(^uint32(0)) {
		return fmt.Errorf("invalid ASPA ASN %d", aspa.ASN)
	}
	cert, err := DecodeCertPEM(aspa.CertPem)
	if err != nil {
		return fmt.Errorf("ASPA certificate undecodable: %w", err)
	}

	// 1. Chain-of-trust: certificate must verify against the CA root.
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
		return fmt.Errorf("certificate not issued by trust anchor: %w", err)
	}

	// 2. ASN binding: the certificate must name the ASPA's claimed ASN.
	if cert.Subject.CommonName != fmt.Sprintf("AS%d", aspa.ASN) {
		return fmt.Errorf("certificate ASN (%s) does not match ASPA ASN (AS%d)",
			cert.Subject.CommonName, aspa.ASN)
	}
	expectedURI := fmt.Sprintf("spiffe://bgp.example/AS%d", aspa.ASN)
	hasASNURI := false
	for _, uri := range cert.URIs {
		if uri.String() == expectedURI {
			hasASNURI = true
			break
		}
	}
	if !hasASNURI {
		return fmt.Errorf("certificate URI does not bind it to AS%d", aspa.ASN)
	}

	// 3. Expiry.
	if aspa.Expires.IsZero() || !time.Now().Before(aspa.Expires) {
		return fmt.Errorf("ASPA expired at %s", aspa.Expires.Format(time.RFC3339))
	}

	// 4. Signature over the canonical digest.
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("certificate public key is not ECDSA")
	}
	if !ecdsa.VerifyASN1(pub, digestASPA(aspa.ASN, aspa.ProviderASN, aspa.Expires), aspa.Sig) {
		return fmt.Errorf("ASPA signature verification failed")
	}
	return nil
}
