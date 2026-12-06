/*
 * pki/roa.go
 * ROA creation and cryptographic verification.
 *
 * CreateROA  — an AS signs "ASN|Prefix|MaxLen|Expires" with its
 *              private key (ECDSA over SHA-256).
 * VerifyROA  — a relying party checks:
 *              1. the embedded certificate chains to the trust anchor
 *              2. the certificate actually belongs to the claimed ASN
 *              3. the ROA has not expired
 *              4. the ECDSA signature matches the certificate key
 *
 * Check (2) is what stops ROA replay: a hijacker cannot copy the
 * victim's ROA and present it as its own authorisation.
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
	"bgpsim/lib"
)

// ROALifetime is how long a freshly created ROA remains valid.
const ROALifetime = 12 * time.Hour

// digest computes the canonical signed payload of a ROA:
//
//	SHA-256( ASN(be32) | Prefix | MaxLen(byte) | Expires(unix be64) )
func digest(asn int, prefix string, maxLen int, expires time.Time) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint32(asn))
	buf.WriteString(prefix)
	buf.WriteByte(byte(maxLen))
	_ = binary.Write(&buf, binary.BigEndian, expires.Unix())
	sum := sha256.Sum256(buf.Bytes())
	return sum[:]
}

// CreateROA signs a Route Origin Authorisation with the AS's private
// key.  cert must be the key-holding copy issued to this AS.
func CreateROA(cert *Cert, prefix string, maxLen int) (*ROA, error) {
	if cert == nil || cert.Key == nil {
		return nil, fmt.Errorf("pki: certificate has no private key")
	}
	prefixAddress, err := lib.StringToIPAddress(prefix)
	if err != nil {
		return nil, err
	}
	exp := time.Now().Add(ROALifetime).UTC().Truncate(time.Second)
	d := digest(cert.ASN, prefix, maxLen, exp)
	sig, err := ecdsa.SignASN1(rand.Reader, cert.Key, d)
	if err != nil {
		return nil, err
	}
	return &ROA{
		ASN:     cert.ASN,
		Prefix:  prefixAddress,
		MaxLen:  maxLen,
		Sig:     sig,
		CertPem: cert.Pem,
		Expires: exp,
	}, nil
}

// VerifyROA cryptographically verifies a ROA against trust anchor ca.
// Returns nil on success; a descriptive error otherwise.
func VerifyROA(roa *ROA, ca *x509.Certificate) error {
	if roa == nil {
		return fmt.Errorf("nil ROA")
	}
	cert, err := DecodeCertPEM(roa.CertPem)
	if err != nil {
		return fmt.Errorf("ROA certificate undecodable: %w", err)
	}

	// 1. Chain-of-trust: certificate must verify against the CA root.
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
		return fmt.Errorf("certificate not issued by trust anchor: %w", err)
	}

	// 2. ASN binding: the certificate must name the ROA's claimed ASN.
	if cert.Subject.CommonName != fmt.Sprintf("AS%d", roa.ASN) {
		return fmt.Errorf("certificate ASN (%s) does not match ROA ASN (AS%d)",
			cert.Subject.CommonName, roa.ASN)
	}

	// 3. Expiry.
	if time.Now().After(roa.Expires) {
		return fmt.Errorf("ROA expired at %s", roa.Expires.Format(time.RFC3339))
	}

	// 4. Signature over the canonical digest.
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("certificate public key is not ECDSA")
	}
	if !ecdsa.VerifyASN1(pub, digest(roa.ASN, roa.Prefix.Representation, roa.MaxLen, roa.Expires), roa.Sig) {
		return fmt.Errorf("ROA signature verification failed")
	}
	return nil
}
