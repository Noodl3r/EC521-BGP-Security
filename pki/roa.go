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
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(prefix)))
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
	if cert.X509 == nil {
		return nil, fmt.Errorf("pki: certificate has no X.509 certificate")
	}
	if cert.ASN <= 0 || uint64(cert.ASN) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("pki: invalid ASN %d", cert.ASN)
	}
	prefixAddress, err := lib.StringToIPAddress(prefix)
	if err != nil {
		return nil, err
	}
	/* TODO: Checks for IPv6, do we need these, or can we just use IPv4
	maxBits := 128
	if pfx.Addr().Is4() {
		maxBits = 32
	}
	if maxLen < pfx.Bits() || maxLen > maxBits {
		return nil, fmt.Errorf("pki: maxLength /%d is invalid for prefix %s", maxLen, prefixAddress.Representation)
	}
	*/
	pub, ok := cert.X509.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.X == nil || pub.Y == nil || cert.Key.X == nil || cert.Key.Y == nil ||
		pub.X.Cmp(cert.Key.X) != 0 || pub.Y.Cmp(cert.Key.Y) != 0 {
		return nil, fmt.Errorf("pki: private key does not match certificate")
	}
	exp := time.Now().Add(ROALifetime).UTC().Truncate(time.Second)
	d := digest(cert.ASN, prefixAddress.Representation, maxLen, exp)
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
	if ca == nil {
		return fmt.Errorf("nil trust anchor")
	}
	if roa.ASN <= 0 || uint64(roa.ASN) > uint64(^uint32(0)) {
		return fmt.Errorf("invalid ROA ASN %d", roa.ASN)
	}
	pfx, err := normalizePrefix(roa.Prefix.Representation)
	if err != nil {
		return fmt.Errorf("invalid ROA prefix: %w", err)
	}
	if pfx.String() != roa.Prefix.Representation {
		return fmt.Errorf("ROA prefix %q is not canonical; use %q", roa.Prefix, pfx.String())
	}
	maxBits := 128
	if pfx.Addr().Is4() {
		maxBits = 32
	}
	if roa.MaxLen < pfx.Bits() || roa.MaxLen > maxBits {
		return fmt.Errorf("ROA maxLength /%d is invalid for prefix %s", roa.MaxLen, roa.Prefix)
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
	expectedURI := fmt.Sprintf("spiffe://bgp.example/AS%d", roa.ASN)
	hasASNURI := false
	for _, uri := range cert.URIs {
		if uri.String() == expectedURI {
			hasASNURI = true
			break
		}
	}
	if !hasASNURI {
		return fmt.Errorf("certificate URI does not bind it to AS%d", roa.ASN)
	}

	// 3. Expiry.
	if roa.Expires.IsZero() || !time.Now().Before(roa.Expires) {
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
