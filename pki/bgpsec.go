package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net/netip"

	"bgpsim/lib"
)

// SignBGPsecSegment creates one BGPSec signature using the enrolled AS's
// owner-held certificate and private key.
func SignBGPsecSegment(cert *Cert, prefix string, existing []lib.SecurePathSegment, signerASN, receiverASN int) (lib.SecurePathSegment, error) {
	if cert == nil || cert.Key == nil || cert.X509 == nil {
		return lib.SecurePathSegment{}, fmt.Errorf("bgpsec: signer certificate and private key are required")
	}
	if cert.ASN != signerASN {
		return lib.SecurePathSegment{}, fmt.Errorf("bgpsec: certificate for AS%d cannot sign as AS%d", cert.ASN, signerASN)
	}
	if signerASN <= 0 || receiverASN <= 0 ||
		uint64(signerASN) > uint64(^uint32(0)) || uint64(receiverASN) > uint64(^uint32(0)) {
		return lib.SecurePathSegment{}, fmt.Errorf("bgpsec: signer and receiver ASNs must be valid 32-bit ASNs")
	}
	if _, err := netip.ParsePrefix(prefix); err != nil {
		return lib.SecurePathSegment{}, fmt.Errorf("bgpsec: invalid prefix %q: %w", prefix, err)
	}
	pub, ok := cert.X509.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.X == nil || pub.Y == nil || cert.Key.X == nil || cert.Key.Y == nil ||
		pub.X.Cmp(cert.Key.X) != 0 || pub.Y.Cmp(cert.Key.Y) != 0 {
		return lib.SecurePathSegment{}, fmt.Errorf("bgpsec: private key does not match signer certificate")
	}

	digest := securePathDigest(prefix, existing, signerASN, receiverASN)
	signature, err := ecdsa.SignASN1(rand.Reader, cert.Key, digest)
	if err != nil {
		return lib.SecurePathSegment{}, fmt.Errorf("bgpsec: sign path segment: %w", err)
	}
	return lib.SecurePathSegment{
		SignerASN: signerASN, ReceiverASN: receiverASN, Signature: signature,
	}, nil
}

// VerifyBGPsecPath validates every signature present in the secure path. An
// empty path is accepted to support partial deployment.
func (s *Store) VerifyBGPsecPath(prefix string, path []int, securePath []lib.SecurePathSegment, receiverASN int) error {
	if len(securePath) == 0 {
		return nil
	}
	if s == nil || s.CA == nil {
		return fmt.Errorf("bgpsec: trust store is not initialized")
	}
	if _, err := netip.ParsePrefix(prefix); err != nil {
		return fmt.Errorf("bgpsec: invalid prefix %q: %w", prefix, err)
	}
	if receiverASN <= 0 || uint64(receiverASN) > uint64(^uint32(0)) {
		return fmt.Errorf("bgpsec: invalid receiving ASN %d", receiverASN)
	}

	pathPositions := make(map[int]int, len(path))
	for i, asn := range path {
		if _, exists := pathPositions[asn]; exists {
			return fmt.Errorf("bgpsec: duplicate AS%d in AS_PATH", asn)
		}
		pathPositions[asn] = i
	}

	for i, segment := range securePath {
		if segment.SignerASN <= 0 || segment.ReceiverASN <= 0 {
			return fmt.Errorf("bgpsec: secure-path segment %d has an invalid ASN", i)
		}
		signerPosition, ok := pathPositions[segment.SignerASN]
		if !ok {
			return fmt.Errorf("bgpsec: signing AS%d is missing from AS_PATH", segment.SignerASN)
		}
		if i > 0 {
			previousSignerPosition := pathPositions[securePath[i-1].SignerASN]
			if signerPosition >= previousSignerPosition {
				return fmt.Errorf("bgpsec: signing AS order does not match AS_PATH")
			}
			previousReceiver := securePath[i-1].ReceiverASN
			if previousReceiver != receiverASN {
				receiverPosition, exists := pathPositions[previousReceiver]
				if !exists || signerPosition > receiverPosition {
					return fmt.Errorf("bgpsec: secure path is inconsistent with AS_PATH")
				}
			}
		}

		if segment.ReceiverASN == receiverASN {
			if i != len(securePath)-1 {
				return fmt.Errorf("bgpsec: receiving AS appears before the end of the secure path")
			}
		} else {
			receiverPosition, exists := pathPositions[segment.ReceiverASN]
			if !exists || receiverPosition >= signerPosition {
				return fmt.Errorf("bgpsec: intended receiving AS%d is inconsistent with AS_PATH", segment.ReceiverASN)
			}
		}

		cert, exists := s.certs[segment.SignerASN]
		if !exists || cert == nil || cert.X509 == nil {
			return fmt.Errorf("bgpsec: no trusted certificate for signing AS%d", segment.SignerASN)
		}
		if err := verifyASCertificate(cert.X509, s.CA, segment.SignerASN); err != nil {
			return fmt.Errorf("bgpsec: certificate for AS%d is not trusted: %w", segment.SignerASN, err)
		}
		pub, ok := cert.X509.PublicKey.(*ecdsa.PublicKey)
		if !ok || !ecdsa.VerifyASN1(pub, securePathDigest(prefix, securePath[:i], segment.SignerASN, segment.ReceiverASN), segment.Signature) {
			return fmt.Errorf("bgpsec: signature verification failed for AS%d -> AS%d", segment.SignerASN, segment.ReceiverASN)
		}
	}
	return nil
}

func verifyASCertificate(cert, ca *x509.Certificate, asn int) error {
	if cert.Subject.CommonName != fmt.Sprintf("AS%d", asn) {
		return fmt.Errorf("certificate name does not bind it to AS%d", asn)
	}
	expectedURI := fmt.Sprintf("spiffe://bgp.example/AS%d", asn)
	hasASNURI := false
	for _, uri := range cert.URIs {
		if uri.String() == expectedURI {
			hasASNURI = true
			break
		}
	}
	if !hasASNURI {
		return fmt.Errorf("certificate URI does not bind it to AS%d", asn)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
		return err
	}
	return nil
}

func securePathDigest(prefix string, existing []lib.SecurePathSegment, signerASN, receiverASN int) []byte {
	var payload bytes.Buffer
	writeBytes(&payload, []byte(prefix))
	_ = binary.Write(&payload, binary.BigEndian, uint32(len(existing)))
	for _, segment := range existing {
		_ = binary.Write(&payload, binary.BigEndian, uint32(segment.SignerASN))
		_ = binary.Write(&payload, binary.BigEndian, uint32(segment.ReceiverASN))
		writeBytes(&payload, segment.Signature)
	}
	_ = binary.Write(&payload, binary.BigEndian, uint32(signerASN))
	_ = binary.Write(&payload, binary.BigEndian, uint32(receiverASN))
	digest := sha256.Sum256(payload.Bytes())
	return digest[:]
}

func writeBytes(buf *bytes.Buffer, value []byte) {
	_ = binary.Write(buf, binary.BigEndian, uint32(len(value)))
	_, _ = buf.Write(value)
}
