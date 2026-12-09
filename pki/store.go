/*
 * pki/store.go
 * The RPKI trust store: the certificate authority, enrolled AS
 * certificates, and the published ROA repository.
 *
 * Routers consult the store (via validate.go) before accepting BGP
 * UPDATEs — this is the simulated equivalent of a router's RPKI
 * cache fed by the RPKI-to-Router (RTR) protocol (RFC 6810).
 */
package pki

import (
	"crypto/ecdsa"
	"crypto/x509"
	"fmt"
	"sort"
)

// Store is the RPKI trust store for the whole simulation.
type Store struct {
	CA    *x509.Certificate // trust-anchor root certificate
	caKey *ecdsa.PrivateKey // CA signing key (never leaves the CA)
	certs map[int]*Cert     // enrolled ASN -> private-key-holding cert
	roas  []*ROA            // published, verified ROAs
	aspas []*ASPA           // published, verified ASPAs
}

var RPKI *Store         // global RPKI trust store (CA + ROAs)

// NewStore creates a trust store with a freshly generated CA.
func NewStore() (*Store, error) {
	ca, key, err := NewCA()
	if err != nil {
		return nil, err
	}
	return &Store{
		CA:    ca,
		caKey: key,
		certs: make(map[int]*Cert),
	}, nil
}

// Enroll generates a key pair for asn and issues it a certificate
// signed by the trust anchor.  Returns the key-holding Cert, which
// must be handed to the owning AS only.
func (s *Store) Enroll(asn int) (*Cert, error) {
	if s == nil || s.CA == nil {
		return nil, fmt.Errorf("pki: trust store is not initialized")
	}
	if asn <= 0 || uint64(asn) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("pki: invalid ASN %d", asn)
	}
	if s.Enrolled(asn) {
		return nil, fmt.Errorf("pki: AS%d is already enrolled", asn)
	}
	key, err := GenerateKey()
	if err != nil {
		return nil, err
	}
	cert, err := IssueCert(s.CA, s.caKey, asn, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	publicCert := &Cert{
		X509: cert.X509,
		ASN:  cert.ASN,
		Key:  cert.Key, // TODO: this should be nil, it was changed as a workaround for enrolling in ASPA and ROV separately
		Pem:  cert.Pem,
	}
	s.certs[asn] = publicCert
	return cert, nil
}

// Enrolled reports whether asn holds a certificate in this store.
func (s *Store) Enrolled(asn int) bool {
	_, ok := s.certs[asn]
	return ok
}

// Cert returns the key-holding certificate for asn (owner use only).
func (s *Store) Cert(asn int) (*Cert, bool) {
	c, ok := s.certs[asn]
	return c, ok
}

// PublishROA verifies a ROA and, if valid, adds it to the repository.
// Invalid or forged ROAs are rejected with an error.
func (s *Store) PublishROA(roa *ROA) error {
	if s == nil || s.CA == nil {
		return fmt.Errorf("pki: trust store is not initialized")
	}
	if err := VerifyROA(roa, s.CA); err != nil {
		return fmt.Errorf("ROA rejected: %w", err)
	}
	published := cloneROA(roa)
	// Replace an existing ROA for the same ASN+Prefix.
	for i, r := range s.roas {
		if r.ASN == published.ASN && r.Prefix == published.Prefix {
			s.roas[i] = published
			return nil
		}
	}
	s.roas = append(s.roas, published)
	return nil
}

// PublishASPA verifies a ROA and, if valid, adds it to the repository.
// Invalid or forged ROAs are rejected with an error.
func (s *Store) PublishASPA(aspa *ASPA) error {
	if s == nil || s.CA == nil {
		return fmt.Errorf("pki: trust store is not initialized")
	}
	if err := VerifyASPA(aspa, s.CA); err != nil {
		return fmt.Errorf("ROA rejected: %w", err)
	}
	published := cloneASPA(aspa)
	// Replace an existing ASPA for the same ProviderASN.
	for i, a := range s.aspas {
		if a.ASN == published.ASN && a.ProviderASN == published.ProviderASN {
			s.aspas[i] = published
			return nil
		}
	}
	s.aspas = append(s.aspas, published)
	return nil
}

func cloneROA(roa *ROA) *ROA {
	cloned := *roa
	cloned.Sig = append([]byte(nil), roa.Sig...)
	return &cloned
}

func cloneASPA(aspa *ASPA) *ASPA {
	cloned := *aspa
	cloned.Sig = append([]byte(nil), aspa.Sig...)
	return &cloned
}

// ROAs returns all published ROAs, sorted by ASN then prefix.
func (s *Store) ROAs() []*ROA {
	if s == nil {
		return nil
	}
	out := make([]*ROA, len(s.roas))
	for i, roa := range s.roas {
		out[i] = cloneROA(roa)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ASN != out[j].ASN {
			return out[i].ASN < out[j].ASN
		}
		return out[i].Prefix.Representation < out[j].Prefix.Representation
	})
	return out
}

// ASPAs returns all published ROAs, sorted by ASN then prefix.
func (s *Store) ASPAs() []*ASPA {
	if s == nil {
		return nil
	}
	out := make([]*ASPA, len(s.aspas))
	for i, aspa := range s.aspas {
		out[i] = cloneASPA(aspa)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ASN != out[j].ASN {
			return out[i].ASN < out[j].ASN
		}
		return out[i].ProviderASN < out[j].ProviderASN
	})
	return out
}
