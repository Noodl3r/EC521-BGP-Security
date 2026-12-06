package util

import (
	"bgpsim/lib"
	"bgpsim/pki"
	"fmt"
)

// ── PKI / RPKI Bootstrap ──────────────────────────────────────────────────────

// InitializePKI builds the RPKI trust store, enrolls the stub networks
// (enterprises + CDN), and publishes a ROA for each of their prefixes.
//
// The transit ISPs (AS1, AS2) are intentionally left LEGACY (unenrolled)
// to model partial RPKI deployment: their routes still propagate because
// Route Origin Validation treats "no covering ROA" as neutral.
func InitializePKI() {
	store, err := pki.NewStore()
	if err != nil {
		LogAdd(fmt.Sprintf("[PKI] trust store init failed: %v", err), 2)
		return
	}
	pki.RPKI = store
	lib.ROVEnabled = true
	LogAdd("[PKI] RPKI trust anchor (CA) initialised", 0)

	for asn, system := range lib.Network {
		system.ROACache = make(map[string]bool)
		switch asn {
		case 3, 4, 5, 6, 7: // customer/stub ASes enroll; transit ASes stay legacy
			if err := enrollAS(store, system); err != nil {
				LogAdd(fmt.Sprintf("[PKI] enrolment failed for AS%d: %v", asn, err), 2)
			}
		}
	}
}

// enrollAS issues a certificate to a and publishes one ROA per owned
// prefix.  It is used both at boot (InitializePKI) and at runtime
// (EnablePKI, menu option 13).
func enrollAS(store *pki.Store, a *lib.AutonomousSystem) error {
	cert, err := store.Enroll(a.ASN)
	if err != nil {
		return err
	}
	a.PKIEnabled = true
	a.KeyFP = cert.Fingerprint()
	LogAdd(fmt.Sprintf("[PKI] AS%d enrolled — certificate %s issued",
		a.ASN, a.KeyFP), 0)
	for _, pfx := range a.Prefixes {
		maxLen := pfx.PrefixLength
		roa, err := pki.CreateROA(cert, pfx.Representation, maxLen)
		if err != nil {
			LogAdd(fmt.Sprintf("[PKI] ROA signing failed for %s: %v", pfx.Representation, err), 2)
			continue
		}
		if err := store.PublishROA(roa); err != nil {
			LogAdd(fmt.Sprintf("[PKI] ROA publish failed for %s: %v", pfx.Representation, err), 2)
			continue
		}
		LogAdd(fmt.Sprintf("[PKI] ROA published: AS%d -> %s (maxLen /%d)",
			a.ASN, pfx.Representation, maxLen), 0)
	}
	return nil
}

// EnablePKI enrolls a single legacy AS in the RPKI and publishes ROAs
// for its prefixes (menu option 13).  Returns false when the AS cannot
// be enrolled (unknown, offline, or already enrolled).
func EnablePKI(asn int) bool {
	if pki.RPKI == nil {
		return false
	}
	if FindAS(asn) < 0 || lib.Network[asn].PKIEnabled {
		return false
	}
	if err := enrollAS(pki.RPKI, lib.Network[asn]); err != nil {
		LogAdd(fmt.Sprintf("[PKI] enrolment failed for AS%d: %v", asn, err), 2)
		return false
	}
	return true
}

// ROAValidate runs Route Origin Validation (RFC 6811) for an incoming
// UPDATE before it is installed in a RIB.  Returns true if the route
// may be installed.
//
//	Valid    -> accept
//	NotFound -> accept (partial-deployment neutral), logged at INFO
//	Invalid  -> REJECT if the origin AS is PKI-enabled (proven fraud);
//	            otherwise accept but flag the route as ROA-invalid, so the
//	            operator UI can show the attack the RPKI would have caught
//	            had the origin been enrolled.
func ROAValidate(sourceASN, targetASN int, rt *lib.Route) bool {
	if pki.RPKI == nil || !lib.ROVEnabled {
		return true
	}
	v := pki.RPKI.RouteOriginValidation(rt.OriginAS, rt.Prefix.Representation)
	switch v {
	case pki.Valid:
		LogAdd(fmt.Sprintf("[ROA] VALID   AS%d -> AS%d  %s (origin AS%d)",
			sourceASN, targetASN, rt.Prefix.Representation, rt.OriginAS), 3)
		return true
	case pki.Invalid:
		if FindAS(rt.OriginAS) >= 0 && lib.Network[rt.OriginAS].PKIEnabled {
			LogAdd(fmt.Sprintf(
				"[ROA] INVALID — UPDATE REJECTED  AS%d -> AS%d  %s (origin AS%d not authorised)",
				sourceASN, targetASN, rt.Prefix.Representation, rt.OriginAS), 2)
			return false
		}
		LogAdd(fmt.Sprintf(
			"[ROA] INVALID (origin AS%d legacy) — accepting %s but flagging ROA-invalid",
			rt.OriginAS, rt.Prefix.Representation), 1)
		if lib.Network[targetASN].ROACache == nil {
			lib.Network[targetASN].ROACache = make(map[string]bool)
		}
		lib.Network[targetASN].ROACache[rt.Prefix.Representation] = true
		return true
	default:
		LogAdd(fmt.Sprintf("[ROA] NOTFOUND  %s (origin AS%d) — no covering ROA, accepting",
			rt.Prefix.Representation, rt.OriginAS), 0)
		return true
	}
}
