package util

import (
	"bgpsim/lib"
	"fmt"
)

// ── Attacks ───────────────────────────────────────────────────────────────────

// SimHijack causes atkASN to falsely originate prefix and propagate the
// fraudulent BGP UPDATE to all ESTABLISHED peers.
//
// The injected route carries an empty AS_PATH — making the attacker appear
// as the direct origin.  Without RPKI / ROA, neighbours accept it.
//
// Mitigation (implemented): if the victim AS is PKI-enabled its ROAs are
// published in the RPKI trust store, and ROAValidate() in BGPSend rejects
// the fraudulent UPDATE at every receiving router.
func SimHijack(atkASN int, prefix lib.IPAddress) {
	ai := FindAS(atkASN)
	if ai < 0 {
		LogAdd("[HIJACK] Attacker AS not found or offline", 2)
		return
	}
	victimASN := 0
	for _, asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			for _, ownedPrefix := range lib.Network[asn].Prefixes {
				if ownedPrefix.Representation == prefix.Representation {
					victimASN = asn
					break
				}
			}
		}
		if victimASN != 0 {
			break
		}
	}

	if victimASN == 0 {
		LogAdd(fmt.Sprintf("[HIJACK] AS%d cannot hijack unrecognized prefix %s",
			atkASN, prefix.Representation), 2)
		return
	}

	LogAdd(fmt.Sprintf("[HIJACK] AS%d started hijacking %s (legitimate owner AS%d)",
		atkASN, prefix.Representation, victimASN), 2)

	fake := lib.Route{
		Prefix: prefix, Path: []int{}, NextHop: atkASN,
		LocalPref: 100, Valid: true, OriginAS: atkASN,
		Src: "HIJACK", IsNewRoute: true,
	}

	vRep := prefix.Representation
	lib.Network[ai].BGPTable[vRep] = append(lib.Network[ai].BGPTable[vRep], fake)
	lib.Network[ai].RoutingTable[vRep] = &lib.Network[ai].BGPTable[vRep][len(lib.Network[ai].BGPTable[vRep])-1]

	propagatedPeers := 0
	for peerASN, peer := range lib.Network[ai].Peers {
		if peer.State != lib.Established {
			continue
		}
		j := FindAS(peerASN)
		if j < 0 {
			continue
		}
		LogAdd(fmt.Sprintf("[HIJACK] AS%d propagating fraudulent UPDATE for %s toward AS%d",
			atkASN, prefix.Representation, peerASN), 2)
		propagatedPeers++
	}

	BGPAdvertise()
	if propagatedPeers == 0 {
		LogAdd(fmt.Sprintf("[HIJACK] AS%d injected %s, but has no established peers",
			atkASN, prefix.Representation), 2)
	} else {
		LogAdd(fmt.Sprintf("[HIJACK] AS%d hijack complete for %s; propagated to %d peer(s)",
			atkASN, prefix.Representation, propagatedPeers), 2)
	}
}

// SimBlackhole takes tgtASN offline by sending BGP NOTIFICATION CEASE to all
// peers, withdrawing every route, and marking the AS as unreachable.
func SimBlackhole(tgtASN int) {
	ti := FindAS(tgtASN)
	if ti < 0 {
		LogAdd("[BLACKHOLE] Target AS not found or already offline", 2)
		return
	}

	for peerASN, peer := range lib.Network[ti].Peers {
		if peer.State != lib.Established {
			continue
		}
		j := FindAS(peerASN)
		if j < 0 {
			continue
		}
		q := FindPeer(j, tgtASN)
		LogAdd(fmt.Sprintf("[NOTIFICATION] AS%d --> AS%d  CEASE (session terminated)",
			tgtASN, peerASN), 2)
		peer.State = lib.Idle
		if q >= 0 {
			lib.Network[j].Peers[q].State = lib.Idle
		}
		for r := range lib.Network[j].RoutingTable {
			rt := lib.Network[j].RoutingTable[r]
			if rt.NextHop == tgtASN && rt.Valid {
				LogAdd(fmt.Sprintf("[WITHDRAW] AS%d removing %s (was via AS%d)",
					lib.Network[j].ASN, rt.Prefix.Representation, tgtASN), 1)
				rt.Valid = false
			}
		}
	}

	for i := range lib.Network {
		if i == ti {
			continue
		}
		for r := range lib.Network[i].RoutingTable {
			for _, tgtPfx := range lib.Network[ti].Prefixes {
				if lib.AddressInPrefix(tgtPfx, lib.Network[i].RoutingTable[r].Prefix) {
					lib.Network[i].RoutingTable[r].Valid = false
				}
			}
		}
	}
	lib.Network[ti].Alive = false
	LogAdd(fmt.Sprintf(
		"[BLACKHOLE] AS%d",
		tgtASN), 2)
}
