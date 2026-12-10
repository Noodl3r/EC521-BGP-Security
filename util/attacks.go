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
	fake := lib.Route{
		Prefix: prefix, Path: []int{}, NextHop: atkASN,
		LocalPref: 100, Valid: true, OriginAS: atkASN,
		Src: "HIJACK", IsNewRoute: true,
	}

	vRep := prefix.Representation
	lib.Network[ai].RIBTable[vRep] = append(lib.Network[ai].RIBTable[vRep],fake)
	lib.Network[ai].RoutingTable[vRep] = &lib.Network[ai].RIBTable[vRep][len(lib.Network[ai].RIBTable[vRep])-1]

	LogAdd(fmt.Sprintf("[HIJACK] AS%d is attempting to hijack prefix %s", ai, prefix.Representation), 2)

	BGPAdvertise()
	LogAdd("[HIJACK] Done. Use option 3 to inspect routing tables.", 2)
}

// SimForcedOriginHijack causes atkASN to falsely originate prefix and
// propagate the fraudulent BGP UPDATE to all ESTABLISHED peers.
//
// The injected route carries an AS_PATH containing only the origin ASN for
// the victim prefix — making the attacker appear as the best path to the origin.
// A forced origin hijack evades ROV, but is often mitigated by ASPA
func SimForcedOriginHijack(atkASN int, originPrefix lib.IPAddress) {
	ai := FindAS(atkASN)
	if ai < 0 {
		LogAdd("[HIJACK] Attacker AS not found or offline", 2)
		return
	}

	originASN := -1
	for asn,system := range lib.Network {
		for _,prefix := range system.Prefixes {
			if prefix.Representation == originPrefix.Representation {
				originASN = asn
				break
			}
		}
		if originASN >= 0 {
			break
		}
	}

	if originASN < 0 {
		LogAdd("[HIJACK] Victim prefix not found", 2)
		return
	}

	if originASN == atkASN {
		LogAdd("[HIJACK] Victim prefix is already owned by the attacking AS", 2)
		return
	}

	fake := lib.Route{
		Prefix: originPrefix, Path: []int{originASN}, NextHop: atkASN,
		LocalPref: 100, Valid: true, OriginAS: originASN,
		Src: "HIJACK", IsNewRoute: true,
	}

	vRep := originPrefix.Representation
	lib.Network[ai].RIBTable[vRep] = append(lib.Network[ai].RIBTable[vRep],fake)
	lib.Network[ai].RoutingTable[vRep] = &lib.Network[ai].RIBTable[vRep][len(lib.Network[ai].RIBTable[vRep])-1]

	LogAdd(fmt.Sprintf("[HIJACK] AS%d is attempting a forced origin hijack on prefix %s", ai, originPrefix.Representation), 2)

	BGPAdvertise()
	LogAdd("[HIJACK] Done. Use option 3 to inspect routing tables.", 2)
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
				LogAdd(fmt.Sprintf("[WITHDRAW] AS%d removing %-22s (was via AS%d)",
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
				if lib.AddressInPrefix(tgtPfx,lib.Network[i].RoutingTable[r].Prefix) {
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
