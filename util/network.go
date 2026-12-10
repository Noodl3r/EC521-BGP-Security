package util

import (
	"bgpsim/lib"
	"net/netip"
)

// ── Network Lookup ────────────────────────────────────────────────────────────

// FindAS returns the slice index of the live (Alive=true) AS with the given
// ASN.  Returns -1 if the AS does not exist or is currently offline.
func FindAS(asn int) int {
	if _, ok := lib.Network[asn]; ok {
		if lib.Network[asn].Alive {
			return asn
		}
	}
	return -1
}

// FindPeer returns the index of the peer slot in Network[sourceASN] that represents
// a session to peerASN.  Returns -1 if the peer is not configured.
func FindPeer(sourceASN int, peerASN int) int {
	if _, ok := lib.Network[sourceASN].Peers[peerASN]; ok {
		return peerASN
	}
	return -1
}

// FindRoute returns the best route from an asn to an address
// returns nil if no route exists
func FindRoute(asn int, searchAddress lib.IPAddress) *lib.Route {
	if r, ok := lib.Network[asn].RoutingTable[searchAddress.Representation]; ok {
		return r
	}
	return nil
}

func normalizePrefix(prefix string) (string, error) {
	pfx, err := netip.ParsePrefix(prefix)
	if err != nil {
		return "", err
	}
	return pfx.Masked().String(), nil
}

// InPath returns true if asn appears anywhere in the path slice.
// Used for AS_PATH loop prevention during BGP UPDATE processing.
func InPath(path []int, asn int) bool {
	for _, v := range path {
		if v == asn {
			return true
		}
	}
	return false
}

// ── Network Builder ───────────────────────────────────────────────────────────

// AddPeer appends a new IDLE peer entry to the AS with asn sourceASN.
func AddPeer(sourceASN int, peerASN int, ebgp bool) {
	lib.Network[sourceASN].Peers[peerASN] = &lib.Peer{
		ASN: peerASN, State: lib.Idle, EBGP: ebgp,
	}
}

// AddAutonomousSystem creates a new autonomous system and adds it to lib.Network.
// Additionally, adds local routes for all prefixes.
func AddAutonomousSystem(asn int, name string, description string, rid string, prefixes []string) {
	prefixAddresses := make([]lib.IPAddress,len(prefixes))
	var err error
	for i := range prefixes {
		prefixAddresses[i],err = lib.StringToIPAddress(prefixes[i])
		if err != nil {
			return
		}
	}
	ridAddress, err := lib.StringToIPAddress(rid)

	lib.Network[asn] = &lib.AutonomousSystem{
		ASN: asn, Name: name, Desc: description, RID: ridAddress,
		Alive: true, Prefixes: prefixAddresses, Peers: make(map[int]*lib.Peer),
		RoutingTable: make(map[string]*lib.Route), RIBTable: make(map[string][]lib.Route),
		AuthorizedProviders: nil,
	}
	lib.RIDLookup[rid] = asn
	for prefixIndex := range prefixAddresses {
		AddLocalRoute(asn, prefixAddresses[prefixIndex])
	}
	lib.SystemDisplayOrder = append(lib.SystemDisplayOrder, asn)
}

// AddLocalRoute installs a LOCAL-origin route into Network[ai]'s RIB.
// A LOCAL route has an empty AS_PATH; the AS itself is the origin.
func AddLocalRoute(asn int, prefix lib.IPAddress) {
	lib.Network[asn].RIBTable[prefix.Representation] = append(lib.Network[asn].RIBTable[prefix.Representation], lib.Route{
		Prefix:    prefix,
		Path:      []int{},
		NextHop:   asn,
		LocalPref: 100,
		Valid:     true,
		OriginAS:  asn,
		Src:       "LOCAL",
		IsNewRoute:  true,
	})
	lib.Network[asn].RoutingTable[prefix.Representation] = &lib.Network[asn].RIBTable[prefix.Representation][len(lib.Network[asn].RIBTable[prefix.Representation])-1]
}

func AddAuthorizedProvider(asn, providerASN int) {
	lib.Network[asn].AuthorizedProviders = append(lib.Network[asn].AuthorizedProviders, providerASN)
}

// ── Network Init ──────────────────────────────────────────────────────────────

// InitSim resets all global state and rebuilds the 7-AS topology.
// Safe to call multiple times — used by Restore() after attacks.
//
// Topology links:
//   - AS1 <-> AS2, AS3, AS5
//   - AS2 <-> AS4, AS5
//   - AS5 <-> AS6, AS7
//   - AS6 <-> AS7
func InitSim() {
	lib.Network = make(map[int]*lib.AutonomousSystem)
	lib.RIDLookup = make(map[string]int)
	lib.SystemDisplayOrder = nil
	lib.EventLog = nil
	lib.Tick = 0

	// ── AS1: Tier-1 ISP ─────────────────────────────────────────────────
	AddAutonomousSystem(1, "AS1-TierOne-ISP", "Tier-1 Internet Service Provider",
		"1.1.1.1", []string{"10.0.0.0/8"})

	// ── AS2: Regional ISP ────────────────────────────────────────────────
	AddAutonomousSystem(2, "AS2-Regional-ISP", "Regional Internet Service Provider",
		"2.2.2.2", []string{"172.16.0.0/16"})

	// ── AS3: Enterprise A ────────────────────────────────────────────────
	AddAutonomousSystem(3, "AS3-Enterprise-A", "Enterprise network, customer of AS1",
		"3.3.3.3", []string{"192.168.1.0/24"})

	// ── AS4: Enterprise B ────────────────────────────────────────────────
	AddAutonomousSystem(4, "AS4-Enterprise-B", "Enterprise network, customer of AS2",
		"4.4.4.4", []string{"192.168.2.0/24"})

	// ── AS5: Data Centre / CDN ───────────────────────────────────────────
	AddAutonomousSystem(5, "AS5-Datacenter-CDN", "Content Delivery Network / Data Centre",
		"5.5.5.5", []string{"203.0.113.0/24", "198.51.100.0/24"})

	// ── AS6: Enterprise C ────────────────────────────────────────────────
	AddAutonomousSystem(6, "AS6-Enterprise-C", "Enterprise network connected to AS5",
		"6.6.6.6", []string{"192.168.3.0/24"})

	// ── AS7: University ──────────────────────────────────────────────────
	AddAutonomousSystem(7, "AS7-University", "University network connected to AS5 and AS6",
		"7.7.7.7", []string{"192.168.4.0/24"})

	// ── eBGP peering pairs (both directions must be registered) ──────────
	AddPeer(1, 2, true)
	AddPeer(2, 1, true) // AS1 <-> AS2
	AddAuthorizedProvider(2, 1)
	AddPeer(1, 3, true)
	AddPeer(3, 1, true) // AS1 <-> AS3
	AddAuthorizedProvider(3, 1)
	AddPeer(1, 5, true)
	AddPeer(5, 1, true) // AS1 <-> AS5
	AddAuthorizedProvider(5, 1)
	AddPeer(2, 4, true)
	AddPeer(4, 2, true) // AS2 <-> AS4
	AddAuthorizedProvider(4, 2)
	AddPeer(2, 5, true)
	AddPeer(5, 2, true) // AS2 <-> AS5
	AddAuthorizedProvider(5, 2)
	AddPeer(7, 2, true)
	AddPeer(2, 7, true) // AS2 <-> AS7
	AddAuthorizedProvider(7, 2)
	AddPeer(4, 7, true)
	AddPeer(7, 4, true) // AS4 <-> AS7
	AddPeer(5, 6, true)
	AddPeer(6, 5, true) // AS5 <-> AS6
	AddAuthorizedProvider(6, 5)
	AddPeer(5, 7, true)
	AddPeer(7, 5, true) // AS5 <-> AS7
	AddAuthorizedProvider(7, 5)
	AddPeer(6, 7, true)
	AddPeer(7, 6, true) // AS6 <-> AS7

	InitializePKI()
}

// Restore reinitialises the simulation and reconverges the network from
// scratch, returning every AS to a fully operational state.
func Restore() {
	LogAdd("=== Restoring network to default state ===", 1)
	InitSim()
	BGPEstablish()
	BGPAdvertise()
}
