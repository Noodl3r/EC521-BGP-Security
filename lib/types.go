/*
 * types.go
 * All domain types and the BGP finite-state-machine enum.
 * This package has no local dependencies — it is the base of the
 * import graph.
 *
 * BGP FSM states (RFC 4271):
 *   Idle → Connect → Active → OpenSent → OpenConfirm → Established
 */
package lib

import (
	"strings"
	"fmt"
)

// ── BGP Finite State Machine ──────────────────────────────────────────────────

// BGPState is one of the six BGP session states defined in RFC 4271.
type BGPState int

const (
	Idle        BGPState = iota // No active connection attempt
	Active                      // Retrying TCP connection
	Connect_SYNSent             // TCP connection being initiated - TCP in SYNSent state
	Connect_Established         // TCP connection is established, but OPEN message has not been sent
	OpenSent                    // BGP OPEN message sent
	OpenConfirm                 // OPEN received, awaiting KEEPALIVE
	Established                 // Session up — routes may be exchanged
)

// ── Core Domain Types ─────────────────────────────────────────────────────────

// Route is one entry in a BGP Routing Information Base (RIB).
type Route struct {
	Prefix        IPAddress // destination prefix  e.g. "203.0.113.0/24"
	Path          []int     // AS_PATH — ASNs from nearest hop to origin
	SecurePath    []SecurePathSegment // BGPSec signatures accumulated along the route
	NextHop       int       // next-hop AS number
	LocalPref     int       // LOCAL_PREF  (higher value = more preferred)
	Valid         bool      // false = withdrawn / inactive
	ROAInvalid    bool      // true = rejected or withdrawn by Route Origin Validation
	BGPSecInvalid bool      // true = rejected because BGPSec verification failed
	OriginAS      int       // ASN that first originated this prefix
	Src           string    // "LOCAL" | "eBGP" | "iBGP" | "HIJACK" | "PATH-FORGERY"
	IsNewRoute    bool      // Is this a new route that needs to be propagated to neighbors
}

// SecurePathSegment records one AS's signature over a prefix and the preceding
// secure path, bound to the peer that was intended to receive the UPDATE.
type SecurePathSegment struct {
	SignerASN   int
	ReceiverASN int
	Signature   []byte
}

// RouteUpdate is the typed routing information carried alongside the legacy
// string contents of an AdvertisePacket.
type RouteUpdate struct {
	Path       []int
	SecurePath []SecurePathSegment
	LocalPref  int
	Src        string
}

// Peer describes one BGP peering session configured on an AS.
type Peer struct {
	ASN   int      // peer Autonomous System Number
	State BGPState // current position in the BGP FSM
	EBGP  bool     // true = eBGP session, false = iBGP
	Sent  int      // BGP messages sent to this peer
	Recv  int      // BGP messages received from this peer
	IsFreshConnection bool // Indicates that this peer has not completed an initial session exchange
}

// AutonomousSystem models a single BGP-speaking network.
type AutonomousSystem struct {
	ASN      int           // globally unique AS Number
	Name     string        // human-readable label e.g. "AS1-TierOne-ISP"
	RID      IPAddress                // BGP Router-ID (dotted-IPv4 format)
	Prefixes []IPAddress              // IP prefixes legitimately owned by this AS
	Peers          map[int]*Peer      // all configured BGP peering sessions
	RoutingTable   map[string]*Route  // IP Routing Table, containing only the best routes to each prefix
	BGPTable       map[string][]Route // BGP Routing Information Base (RIB) - includes all possible routes
	Alive    bool          // false = offline / blackholed
	Desc     string        // short human-readable description

	// ── PKI / RPKI state ─────────────────────────────────────────────
	PKIEnabled bool   // true = this AS holds a certificate and signs ROAs
	KeyFP      string // short certificate fingerprint for display
}

// Packet types representing functions of the packet
type PacketType int

const (
	PingPacket PacketType = iota // Used for verify the route a packet travels to an ASN
	EstablishPacket              // Used for establishing a BGP peering session
	AdvertisePacket              // Used for sending BGP Routing information
	TcpPacket                    // Used for establishing and maintaining a tcp connection (SYN, ACK, etc)
)

// Packet models a data packet being traced hop-by-hop through the network.
type Packet struct {
	SourceAddress      IPAddress // source IP  (Router-ID of the originating AS or test server)
	DestinationAddress IPAddress // destination IP address
	SourceASN  int    // source AS number
	TTL int           // time-to-live
	Hops    []int     // ordered AS numbers visited during forwarding
	Dropped bool      // true = packet was discarded before delivery
	Reason  string    // human-readable drop reason (when Dropped = true)
	Type    PacketType // Represents how the receiving AS should interpret the packet
	Contents map[string]string // Contents of the packet, including flags set and routes advertised
	RouteUpdates map[string]RouteUpdate
}

// LogEntry is one timestamped line in the simulation event log.
type LogEntry struct {
	Msg   string // message text
	Level int    // 0=INFO  1=WARN  2=ERROR  3=OK  4=BGP
	T     int    // simulation tick when this event occurred
}

// ── IP Address Handling ───────────────────────────────────────────────────────
// IP address with layout: Octets[0].Octets[1].Octets[2].Octets[3]/PrefixLength
type IPAddress struct {
	Octets [4]int         // 4 element array with each index representing an octet with
	                      // 0 most significant and 3 least significant
	PrefixLength int      // number of bits in prefix with 0 representing all addresses,
	                      // and 32 representing a single address
	IntegerValue int      // Integer representation of all octets
	Representation string // String representation of the ip address
}

func StringToIPAddress(addressString string) (IPAddress, error) {
	address := IPAddress{Representation: addressString}
	var err error
	if strings.ContainsRune(addressString,'/') {
		_,err = fmt.Sscanf(addressString,"%d.%d.%d.%d/%d",&address.Octets[0],&address.Octets[1],
			&address.Octets[2],&address.Octets[3],&address.PrefixLength)
	} else {
		_,err = fmt.Sscanf(addressString,"%d.%d.%d.%d",&address.Octets[0],
			&address.Octets[1],&address.Octets[2],&address.Octets[3])
			address.PrefixLength = 32
	}
	if err != nil {
		fmt.Printf(RED + "  Sscanf in StringToIPAddress failed with error: %v.\n" + RST, err)
		return address, err
	}
	address.IntegerValue = 256*(256*(256*address.Octets[0]+address.Octets[1])+address.Octets[2])+address.Octets[3]
	for i := range address.Octets{
		if address.Octets[i] < 0 || address.Octets[i] > 255 {
			fmt.Printf(RED + "  IP Address octet %d out of valid range\n" + RST, i)
			return address, fmt.Errorf("IP Address octet %d out of valid range", i)
		}
	}
	if address.PrefixLength < 0 || address.PrefixLength > 32 {
		fmt.Printf(RED + "  IP Address prefix length out of valid range\n" + RST)
		return address, fmt.Errorf("IP Address prefix length out of valid range")
	}
	return address, nil
}

// Checks if an ip address is within a given prefix
// e.g.  192.168.1.45 is in 192.168.1.0/24
//       192.168.72.83 is not in 192.168.1.0/24
func AddressInPrefix(testAddress IPAddress, prefix IPAddress) bool {
	return prefix.IntegerValue >> (32-prefix.PrefixLength) == testAddress.IntegerValue >> (32-prefix.PrefixLength)
}
