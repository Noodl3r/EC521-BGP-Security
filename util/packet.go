package util

import (
	"bgpsim/lib"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// ── Packet Routing ────────────────────────────────────────────────────────────

// Small function to initialize a generic Packet struct
func CreatePacket(SourceASN int, dst lib.IPAddress, pt lib.PacketType) lib.Packet {
	if FindAS(SourceASN) < 0 {
		return lib.Packet{
			SourceASN:          SourceASN,
			SourceAddress:      lib.Network[SourceASN].RID,
			DestinationAddress: dst,
			TTL:                lib.MaxPath,
			Hops:               []int{SourceASN},
			Dropped:            true,
			Reason:             "Source AS not found or offline",
			Type:               pt,
			Contents:           make(map[string]string),
		}
	}
	LogAdd(fmt.Sprintf("[PKT] New packet  src:AS%d(%s)  dst:%s",
		SourceASN, lib.Network[SourceASN].Name, dst.Representation), 0)
	return lib.Packet{
		SourceASN:          SourceASN,
		SourceAddress:      lib.Network[SourceASN].RID,
		DestinationAddress: dst,
		TTL:                lib.MaxPath,
		Hops:               []int{SourceASN},
		Type:               pt,
		Contents:           make(map[string]string),
	}
}

// SendRouteTestPacket simulates forwarding a packet from SourceASN toward dst.
// Returns a Packet recording the full path taken and the final outcome.
// The route test does not check if a response is received by the source AS.
func SendRouteTestPacket(SourceASN int, dst lib.IPAddress) lib.Packet {
	packet := CreatePacket(SourceASN, dst, lib.PingPacket)
	RoutePacketThroughNetwork(&packet)
	return packet
}

// RoutePacket sends a packet from the currentASN towards the packet.DestinationAddress
// Returns the ASN of the AS to which the packet was routed, and the route src
func routePacketFromAS(currentASN int, packet *lib.Packet) int {
	currentASN = FindAS(currentASN)
	if currentASN < 0 {
		packet.Dropped = true
		packet.Reason = fmt.Sprintf("AS%d is unreachable / offline", currentASN)
		return -1
	}
	var (
		nextASN   int
		routeSrc  string
		bestRoute *lib.Route = nil
		ok        bool
	)

	for _, route := range lib.Network[currentASN].RoutingTable {
		if route.Valid && lib.AddressInPrefix(packet.DestinationAddress, route.Prefix) {
			bestRoute = route
			break
		}
	}

	if bestRoute == nil { // No route found in the routing table
		// check if the destination address is a peer RID
		nextASN, ok = lib.RIDLookup[packet.DestinationAddress.Representation]
		if !ok {
			// destination isn't an RID, drop the packet
			packet.Dropped = true
			packet.Reason = fmt.Sprintf("No route to %s at AS%d",
				packet.DestinationAddress.Representation, currentASN)
			return -2
		}
		if nextASN == currentASN {
			routeSrc = "LOCAL"
		} else {
			routeSrc = "eBGP"
		}
	} else {
		nextASN = bestRoute.NextHop
		routeSrc = bestRoute.Src
	}

	if nextASN != currentASN {
		if _, ok = lib.Network[currentASN].Peers[nextASN]; !ok {
			packet.Dropped = true
			packet.Reason = fmt.Sprintf("No route to %s at AS%d",
				packet.DestinationAddress.Representation, currentASN)
			return -2
		}
		// Increment sent/recv counters and update packet hops
		packet.Hops = append(packet.Hops, nextASN)
		packet.TTL -= 1
		lib.Network[currentASN].Peers[nextASN].Sent += 1
		lib.Network[nextASN].Peers[currentASN].Recv += 1
	} else { // Packet stayed at the same AS
		switch routeSrc {
		case "HIJACK":
			packet.Dropped = true
			packet.Reason = fmt.Sprintf(
				"Captured by hijacker AS%d (prefix not legitimately owned)",
				currentASN)
		case "eBGP":
			packet.Dropped = true
			packet.Reason = "Routing loop: next-hop equals current AS"
		case "iBGP":
			break
		case "Local":
			break
		default:
			return -3
		}
	}

	return nextASN
}

// Modify AS state based on packet contents
// Returns a boolean indicating that the packet has arrived to its destination
func processPacketAtAS(asn int, packet *lib.Packet) bool {
	packetIsAtDestination := false
	if packet.DestinationAddress.IntegerValue == lib.Network[asn].RID.IntegerValue {
		// Packet is heading to the router for this AS
		packetIsAtDestination = true
	} else {
		for _, prefix := range lib.Network[asn].Prefixes {
			if lib.AddressInPrefix(packet.DestinationAddress, prefix) {
				packetIsAtDestination = true // Packet is heading to a prefix in this AS
				break
			}
		}
		return packetIsAtDestination
	}

	// Packet is directed to BGP Router
	switch packet.Type {
	case lib.PingPacket:
		// No response required from router

	case lib.EstablishPacket:
		processEstablishPacket(asn, packet)
	case lib.AdvertisePacket:
		processAdvertisePacket(asn, packet)
	case lib.TcpPacket:
		processTcpPacket(asn, packet)
	}
	return true
}

// Establish the peering session between source and destination ASes with OPEN and KEEPALIVE packets
func processEstablishPacket(asn int, packet *lib.Packet) {
	if _, ok := packet.Contents["OPEN"]; ok {
		LogAdd(fmt.Sprintf("[OPEN] AS%d --> AS%d  Router-ID:%s  HoldTime:180s",
			packet.SourceASN, asn, lib.Network[asn].RID.Representation), 4)
	}
	switch lib.Network[asn].Peers[packet.SourceASN].State {
	case lib.Idle, lib.Active, lib.Connect_SYNSent:
		// TCP connection not yet active
		return
	case lib.Connect_Established:
		if _, ok := packet.Contents["OPEN"]; ok {
			lib.Network[asn].Peers[packet.SourceASN].State = lib.OpenConfirm
			openPacket := CreatePacket(asn, packet.SourceAddress, lib.EstablishPacket)
			openPacket.Contents["OPEN"] = ""
			RoutePacketThroughNetwork(&openPacket)
		}
	case lib.OpenSent:
		if _, ok := packet.Contents["OPEN"]; ok {
			lib.Network[asn].Peers[packet.SourceASN].State = lib.OpenConfirm
		}
	case lib.OpenConfirm:
		if _, ok := packet.Contents["KEEPALIVE"]; ok {
			lib.Network[asn].Peers[packet.SourceASN].State = lib.Established
			keepalivePacket := CreatePacket(asn, packet.SourceAddress, lib.EstablishPacket)
			keepalivePacket.Contents["KEEPALIVE"] = ""
			RoutePacketThroughNetwork(&keepalivePacket)
		} else if _, ok := packet.Contents["OPEN"]; ok {
			openPacket := CreatePacket(asn, packet.SourceAddress, lib.EstablishPacket)
			openPacket.Contents["OPEN"] = ""
			openPacket.Contents["KEEPALIVE"] = ""
			RoutePacketThroughNetwork(&openPacket)
		}
	case lib.Established:
		if _, ok := packet.Contents["KEEPALIVE"]; ok {
			lib.Network[asn].Peers[packet.SourceASN].State = lib.Established
		} else if _, ok := packet.Contents["OPEN"]; ok {
			openPacket := CreatePacket(asn, packet.SourceAddress, lib.EstablishPacket)
			openPacket.Contents["OPEN"] = ""
			openPacket.Contents["KEEPALIVE"] = ""
			RoutePacketThroughNetwork(&openPacket)
		}
	}
}

// Put new routing information into the BGP RIB Table for asn
// Update the routing table if the new route is better than the existing best
//  1. AS_PATH loop prevention — drop if ti's ASN is already in the path
//  2. Session guard           — session must be ESTABLISHED
//  3. Route Origin Validation — reject UPDATEs failing RPKI ROA checks
//  4. Best-path selection     — check if new path should replace existing on routing table
func processAdvertisePacket(asn int, packet *lib.Packet) {
	// Convert packet contents to path
	for prefix, infoString := range packet.Contents {
		var (
			path       []int
			securePath []lib.SecurePathSegment
			lPref      int
			source     string
		)
		if update, ok := packet.RouteUpdates[prefix]; ok {
			path = append([]int(nil), update.Path...)
			securePath = cloneSecurePath(update.SecurePath)
			lPref = update.LocalPref
			source = update.Src
		} else {
			splitStrings := strings.Split(infoString, ";")
			if len(splitStrings) < 2 {
				continue
			}
			for _, asnString := range strings.Split(splitStrings[0], ",") {
				num, err := strconv.Atoi(asnString)
				if err != nil {
					path = nil
					break
				}
				path = append(path, num)
			}
			if len(path) == 0 {
				continue
			}
			var err error
			lPref, err = strconv.Atoi(splitStrings[1])
			if err != nil {
				continue
			}
			if len(splitStrings) > 2 {
				source = splitStrings[2]
			}
		}
		if len(path) == 0 || path[0] != packet.SourceASN {
			LogAdd(fmt.Sprintf("[ADVERTISE] UPDATE rejected: AS_PATH sender does not match AS%d", packet.SourceASN), 2)
			continue
		}

		// Rule 1: loop prevention
		if slices.Contains(path, asn) {
			continue
		}

		// Rule 2: session guard
		fp := FindPeer(asn, path[0])
		if fp < 0 || lib.Network[asn].Peers[fp].State != lib.Established {
			continue
		}

		address, err := lib.StringToIPAddress(prefix)
		if err != nil {
			continue
		}

		newRoute := lib.Route{
			Prefix: address, Path: path,
			SecurePath: securePath,
			NextHop:    path[0], LocalPref: lPref,
			Valid: true, OriginAS: path[len(path)-1],
			Src: "eBGP", IsNewRoute: true,
		}
		if source == "HIJACK" || source == "PATH-FORGERY" {
			newRoute.Src = source
		}

		// Rule 3: BGPSec path validation
		if !BGPSecValidate(path[0], asn, &newRoute) {
			continue
		}

		// Rule 4: PKI: Route Origin validation
		if !ROAValidate(path[0], asn, &newRoute) {
			continue
		}

		routes := append(lib.Network[asn].BGPTable[prefix], newRoute)
		lib.Network[asn].BGPTable[prefix] = routes

		bestIndex := -1
		for i := range routes {
			candidate := &routes[i]
			if !candidate.Valid {
				continue
			}
			if bestIndex < 0 ||
				len(candidate.Path) < len(routes[bestIndex].Path) ||
				(len(candidate.Path) == len(routes[bestIndex].Path) &&
					(isAttackRoute(candidate.Src) && !isAttackRoute(routes[bestIndex].Src) ||
						(candidate.NextHop == path[0] && candidate.Src == routes[bestIndex].Src &&
							slices.Equal(candidate.Path, routes[bestIndex].Path)))) {
				bestIndex = i
			}
		}
		if bestIndex >= 0 {
			lib.Network[asn].RoutingTable[prefix] = &routes[bestIndex]
		}
	}
}

// Advance TCP connection state, if necessary
func processTcpPacket(asn int, packet *lib.Packet) {
	switch lib.Network[asn].Peers[packet.SourceASN].State {
	case lib.Idle:
		if _, ok := packet.Contents["SYN"]; ok {
			lib.Network[asn].Peers[packet.SourceASN].State = lib.Connect_SYNSent
			synackPacket := CreatePacket(asn, packet.SourceAddress, lib.TcpPacket)
			synackPacket.Contents["SYN"] = ""
			synackPacket.Contents["ACK"] = ""
			RoutePacketThroughNetwork(&synackPacket)
		}
	case lib.Active:
		fallthrough
	case lib.Connect_SYNSent:
		if _, ok := packet.Contents["ACK"]; ok {
			lib.Network[asn].Peers[packet.SourceASN].State = lib.Connect_Established
		}
		fallthrough
	default:
		if _, ok := packet.Contents["SYN"]; ok {
			ackPacket := CreatePacket(asn, packet.SourceAddress, lib.TcpPacket)
			ackPacket.Contents["ACK"] = ""
			RoutePacketThroughNetwork(&ackPacket)
		}
	}
}

// Sends the packet through the network, processing it at each AS along its route
func RoutePacketThroughNetwork(packet *lib.Packet) {
	currentASN := packet.SourceASN
	for packet.TTL > 0 {
		nextASN := routePacketFromAS(currentASN, packet)
		if nextASN < 0 {
			if !packet.Dropped {
				packet.Dropped = true
				packet.Reason = "Unkown Reason"
			}
			LogAdd(fmt.Sprintf("[PKT] Dropped: %s", packet.Reason), 2)
			return
		}
		if packet.Dropped {
			LogAdd(fmt.Sprintf("[PKT] Dropped: %s", packet.Reason), 2)
			return
		}
		if processPacketAtAS(nextASN, packet) {
			// Packet has arrived at destination
			LogAdd(fmt.Sprintf("[PKT] DELIVERED to AS%d (%s) in %d hop(s)",
				currentASN, lib.Network[currentASN].Name, len(packet.Hops)-1), 3)
			return
		}

		LogAdd(fmt.Sprintf("[PKT] AS%d --> AS%d",
			currentASN, nextASN), 0)
		currentASN = nextASN
	}

	packet.Dropped = true
	packet.Reason = "TTL exceeded (too many hops)"
	LogAdd("[PKT] DROPPED: TTL exceeded", 2)
}
