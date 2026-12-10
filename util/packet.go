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
	LogAdd(fmt.Sprintf("[PKT] New %s packet  src:AS%d(%s)  dst:%s",
	PacketStr(pt), SourceASN, lib.Network[SourceASN].Name, dst.Representation), 0)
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
func processPacketAtAS(asn int, packet *lib.Packet) (*lib.Packet, bool) {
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
		if packetIsAtDestination {
		// Packet has arrived at destination
			LogAdd(fmt.Sprintf("[PKT] %s packet DELIVERED from %s to %s in %d hop(s): %s",
				PacketStr(packet.Type), lib.Network[packet.SourceASN].Name,
				lib.Network[asn].Name, len(packet.Hops)-1, PathToStr(packet.Hops)), 3)
		}
		return nil,packetIsAtDestination
	}

	// Packet has arrived at destination
	LogAdd(fmt.Sprintf("[PKT] %s packet DELIVERED from %s to %s in %d hop(s): %s",
		PacketStr(packet.Type), lib.Network[packet.SourceASN].Name,
		lib.Network[asn].Name, len(packet.Hops)-1, PathToStr(packet.Hops)), 3)

	// Packet is directed to BGP Router
	var newPacket *lib.Packet = nil
	switch packet.Type {
	case lib.PingPacket:
		// No response required from router

	case lib.EstablishPacket:
		newPacket = processEstablishPacket(asn, packet)
	case lib.AdvertisePacket:
		newPacket = processAdvertisePacket(asn, packet)
	case lib.TcpPacket:
		newPacket = processTcpPacket(asn, packet)
	}
	return newPacket,true
}

// Establish the peering session between source and destination ASes with OPEN and KEEPALIVE packets
func processEstablishPacket(asn int, packet *lib.Packet) *lib.Packet {
	if _, ok := packet.Contents["OPEN"]; ok {
		LogAdd(fmt.Sprintf("[OPEN] AS%d --> AS%d  Router-ID:%s  HoldTime:180s",
			packet.SourceASN, asn, lib.Network[asn].RID.Representation), 4)
	}
	switch lib.Network[asn].Peers[packet.SourceASN].State {
	case lib.Idle, lib.Active, lib.Connect_SYNSent:
		// TCP connection not yet active
		return nil
	case lib.Connect_Established:
		if _, ok := packet.Contents["OPEN"]; ok {
			lib.Network[asn].Peers[packet.SourceASN].State = lib.OpenConfirm
			openPacket := CreatePacket(asn, packet.SourceAddress, lib.EstablishPacket)
			openPacket.Contents["OPEN"] = ""
			return &openPacket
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
			return &keepalivePacket
		} else if _, ok := packet.Contents["OPEN"]; ok {
			openPacket := CreatePacket(asn, packet.SourceAddress, lib.EstablishPacket)
			openPacket.Contents["OPEN"] = ""
			openPacket.Contents["KEEPALIVE"] = ""
			return &openPacket
		}
	case lib.Established:
		if _, ok := packet.Contents["KEEPALIVE"]; ok {
			lib.Network[asn].Peers[packet.SourceASN].State = lib.Established
		} else if _, ok := packet.Contents["OPEN"]; ok {
			openPacket := CreatePacket(asn, packet.SourceAddress, lib.EstablishPacket)
			openPacket.Contents["OPEN"] = ""
			openPacket.Contents["KEEPALIVE"] = ""
			return &openPacket
		}
	}
	return nil
}

// Put new routing information into the BGP RIB Table for asn
// Update the routing table if the new route is better than the existing best
//  1. AS_PATH loop prevention — drop if ti's ASN is already in the path
//  2. Session guard           — session must be ESTABLISHED
//  3. Route Origin Validation — reject UPDATEs failing RPKI ROA checks
//  4. Best-path selection     — check if new path should replace existing on routing table
func processAdvertisePacket(asn int, packet *lib.Packet) *lib.Packet {
	// Convert packet contents to path
	logStrings := []string{""}
	for prefix, infoString := range packet.Contents {
		splitStrings := strings.Split(infoString, ";")
		if len(splitStrings) < 2 {
			continue
		}
		pathStrings := strings.Split(splitStrings[0], ",")
		path := []int{}
		convertFail := false
		for _, asnString := range pathStrings {
			num, err := strconv.Atoi(asnString)
			if err != nil {
				convertFail = true
				break
			}
			path = append(path, num)
		}
		if convertFail {
			continue
		}

		lPref, err := strconv.Atoi(splitStrings[1])
		if err != nil {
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
			NextHop: path[0], LocalPref: lPref,
			Valid: true, OriginAS: path[len(path)-1],
			Src: "eBGP", IsNewRoute: true,
		}
		if len(splitStrings) > 2 && splitStrings[2] == "HIJACK" {
			newRoute.Src = "HIJACK"
		}

		// Rule 3: PKI: Route Origin validation
		if !ROAValidate(path[0], asn, &newRoute) {
			continue
		}

		// Rule 4: PKI: Autonomous System Provider Authorization
		if !ASPAValidate(path[0], asn, &newRoute) {
			continue
		}

		lib.Network[asn].RIBTable[prefix] = append(lib.Network[asn].RIBTable[prefix], newRoute)

		bestIndex := -1
		var bestCandidate *lib.Route = nil
		for i := range lib.Network[asn].RIBTable[prefix] {
			candidate := &lib.Network[asn].RIBTable[prefix][i]
			if !candidate.Valid {
				continue
			}
			if bestIndex < 0 ||
				len(candidate.Path) < len(bestCandidate.Path) ||
				(len(candidate.Path) == len(bestCandidate.Path) &&
					candidate.Src == "HIJACK" && bestCandidate.Src != "HIJACK") {
				bestCandidate = candidate
				bestIndex = i
			}
		}
		lib.Network[asn].RoutingTable[prefix] = bestCandidate
		if bestIndex == len(lib.Network[asn].RIBTable[prefix])-1 {
			logStrings = append(logStrings, fmt.Sprintf("New Routing Table Entry: %s - - %s",
			prefix, PathToStr(path)))
		} else {
			logStrings = append(logStrings, fmt.Sprintf("New RIB Table Entry: %s - - %s",
			prefix, PathToStr(path)))
		}
	}
	if len(logStrings) > 0 {
		LogAdd(fmt.Sprintf("[ADVERTISE] New routes advertised: AS%d --> AS%d %s",
		packet.SourceASN, asn, strings.Join(logStrings, "\n                            ")),4)
	}
	return nil
}

// Advance TCP connection state, if necessary
func processTcpPacket(asn int, packet *lib.Packet) *lib.Packet {
	switch lib.Network[asn].Peers[packet.SourceASN].State {
	case lib.Idle:
		if _, ok := packet.Contents["SYN"]; ok {
			lib.Network[asn].Peers[packet.SourceASN].State = lib.Connect_SYNSent
			synackPacket := CreatePacket(asn, packet.SourceAddress, lib.TcpPacket)
			synackPacket.Contents["SYN"] = ""
			synackPacket.Contents["ACK"] = ""
			return &synackPacket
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
			return &ackPacket
		}
	}
	return nil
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
			break
		}
		if packet.Dropped {
			break
		}
		if followPacket, ok := processPacketAtAS(nextASN, packet); ok {
			if followPacket != nil {
				RoutePacketThroughNetwork(followPacket)
			}
			return
		}

		LogAdd(fmt.Sprintf("[PKT] AS%d --> AS%d",
			currentASN, nextASN), 0)
		currentASN = nextASN
	}

	if !packet.Dropped {
		packet.Dropped = true
		packet.Reason = "TTL exceeded (too many hops)"
	}
	LogAdd(fmt.Sprintf("[PKT] %s packet dropped: %s: %s",PacketStr(packet.Type),
	packet.Reason,PathToStr(packet.Hops)),2)
	return
}
