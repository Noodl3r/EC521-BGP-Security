package util

import (
	"bgpsim/lib"
	"fmt"
)

// ── Packet Routing ────────────────────────────────────────────────────────────

// bestRoute returns the index of the best valid route for dst in Network[ai].
// Selection criteria: highest LOCAL_PREF first, then shortest AS_PATH.
// Returns -1 if no valid route exists.
func bestRoute(asn int, dst lib.IPAddress) int {
	best, bestLen, bestLP := -1, 9999, -1
	for r := range lib.Network[asn].Routes {
		rt := &lib.Network[asn].Routes[r]
		if !rt.Valid || !lib.AddressInPrefix(dst,rt.Prefix) {
			continue
		}
		pLen := len(rt.Path)
		if rt.LocalPref > bestLP ||
		(rt.LocalPref == bestLP && pLen < bestLen) {
			best, bestLen, bestLP = r, pLen, rt.LocalPref
		}
	}
	return best
}

// SendRouteTestPacket simulates forwarding a packet from sourceASN toward dst.
// Returns a Packet recording the full path taken and the final outcome.
// The route test does not check if a response is received by the source AS.
func SendRouteTestPacket(sourceASN int, dst lib.IPAddress) lib.Packet {
	if FindAS(sourceASN) < 0 {
		packet := lib.Packet{
			SourceASN: sourceASN,
			SourceAddress: lib.Network[sourceASN].RID,
			DestinationAddress: dst,
			TTL: lib.MaxPath,
			Hops: []int{sourceASN},
			Dropped: true,
			Reason: "Source AS not found or offline",
		}
		return packet
	}

	packet := lib.Packet{
		SourceASN: sourceASN,
		SourceAddress: lib.Network[sourceASN].RID,
		DestinationAddress: dst,
		TTL: lib.MaxPath,
		Hops: []int{sourceASN},
	}

	LogAdd(fmt.Sprintf("[PKT] New packet  src:AS%d(%s)  dst:%s",
		sourceASN, lib.Network[sourceASN].Name, packet.DestinationAddress.Representation), 0)

	currentASN := sourceASN
	for packet.TTL > 0 {
		newASN, routeIndex := RoutePacketFromAS(currentASN,&packet)
		switch newASN {
		case -1:
			LogAdd(fmt.Sprintf("[PKT] DROPPED: AS%d is unreachable / offline", currentASN), 2)
			packet.Dropped = true
			packet.Reason = fmt.Sprintf("AS%d is unreachable or offline", currentASN)
			return packet
		case -2:
			LogAdd(fmt.Sprintf("[PKT] DROPPED at AS%d: no route to %s",
				currentASN, packet.DestinationAddress.Representation), 2)
			packet.Dropped = true
			packet.Reason = fmt.Sprintf("No route to %s at AS%d",
				packet.DestinationAddress.Representation, currentASN)
			return packet
		case currentASN:
			switch lib.Network[sourceASN].Routes[routeIndex].Src {
			case "LOCAL":
				LogAdd(fmt.Sprintf("[PKT] DELIVERED to AS%d (%s) in %d hop(s)",
					currentASN, lib.Network[currentASN].Name, len(packet.Hops)-1), 3)
			case "HIJACK":
				LogAdd(fmt.Sprintf(
					"[PKT] CAPTURED by hijacker at AS%d!",
					sourceASN), 2)
				packet.Dropped = true
				packet.Reason = fmt.Sprintf(
					"Captured by hijacker AS%d (prefix not legitimately owned)",
					sourceASN)
			default:
				LogAdd(fmt.Sprintf(
					"[PKT] DROPPED at AS%d: routing loop (next-hop = self) %s",
					sourceASN,lib.Network[sourceASN].Routes[routeIndex].Src), 2)
				packet.Dropped = true
				packet.Reason = "Routing loop: next-hop equals current AS"
			}
			return packet
		}

		LogAdd(fmt.Sprintf("[PKT] AS%d --> AS%d  (route-source: %s)",
			currentASN, newASN, lib.Network[currentASN].Routes[routeIndex].Src), 0)
		currentASN = newASN
	}

	packet.Dropped = true
	packet.Reason = "TTL exceeded (too many hops)"
	LogAdd("[PKT] DROPPED: TTL exceeded", 2)
	return packet
}

// RoutePacket sends a packet from the currentASN towards the packet.DestinationAddress
func RoutePacketFromAS(currentASN int, packet *lib.Packet) (int,int) {
	currentASN = FindAS(currentASN)
	if currentASN < 0 {
		return -1,0
	}

	// Look for the route index to the prefix containing the destination address
	bestRouteIndex := bestRoute(currentASN, packet.DestinationAddress)
	if bestRouteIndex < 0 {
		return -2,0
	}
	nextASN := lib.Network[currentASN].Routes[bestRouteIndex].NextHop
	
	if currentASN == nextASN {
		return nextASN,bestRouteIndex
	}

	// Increment sent/recv counters and update packet hops
	packet.Hops = append(packet.Hops,nextASN)
	packet.TTL -= 1
	lib.Network[currentASN].Peers[nextASN].Sent += 1
	lib.Network[nextASN].Peers[currentASN].Recv += 1

	return nextASN, bestRouteIndex
}
