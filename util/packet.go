package util

import (
	"bgpsim/lib"
	"fmt"
	"strings"
)

// ── Packet Routing ────────────────────────────────────────────────────────────

// bestRoute returns the index of the best valid route for dst in Network[ai].
// Selection criteria: highest LOCAL_PREF first, then shortest AS_PATH.
// Returns -1 if no valid route exists.
func bestRoute(asn int, dst lib.IPAddress) int {
	best, bestLen, bestLP := -1, 9999, -1
	for r := range lib.Network[asn].Routes {
		rt := &lib.Network[asn].Routes[r]
		if !rt.Valid || !AddressInPrefix(dst,rt.Prefix) {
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

// SendPacket simulates forwarding a packet from sourceASN toward dst.
// Returns a Packet recording the full path taken and the final outcome.
func SendPacket(sourceASN int, dst lib.IPAddress) lib.Packet {
	pkt := lib.Packet{SourceASN: sourceASN, DestinationAddress: dst}
	
	sourceASN = FindAS(sourceASN)
	if sourceASN < 0 {
		pkt.Dropped = true
		pkt.Reason = "Source AS not found or offline"
		return pkt
	}
	pkt.SourceAddress = lib.Network[sourceASN].RID
	pkt.Hops = append(pkt.Hops, sourceASN)
	LogAdd(fmt.Sprintf("[PKT] New packet  src:AS%d(%s)  dst:%s",
		sourceASN, lib.Network[sourceASN].Name, pkt.DestinationAddress.Representation), 0)

	for hop := 0; hop < lib.MaxPath; hop++ {
		// ── Delivery: current AS owns this prefix ─────────────────────────
		for _, pfx := range lib.Network[sourceASN].Prefixes {
			if AddressInPrefix(pkt.DestinationAddress,pfx) {
				LogAdd(fmt.Sprintf("[PKT] DELIVERED to AS%d (%s) in %d hop(s)",
					sourceASN, lib.Network[sourceASN].Name, hop), 3)
				return pkt
			}
		}
		// ── Route lookup ──────────────────────────────────────────────────
		ri := bestRoute(sourceASN, pkt.DestinationAddress)
		if ri < 0 {
			LogAdd(fmt.Sprintf("[PKT] DROPPED at AS%d: no route to %s",
				sourceASN, pkt.DestinationAddress.Representation), 2)
			pkt.Dropped = true
			pkt.Reason = fmt.Sprintf("No route to %s at AS%d", pkt.DestinationAddress.Representation, sourceASN)
			return pkt
		}
		nh := lib.Network[sourceASN].Routes[ri].NextHop
		// ── Next-hop = self: hijack capture or loop ───────────────────────
		if nh == sourceASN {
			if lib.Network[sourceASN].Routes[ri].Src == "HIJACK" {
				LogAdd(fmt.Sprintf(
					"[PKT] CAPTURED at hijacker AS%d — traffic blackholed!",
					sourceASN), 2)
				pkt.Reason = fmt.Sprintf(
					"Captured by hijacker AS%d (prefix not legitimately owned)",
					sourceASN)
			} else {
				LogAdd(fmt.Sprintf(
					"[PKT] DROPPED at AS%d: routing loop (next-hop = self)",
					sourceASN), 2)
				pkt.Reason = "Routing loop: next-hop equals current AS"
			}
			pkt.Dropped = true
			return pkt
		}
		// ── Forward to next hop ───────────────────────────────────────────
		LogAdd(fmt.Sprintf("[PKT] AS%d --> AS%d  (route-source: %s)",
			sourceASN, nh, lib.Network[sourceASN].Routes[ri].Src), 0)
		ni := FindAS(nh)
		if ni < 0 {
			LogAdd(fmt.Sprintf("[PKT] DROPPED: AS%d is unreachable / offline", nh), 2)
			pkt.Dropped = true
			pkt.Reason = fmt.Sprintf("AS%d is unreachable or offline", nh)
			return pkt
		}
		pkt.Hops = append(pkt.Hops, nh)
		sourceASN = ni
	}

	pkt.Dropped = true
	pkt.Reason = "TTL exceeded (too many hops)"
	LogAdd("[PKT] DROPPED: TTL exceeded", 2)
	return pkt
}

// ── IP Address Handling ───────────────────────────────────────────────────────


func StringToIPAddress(addressString string) (lib.IPAddress, error) {
	address := lib.IPAddress{Representation: addressString}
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
		fmt.Printf(lib.RED + "  Sscanf in StringToIPAddress failed with error: %v.\n" + lib.RST, err)
		return address, err
	}
	address.IntegerValue = 256*(256*(256*address.Octets[0]+address.Octets[1])+address.Octets[2])+address.Octets[3]
	for i := range address.Octets{
		if address.Octets[i] < 0 || address.Octets[i] > 255 {
			fmt.Printf(lib.RED + "  IP Address octet %d out of valid range\n" + lib.RST, i)
			return address, fmt.Errorf("IP Address octet %d out of valid range", i)
		}
	}
	if address.PrefixLength < 0 || address.PrefixLength > 32 {
		fmt.Printf(lib.RED + "  IP Address prefix length out of valid range\n" + lib.RST)
		return address, fmt.Errorf("IP Address prefix length out of valid range")
	}
	return address, nil
}

// Checks if an ip address is within a given prefix
// e.g.  192.168.1.45 is in 192.168.1.0/24
//       192.168.72.83 is not in 192.168.1.0/24
func AddressInPrefix(testAddress lib.IPAddress, prefix lib.IPAddress) bool {
	return prefix.IntegerValue >> prefix.PrefixLength == testAddress.IntegerValue >> prefix.PrefixLength
}
