package util

import (
	"bgpsim/lib"
	"fmt"
	"strings"
)

// ── Formatting ────────────────────────────────────────────────────────────────

// PathToStr converts an integer AS_PATH slice to a human-readable string
// such as "AS1->AS2->AS5".  Returns "(origin)" for an empty path.
func PathToStr(path []int) string {
	if len(path) == 0 {
		return "(origin)"
	}
	parts := make([]string, len(path))
	for i, asn := range path {
		parts[i] = fmt.Sprintf("AS%d", asn)
	}
	return strings.Join(parts, "->")
}

// Hdr prints a centred, ANSI-framed section-header box to stdout.
func Hdr(title string) {
	const w = 68
	tl := len(title)
	lp := (w - 2 - tl) / 2
	rp := w - 2 - tl - lp
	bar := strings.Repeat("-", w-2)
	fmt.Printf(lib.BOLD+lib.CYN+"\n  +%s+\n  |%s%s%s|\n  +%s+\n"+lib.RST+"\n",
		bar,
		strings.Repeat(" ", lp), title, strings.Repeat(" ", rp),
		bar)
}

// StateStr returns a fixed-width 11-character name for a BGP FSM state.
func StateStr(s lib.BGPState) string {
	switch s {
	case lib.Idle:
		return "IDLE       "
	case lib.Connect_SYNSent, lib.Connect_Established:
		return "CONNECT    "
	case lib.Active:
		return "ACTIVE     "
	case lib.OpenSent:
		return "OPENSENT   "
	case lib.OpenConfirm:
		return "OPENCONFIRM"
	case lib.Established:
		return "ESTABLISHED"
	default:
		return "UNKNOWN    "
	}
}

// StateColor returns the ANSI colour code associated with a BGP FSM state.
func StateColor(s lib.BGPState) string {
	switch s {
	case lib.Idle:
		return lib.RED
	case lib.Connect_SYNSent, lib.Connect_Established, lib.Active:
		return lib.YLW
	case lib.OpenSent, lib.OpenConfirm:
		return lib.MAG
	case lib.Established:
		return lib.GRN
	default:
		return lib.WHT
	}
}

// Returns a string corresponding to a packet type for logging
func PacketStr(p lib.PacketType) string {
	switch p {
	case lib.PingPacket:
		return "ping"
	case lib.EstablishPacket:
		return "BGP establish"
	case lib.AdvertisePacket:
		return "BGP advertisement"
	case lib.TcpPacket:
		return "tcp"
	default:
		return "n/a"
	}

}
