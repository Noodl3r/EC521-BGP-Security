package util

import (
	"bgpsim/lib"
)

// ── Logging ───────────────────────────────────────────────────────────────────

// LogAdd appends a new entry to the global event log.
// When the log exceeds LogCap the oldest entry is silently discarded.
func LogAdd(msg string, level int) {
	if len(lib.EventLog) >= lib.LogCap {
		lib.EventLog = lib.EventLog[1:]
	}
	lib.EventLog = append(lib.EventLog, lib.LogEntry{
		Msg: msg, Level: level, T: lib.Tick,
	})
	lib.Tick++
}

// LogColor returns the ANSI colour code for a given log level.
func LogColor(level int) string {
	switch level {
	case 0:
		return lib.CYN // INFO
	case 1:
		return lib.YLW // WARN
	case 2:
		return lib.RED // ERROR
	case 3:
		return lib.GRN // OK
	case 4:
		return lib.BLU // BGP
	default:
		return lib.WHT
	}
}

// LogLabel returns a fixed-width 5-character label for a given log level.
func LogLabel(level int) string {
	switch level {
	case 0:
		return "INFO "
	case 1:
		return "WARN "
	case 2:
		return "ERROR"
	case 3:
		return " OK  "
	case 4:
		return " BGP "
	default:
		return "  ?  "
	}
}
