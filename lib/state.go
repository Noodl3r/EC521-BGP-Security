/*
 * lib/state.go
 * Package-level globals shared across the entire simulation.
 * All mutable state lives here so the read/write surface is explicit.
 */
package lib

var (
	Network  map[int]*AutonomousSystem // live set of Autonomous Systems indexed with the ASN
	EventLog []LogEntry         // chronological simulation event log
	Tick     int                // monotonically-increasing simulation clock
)
