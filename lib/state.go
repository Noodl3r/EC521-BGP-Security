/*
 * lib/state.go
 * Package-level globals shared across the entire simulation.
 * All mutable state lives here so the read/write surface is explicit.
 */
package lib

import "bgpsim/pki"

var (
	Network            map[int]*AutonomousSystem // live set of Autonomous Systems
	SystemDisplayOrder []int                     // List of ASNs in the order they should appear for user readability
	EventLog           []LogEntry                // chronological simulation event log
	Tick               int                       // monotonically-increasing simulation clock
	RPKI               *pki.Store                // global RPKI trust store (CA + ROAs)
	ROVEnabled         bool                      // master switch for Route Origin Validation
)
