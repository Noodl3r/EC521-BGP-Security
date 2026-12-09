/*
 * lib/state.go
 * Package-level globals shared across the entire simulation.
 * All mutable state lives here so the read/write surface is explicit.
 */
package lib

var (
	Network            map[int]*AutonomousSystem // live set of Autonomous Systems
	RIDLookup          map[string]int            // map from RID strings to ASNs
	SystemDisplayOrder []int                     // List of ASNs in the order they should appear for user readability
	EventLog           []LogEntry                // chronological simulation event log
	Tick               int                       // monotonically-increasing simulation clock
	ROVEnabled         bool                      // master switch for Route Origin Validation
	ASPAEnabled        bool                      // master switch for Autonomous System Provider Authorization
)
