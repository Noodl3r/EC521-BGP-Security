/*
 * lib/constants.go
 * Simulation-wide numeric limits.
 */
package lib

const (
	MaxPath               = 10       // maximum AS hops before a packet is dropped (TTL)
	BGPAdvertisementSteps = 5        // Number of update messages sent out by each AS to propagate routing
	LogCap                = 99999999 // event log capacity; oldest entry discarded when full
)
