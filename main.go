/*
 * main/main.go
 * Entry point.  Initialises the simulation, shows the welcome screen,
 * then runs the interactive menu loop.
 *
 *  Build:  go build -o bgp_sim ./main/
 *  Run:    go run ./main/
 *
 *  Recommended first run : options 1 → 5 → 6 (topology, sessions, routes)
 *  Manual exploration     : options 5 → 6 → 7 in sequence
 */
package main

import (
	"bgpsim/display"
	"bgpsim/lib"
	"bgpsim/util"
	"fmt"
)

func main() {
	util.InitSim()

	fmt.Printf(lib.GRN + "Ready\n" + lib.RST)

	util.PauseKey()
	runMenu()
}

const menuContentWidth = 61

func printMenuOption(number int, label, color string) {
	fmt.Printf(lib.CYN+"|"+lib.RST+color+"%4d)  %-*s"+lib.RST+lib.CYN+"|\n"+lib.RST,
		number, menuContentWidth-7, label)
}

func showMenu() {
	fmt.Printf(lib.BOLD + lib.CYN +
		"\n+=============================================================+\n" +
		"|              BGP SIMULATION  --  MAIN MENU                  |\n" +
		"+=============================================================+\n" + lib.RST)

	fmt.Printf(lib.CYN + "|" + lib.RST + lib.BOLD +
		"  VIEW ───────────────────────────────────────────────────── " + lib.CYN + "|\n" + lib.RST)
	printMenuOption(1, "Network Topology", "")
	printMenuOption(2, "BGP Session Status", "")
	printMenuOption(3, "BGP Routing Tables", "")
	printMenuOption(4, "Event Log", "")

	fmt.Printf(lib.CYN + "|" + lib.RST + lib.BOLD +
		"  BGP OPERATIONS ─────────────────────────────────────────── " + lib.CYN + "|\n" + lib.RST)
	printMenuOption(5, "Establish BGP Sessions", "")
	printMenuOption(6, "Run BGP Route Advertisement", "")

	fmt.Printf(lib.CYN + "|" + lib.RST + lib.BOLD +
		"  ACTIONS ────────────────────────────────────────────────── " + lib.CYN + "|\n" + lib.RST)
	printMenuOption(7, "Send a Packet", "")
	printMenuOption(8, "Simulate BGP Route Hijack", lib.RED)

	fmt.Printf(lib.CYN + "|" + lib.RST + lib.BOLD +
		"  PKI / RPKI ─────────────────────────────────────────────── " + lib.CYN + "|\n" + lib.RST)
	printMenuOption(12, "RPKI / PKI Trust Store", lib.GRN)
	printMenuOption(13, "Enable PKI for an AS", lib.GRN)

	fmt.Printf(lib.CYN + "|" + lib.RST + lib.BOLD +
		"  SYSTEM ─────────────────────────────────────────────────── " + lib.CYN + "|\n" + lib.RST)
	printMenuOption(15, "Restore Network to Normal State", "")
	printMenuOption(16, "Exit", "")
	fmt.Printf(lib.CYN +
		"+=============================================================+\n" + lib.RST)
	fmt.Printf(lib.BOLD + "Enter choice: " + lib.RST)
}

func doSend() {
	util.Hdr("SEND A PACKET")
	fmt.Printf("  Active ASes (possible sources):\n")
	for _, asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			fmt.Printf("    AS%d  %-22s  Router-ID: %s\n",
				asn, lib.Network[asn].Name, lib.Network[asn].RID)
		}
	}
	fmt.Printf("\n  Enter source AS number: ")
	src, err := util.ReadInt()
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input - please enter a valid AS number.\n" + lib.RST)
		return
	}
	fmt.Printf("\n  Available destination prefixes:\n")
	for _, asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			for _, pfx := range lib.Network[asn].Prefixes {
				fmt.Printf("    [AS%d]  %s\n", asn, pfx)
			}
		}
	}
	fmt.Printf("\n  Enter destination prefix (e.g. 192.168.2.0/24): ")
	dst := util.ReadString()
	fmt.Println()
	pkt := util.SendPacket(src, dst)
	display.ShowPkt(&pkt)
}

func doHijack() {
	util.Hdr("BGP ROUTE HIJACK")
	fmt.Printf("  Active ASes:\n")
	for _, asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			fmt.Printf("    AS%d  %s\n", asn, lib.Network[asn].Name)
		}
	}
	fmt.Printf("\n  Enter attacker AS number: ")
	atk, err := util.ReadInt()
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input.\n" + lib.RST)
		return
	}
	fmt.Printf("\n  Available victim prefixes:\n")
	for _, asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			for _, pfx := range lib.Network[asn].Prefixes {
				fmt.Printf("    [AS%d]  %s\n", asn, pfx)
			}
		}
	}
	fmt.Printf("  Enter victim prefix to hijack (e.g. 203.0.113.0/24): ")
	pfx := util.ReadString()
	util.SimHijack(atk, pfx)
	fmt.Printf(lib.RED +
		"\n  Hijack injected.  Use option 3 to inspect routing tables.\n" + lib.RST)
}

func doBlackhole() {
	util.Hdr("BGP BLACKHOLE")
	fmt.Printf("  Active ASes:\n")
	for _, asn := range lib.SystemDisplayOrder {
		if lib.Network[asn].Alive {
			fmt.Printf("    AS%d  %s\n", asn, lib.Network[asn].Name)
		}
	}
	fmt.Printf("\n  Enter AS number to blackhole: ")
	tgt, err := util.ReadInt()
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input.\n" + lib.RST)
		return
	}
	util.SimBlackhole(tgt)
	fmt.Printf(lib.RED+
		"\n  Blackhole applied.  AS%d is now unreachable.\n"+lib.RST, tgt)
}

func doEnablePKI() {
	util.Hdr("ENABLE PKI FOR AN AS")
	fmt.Printf("  Unenrolled ASes:\n")
	any := false
	for _, asn := range lib.SystemDisplayOrder {
		if !lib.Network[asn].PKIEnabled {
			fmt.Printf("    AS%d  %s\n", asn, lib.Network[asn].Name)
			any = true
		}
	}
	if !any {
		fmt.Printf(lib.GRN + "  All ASes are already enrolled in the RPKI.\n" + lib.RST)
		return
	}
	fmt.Printf("\n  Enter AS number to enroll: ")
	asn, err := util.ReadInt()
	if err != nil {
		fmt.Printf(lib.RED + "  Invalid input.\n" + lib.RST)
		return
	}
	if util.EnablePKI(asn) {
		fmt.Printf(lib.GRN+
			"\n  AS%d enrolled - certificate issued and ROAs published.\n"+lib.RST, asn)
		fmt.Printf("  Run option 6 (Route Advertisement) to re-converge under ROV.\n")
	} else {
		fmt.Printf(lib.RED+
			"\n  Could not enroll AS%d (unknown, offline, or already enrolled).\n"+lib.RST, asn)
	}
}

func runMenu() {
	for {
		util.Clr()
		showMenu()

		choice, err := util.ReadInt()
		util.Clr()
		if err != nil {
			fmt.Printf(lib.RED + "  Invalid input.\n" + lib.RST)
			util.PauseKey()
			continue
		}

		switch choice {
		case 1:
			display.ShowTopology()
			util.PauseKey()
		case 2:
			display.ShowSessions()
			util.PauseKey()
		case 3:
			display.ShowRoutes()
			util.PauseKey()
		case 4:
			display.ShowLogs()
			util.PauseKey()
		case 5:
			util.BGPEstablish()
			display.ShowSessions()
			fmt.Printf(lib.GRN + "\n  BGP sessions established!\n" + lib.RST)
			util.PauseKey()
		case 6:
			util.BGPAdvertise()
			display.ShowRoutes()
			fmt.Printf(lib.GRN +
				"\n  Route advertisement complete.  Network converged.\n" + lib.RST)
			util.PauseKey()
		case 7:
			doSend()
			util.PauseKey()
		case 8:
			doHijack()
			util.PauseKey()
		case 9:
			doBlackhole()
			util.PauseKey()
		case 12:
			display.ShowPKI()
			util.PauseKey()
		case 13:
			doEnablePKI()
			util.PauseKey()
		case 15:
			util.Restore()
			fmt.Printf(lib.GRN + "\nNetwork restored to default state.\n" + lib.RST)
			util.PauseKey()
		case 16:
			fmt.Printf(lib.CYN + "\n  Goodbye.\n\n" + lib.RST)
			return
		default:
			fmt.Printf(lib.RED + "  Unknown option\n" + lib.RST)
			util.PauseKey()
		}
	}
}
