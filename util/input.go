package util

import (
	"bgpsim/lib"
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

// ── Input / IO ────────────────────────────────────────────────────────────────

// stdinReader is the shared buffered reader for all interactive input.
var stdinReader = bufio.NewReader(os.Stdin)

// ReadInt reads one line from stdin and parses it as an integer.
// Returns a non-nil error when the line cannot be parsed.
func ReadInt() (int, error) {
	line, _ := stdinReader.ReadString('\n')
	return strconv.Atoi(strings.TrimSpace(line))
}

// ReadString reads and returns one trimmed line from stdin.
func ReadString() string {
	line, _ := stdinReader.ReadString('\n')
	return strings.TrimSpace(line)
}

// PauseKey prints a prompt and blocks until the user presses Enter.
func PauseKey() {
	fmt.Print(lib.DIM + "\n  [Press ENTER to continue...]" + lib.RST)
	stdinReader.ReadString('\n') //nolint:errcheck
}

// Clr clears the terminal screen on both Unix and Windows.
func Clr() {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", "cls")
	} else {
		cmd = exec.Command("clear")
	}
	cmd.Stdout = os.Stdout
	_ = cmd.Run()
}
