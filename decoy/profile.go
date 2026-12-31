package decoy

import (
	"sort"
	"strconv"
	"strings"
)

// T-Pot moves its own SSH daemon and web console to these two ports so that
// the well-known ones are free for its honeypots.
const (
	tpotSSHPort = 64295
	tpotWebPort = 64297
)

// emulatedPorts are the services that multi-honeypot platforms put on one
// address: remote access, mail, file sharing, databases, caches, industrial
// control. A real host runs a few that belong together.
var emulatedPorts = map[int]bool{
	21: true, 22: true, 23: true, 25: true, 69: true, 80: true, 102: true, 110: true, 135: true,
	139: true, 143: true, 161: true, 443: true, 445: true, 502: true, 993: true, 995: true,
	1025: true, 1433: true, 1521: true, 1723: true, 1883: true, 2222: true, 2323: true,
	3306: true, 3389: true, 5000: true, 5060: true, 5432: true, 5555: true, 5900: true,
	6379: true, 8080: true, 8443: true, 9200: true, 11211: true, 27017: true, 44818: true,
	47808: true, 50100: true,
}

// wideProfile is how many of the emulated services must be open on one
// address before the set is called implausible for a real host.
const wideProfile = 15

// Ports examines the open TCP ports of one address.
func Ports(open []int) []Signal {
	set := map[int]bool{}
	for _, p := range open {
		if p > 0 && p < 65536 {
			set[p] = true
		}
	}
	var out []Signal
	switch {
	case set[tpotSSHPort] && set[tpotWebPort]:
		out = append(out, Signal{
			ID: "profile.tpot_ports", Family: FamilyProfile, Product: "T-Pot", Weight: 0.60,
			Evidence: "ports 64295 and 64297 are open, where the T-Pot honeypot platform puts its own SSH daemon and web console",
		})
	case set[tpotSSHPort] || set[tpotWebPort]:
		out = append(out, Signal{
			ID: "profile.tpot_ports", Family: FamilyProfile, Product: "T-Pot", Weight: 0.25,
			Evidence: "one of ports 64295 and 64297 is open, where the T-Pot honeypot platform puts its own SSH daemon and web console",
		})
	}
	var wide []int
	for p := range set {
		if emulatedPorts[p] {
			wide = append(wide, p)
		}
	}
	if len(wide) >= wideProfile {
		sort.Ints(wide)
		shown := make([]string, 0, 8)
		for _, p := range wide[:8] {
			shown = append(shown, strconv.Itoa(p))
		}
		out = append(out, Signal{
			ID: "profile.wide", Family: FamilyProfile, Weight: 0.30,
			Evidence: strconv.Itoa(len(wide)) + " unrelated services are open on one address (" + strings.Join(shown, ", ") +
				", ...): remote access, mail, file sharing, databases and control protocols together",
		})
	}
	return out
}

// Control kinds, for the verifier's decoy control.
const (
	// ControlResource: a file read returned its file with the payload in a
	// parameter that does not exist. No application reads a file named by a
	// parameter it has never heard of.
	ControlResource = "resource"
	// ControlComputed: an expression was evaluated with the payload in a
	// parameter that does not exist. Rare in an application, though one that
	// evaluates the whole request line does it.
	ControlComputed = "computed"
)

// Control is the signal for a decoy control that fired: the verifier proved
// a finding, moved the payload into a query parameter with a random name
// that the application cannot know, and the target answered as if it were
// vulnerable there too. An emulator that matches payloads anywhere in a
// request does that; an application reads the parameters it has.
func Control(kind, class string) []Signal {
	class = word(class, 40)
	if class == "" {
		class = "vulnerability"
	}
	switch kind {
	case ControlResource:
		return []Signal{{
			ID: "control.resource", Family: FamilyControl, Weight: 0.70,
			Evidence: "the verifier moved the payload of a proven " + class + " finding into a query parameter that does not exist and the target still returned the file. An application does not read a file named by a parameter it does not have; an emulator that matches payloads anywhere in the request does",
		}}
	case ControlComputed:
		return []Signal{{
			ID: "control.computed", Family: FamilyControl, Weight: 0.55,
			Evidence: "the verifier moved the payload of a proven " + class + " finding into a query parameter that does not exist and the target still returned the computed value. Either the application evaluates the whole request, or an emulator is answering",
		}}
	}
	return nil
}
