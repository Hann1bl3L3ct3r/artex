package verify

import (
	"context"
	"net"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/decoy"
)

// The decoy control asks the target a question only an emulator answers.
//
// A honeypot that imitates a vulnerable application does not run the code it
// imitates. It looks for the shape of an attack anywhere in the request and
// returns the output the attacker hopes for: the password file for a path
// traversal, the computed number for an expression. A proof by replay cannot
// tell that from the real thing, because the emulator answers the replay the
// same way.
//
// So after a proof the verifier sends the request once more with the payload
// moved: the place it was in gets a harmless random value, and the payload
// goes into a query parameter with a random name that no application has. An
// application ignores a parameter it does not know. An emulator still sees
// the payload and still answers.
//
// The control never changes a verdict. An application that evaluates its
// whole request line answers it too, and that is a real and worse
// vulnerability; the verifier cannot tell the two apart, so it says what it
// saw, adds the assumption the proof now rests on, and leaves the decision
// to the operator.

// DecoyControl is the outcome of the decoy control of one verification.
type DecoyControl struct {
	// Kind is decoy.ControlResource or decoy.ControlComputed.
	Kind string `json:"kind"`
	// Host and Port say where the request went.
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
	// Parameter is the random parameter the payload was moved to.
	Parameter string `json:"parameter"`
	// Fired reports that the target answered the payload there.
	Fired bool `json:"fired"`
}

const (
	roleDecoyControl = "decoy_control"

	assumptionNotEmulated = "The target is an application and not an emulation of one: it also answered this payload in a query parameter that does not exist (see the decoy control trial)."
)

// Displace returns a copy of the request in which the single occurrence of
// find is replaced by neutral and payload is the value of a new query
// parameter called name. It reports false when find does not sit in the query
// string: only there is the payload already in the form a query parameter
// needs, so only there can it be moved without the verifier re-encoding what
// the agent wrote.
func (r *Request) Displace(find, neutral, name, payload string) (*Request, bool) {
	if r.CheckFind(find) != nil || name == "" {
		return nil, false
	}
	query := strings.IndexByte(r.Target, '?')
	at := strings.Index(r.Target, find)
	if query < 0 || at < query {
		return nil, false
	}
	target := r.Target[:at] + neutral + r.Target[at+len(find):] + "&" + name + "=" + payload
	for i := 0; i < len(target); i++ {
		if c := target[i]; c <= 0x20 || c == 0x7f || c == '#' {
			return nil, false
		}
	}
	out := r.Clone()
	out.Target = target
	return out, true
}

// decoyControl runs the control after a proof and records its outcome on the
// result. payload is the payload in the form it was sent in; holds reports
// whether a response satisfies the oracle. It sends at most one request,
// only for a method that changes nothing, and never turns a proof into
// anything else: when the control cannot be sent the proof stands as it is.
func (r *run) decoyControl(ctx context.Context, out *Result, base *Request, kind, payload string, values map[string]string, holds func(*Response) bool) {
	if !r.deps.DecoyControl || out.Verdict != Proven || !safeMethod(base.Method) {
		return
	}
	if len(r.sent) >= r.deps.MaxRequests {
		return
	}
	name := r.rng.nonce(10)
	req, ok := base.Displace(r.claim.Inject.Find, r.rng.nonce(8), name, payload)
	if !ok {
		return
	}
	shown := map[string]string{"parameter": name}
	for k, v := range values {
		shown[k] = v
	}
	resp, trial, err := r.send(ctx, roleDecoyControl, req, shown)
	if err != nil {
		if trial != nil {
			trial.Outcome = TrialInfo
			trial.Note = "the decoy control was not completed (" + err.Error() + "); the proof does not depend on it"
		}
		return
	}
	if trial.Firewall != "" {
		trial.Outcome = TrialInfo
		trial.Note = "a firewall answered the decoy control, so it says nothing about the application"
		return
	}
	host, port := splitAuthority(base.Scheme, base.Authority)
	control := &DecoyControl{Kind: kind, Host: host, Port: port, Parameter: name}
	if holds(resp) {
		control.Fired = true
		trial.Outcome = TrialInfo
		trial.Note = "the target answered the payload in a parameter that does not exist: an emulator, or an application that evaluates its whole request"
		out.Assumptions = append(out.Assumptions, assumptionNotEmulated)
	} else {
		trial.Outcome = TrialPass
		trial.Note = "the payload has no effect in a parameter that does not exist"
	}
	out.Decoy = control
}

// Signals returns the decoy signals a control that fired stands for.
func (c *DecoyControl) Signals(class string) []decoy.Signal {
	if c == nil || !c.Fired {
		return nil
	}
	return decoy.Control(c.Kind, class)
}

func splitAuthority(scheme, authority string) (string, int) {
	host, portText, err := net.SplitHostPort(authority)
	if err != nil {
		host = strings.Trim(authority, "[]")
		if strings.EqualFold(scheme, "https") {
			return host, 443
		}
		return host, 80
	}
	port, _ := strconv.Atoi(portText)
	return host, port
}
