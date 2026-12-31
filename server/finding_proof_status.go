package server

import (
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// PoCBundleProof is the verdict of the proof layer as a PoC bundle carries it:
// what the server itself decided about the finding's claim, apart from the
// evidence text and the bound traffic.
type PoCBundleProof struct {
	State  string `json:"state"`
	Level  int    `json:"level"`
	Class  string `json:"class,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// proofVerification maps the verdict of the proof layer onto the three-valued
// verification status of a finding. That status alone says only that quoted
// evidence appears in the bound traffic, which an agent can arrange by quoting
// what it saw. A verdict that an oracle reached by running the claim outranks
// it in both directions: a proven finding is verified, and a refuted one is
// not, whatever its evidence quotes.
//
// ok is false when the proof layer has reached no verdict (no claim, a claim
// still waiting, or an oracle that could not decide); the caller then keeps
// the status it has.
func proofVerification(f *db.DBFinding) (status, note string, ok bool) {
	switch f.ProofState {
	case db.ProofProven:
		return "verified", "the server reproduced the claim of this finding (proof level " + strconv.Itoa(f.ProofLevel) + ")", true
	case db.ProofRefuted:
		note = "the server ran the check for the claim of this finding and it did not hold"
		if f.ProofReason != "" {
			note += ": " + f.ProofReason
		}
		return "unverified", note, true
	}
	return "", "", false
}

// bundleProof is the proof section of a PoC bundle, or nil for a finding the
// proof layer never saw.
func bundleProof(f *db.DBFinding) *PoCBundleProof {
	if f.ProofState == "" {
		return nil
	}
	return &PoCBundleProof{State: f.ProofState, Level: f.ProofLevel, Class: f.ProofClass, Reason: f.ProofReason}
}
