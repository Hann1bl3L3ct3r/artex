package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// Decoy detection in the console: the hosts of a task that show signs of
// being a honeypot or of holding canary tokens, and the operator's decision
// on each. The signals are advice. The decision made here is the only thing
// that tells agents to leave a host alone, and it is a person's.

func (s *Server) registerDecoys(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/decoys", s.taskDecoys)
	mux.HandleFunc("PUT /api/decoys/verdict", s.setDecoyVerdict)
}

// taskDecoys lists the hosts of a task that have decoy signals, the ones the
// operator cleared included, so a decision can be seen and withdrawn.
func (s *Server) taskDecoys(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	hosts, err := as.TaskDecoys(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hosts": hosts})
}

// decoyVerdictRequest is the operator's decision on one host. An empty
// verdict withdraws it.
type decoyVerdictRequest struct {
	Host    string `json:"host"`
	Verdict string `json:"verdict"`
	Note    string `json:"note"`
}

func (s *Server) setDecoyVerdict(w http.ResponseWriter, r *http.Request) {
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	var req decoyVerdictRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	host := db.NormalizeDecoyHost(req.Host)
	if host == "" {
		writeErr(w, 400, "host is required: a host name or an IP address")
		return
	}
	if err := as.SetDecoyVerdict(host, req.Verdict, req.Note, "operator"); err != nil {
		if errors.Is(err, db.ErrDecoyVerdict) {
			writeErr(w, 400, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	current, err := as.DecoyHost(host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"host": host, "decoy": current})
}
