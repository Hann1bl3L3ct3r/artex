package server

import (
	"context"
	"log"
)

// findingVerificationBackfillFlag marks a database whose stored statuses have
// been computed once by backfillFindingVerification.
const findingVerificationBackfillFlag = "finding_verification_status_backfill_v1"

// refreshFindingVerification brings the stored verification_status of a finding
// in line with its evidence text and the exchanges bound to it. Whatever
// changes one of the two calls it afterwards.
//
// v0.5.0 computed the status in one place, the PoC bundle download, and wrote
// it back from there. A finding list therefore showed "unverified" for every
// finding nobody had exported yet, and a GET changed the database.
//
// The stored value is the result of the quote check alone. A verdict of the
// proof layer is laid over it where the finding is read (proofVerification).
func (s *Server) refreshFindingVerification(ctx context.Context, id int64) {
	if s == nil || s.m == nil || s.m.pg == nil || id <= 0 {
		return
	}
	pg := s.m.pg
	f, err := pg.GetFinding(id)
	if err != nil {
		log.Printf("[findings] verification status of finding %d not refreshed: %v", id, err)
		return
	}
	if f == nil {
		return
	}
	exchanges, err := s.findingExchanges(ctx, pg, id)
	if err != nil {
		log.Printf("[findings] verification status of finding %d not refreshed: %v", id, err)
		return
	}
	status, _ := EvaluateFindingVerification(f.Evidence, exchangeResponses(exchanges))
	if status == f.VerificationStatus {
		return
	}
	if _, err := pg.SetFindingVerificationStatus(id, status); err != nil {
		log.Printf("[findings] verification status of finding %d not stored: %v", id, err)
	}
}

// backfillFindingVerification computes the status once for the findings that
// were written before it was kept current: those with exchanges bound, and
// those that carry a status from an earlier export. It runs to the end before
// it sets its flag, so a start that is cut short repeats it.
func (s *Server) backfillFindingVerification() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	if v, _, _ := pg.GetSetting(findingVerificationBackfillFlag); v == "true" {
		return
	}
	ids, err := pg.FindingIDsForVerificationRefresh()
	if err != nil {
		log.Printf("[findings] verification status backfill: %v", err)
		return
	}
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		s.refreshFindingVerification(ctx, id)
	}
	if err := pg.SetSetting(findingVerificationBackfillFlag, "true"); err != nil {
		log.Printf("[findings] verification status backfill: %v", err)
	}
}
