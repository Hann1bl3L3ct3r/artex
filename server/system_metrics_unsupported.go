//go:build !linux

package server

import "time"

func systemMetricsSnapshot(_ *Server) systemMetricsResponse {
	return systemMetricsResponse{
		Scope:     "unsupported",
		Supported: false,
		Timestamp: time.Now().UTC(),
		Limits:    toolResourceLimits(),
	}
}

// diskFreeBytes is not implemented off Linux; callers fall back to a fixed bound.
func diskFreeBytes(string) (uint64, bool) { return 0, false }
