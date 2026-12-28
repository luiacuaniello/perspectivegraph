package ingestion

import (
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/clientip"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
)

// WithClientIP sets how the log names a sender's address: as the rate limit and the lockout
// identify it. Nil (the default) is the connecting peer. Returns the server for chaining.
func (s *Server) WithClientIP(ips *clientip.Resolver) *Server {
	s.ips = ips
	return s
}

// counted counts each report by its source and by what became of it, and logs one that was
// not taken. The sender has the answer, but a pipeline that ignores it (curl without -f)
// looks from here like one that stopped sending. It stands in front of the signature check:
// the pipeline most likely to go silent is the one that still signs with the old secret. One
// over the rate limit is counted apart and not logged: its sender is told to try again, and
// a flood would fill the log.
func (s *Server) counted(next http.Handler) http.Handler {
	// Every series exists from the start, at 0: Prometheus sees no increase in one that
	// appears with its first refusal.
	for _, source := range append(slices.Collect(maps.Keys(s.collectors)), "events", "unknown") {
		for _, result := range []string{"accepted", "refused", "limited", "failed"} {
			metrics.IngestRequests.WithLabelValues(source, result)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source := r.PathValue("source")
		if source == "" {
			source = "events"
		} else if _, ok := s.collectors[source]; !ok {
			source = "unknown" // the sender chose the name, so it is no label: the reason below has it
		}
		a := &answer{ResponseWriter: w}
		next.ServeHTTP(a, r)
		result := "accepted"
		switch {
		case a.status == 0:
			return // the sender went away before there was an answer
		case a.status == http.StatusTooManyRequests:
			result = "limited"
		case a.status >= http.StatusInternalServerError:
			result = "failed"
		case a.status >= http.StatusBadRequest:
			result = "refused"
		}
		metrics.IngestRequests.WithLabelValues(source, result).Inc()
		if result == "refused" || result == "failed" {
			slog.WarnContext(r.Context(), "ingest: report not accepted", "source", source,
				"status", a.status, "remote", s.ips.Of(r), "reason", strings.TrimSpace(string(a.reason)))
		}
	})
}

// answer notes the status a handler answered with and, when it is a refusal, the start of
// the text that says why.
type answer struct {
	http.ResponseWriter
	status int
	reason []byte
}

func (a *answer) WriteHeader(code int) {
	if a.status == 0 {
		a.status = code
	}
	a.ResponseWriter.WriteHeader(code)
}

func (a *answer) Write(b []byte) (int, error) {
	if a.status == 0 {
		a.status = http.StatusOK
	}
	if room := 200 - len(a.reason); a.status >= http.StatusBadRequest && room > 0 {
		a.reason = append(a.reason, b[:min(room, len(b))]...)
	}
	return a.ResponseWriter.Write(b)
}
