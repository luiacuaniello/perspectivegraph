package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
)

// suppressRequest is the POST /suppressions body. Either expiresAt (RFC3339) or
// ttlDays may set the expiry; ttlDays is the convenience the UI uses.
type suppressRequest struct {
	PathID    string `json:"pathId"`
	Reason    string `json:"reason"`
	Owner     string `json:"owner"`
	Note      string `json:"note"`
	ExpiresAt string `json:"expiresAt"` // RFC3339; empty = no expiry
	TTLDays   int    `json:"ttlDays"`   // alternative to expiresAt; 0 = no expiry
}

// maxTTLDays is as long as a suppression can last: far enough for a script that writes "for ever"
// as a large number, and still a date that can be written.
const maxTTLDays = 1_000_000

// decodeDecision reads the JSON body of a decision about a path into req, or answers why it
// cannot. A field that req does not have is refused, with those that it has: "ttl_days" was
// dropped without a word, and the suppression had no end.
func decodeDecision(w http.ResponseWriter, r *http.Request, req any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	err := dec.Decode(req)
	if err == nil {
		return true
	}
	msg := "invalid JSON body"
	var wrong *json.UnmarshalTypeError
	if field, unknown := strings.CutPrefix(err.Error(), "json: unknown field "); unknown {
		msg = "unknown field " + field
	} else if errors.As(err, &wrong) && wrong.Field != "" {
		msg = "the value of " + wrong.Field + " has the wrong type"
	}
	var fields []string
	for f := range reflect.TypeOf(req).Elem().Fields() {
		fields = append(fields, f.Tag.Get("json"))
	}
	writeJSONError(w, http.StatusBadRequest, msg+": this request takes "+strings.Join(fields, ", "))
	return false
}

// notListedNow is what the sender of a decision is told when no path has the id it names.
const notListedNow = "no attack path has this id now: check it. The request is recorded, and applies if the path comes up"

// decidedPath is the listed path that a decision is about, and a warning when there is none. The
// decision is taken all the same: scripts write them ahead, and a path that is closed can come
// back. Before the first pass nothing is listed, which says nothing about this one.
func (v view) decidedPath(pathID string) (analyzer.AttackPath, string) {
	p, listed := findPath(v.latest(), pathID)
	if !listed && v.status().Passes > 0 {
		return p, notListedNow
	}
	return p, ""
}

// namesOn is the names of a path's nodes, entry first: what a decision about it is read by once
// the path is closed, when its id says nothing any more.
func namesOn(p analyzer.AttackPath) []string {
	var names []string
	for _, n := range p.Nodes {
		names = append(names, n.Name)
	}
	return names
}

// mayWrite reports whether the caller may perform an admin write (suppress,
// ticket, …). Writes are admin-only, but only when auth is enabled - in open/dev
// mode there is no RBAC, matching how the rest of the API behaves unauthenticated.
func (a *API) mayWrite(r *http.Request) bool {
	return !a.authEnabled() || auth.PrincipalFromContext(r.Context()).Role >= auth.RoleAdmin
}

// adminWritable is mayWrite for a request that asks for the write, and records a refusal.
// /auth/me only asks whether one would be taken: counted there, every page a viewer opened
// was a refused write.
func (a *API) adminWritable(r *http.Request) bool {
	if a.mayWrite(r) {
		return true
	}
	a.refused(r, "write_forbidden")
	return false
}

// refused counts the refusal of a caller who got past authentication and records who asked,
// and for what. The "api" record of the request cannot tell: it is written before the handler
// runs, the same for a write that happened and one that was refused.
func (a *API) refused(r *http.Request, reason string) {
	metrics.AuthDenied.WithLabelValues("api", reason).Inc()
	p := auth.PrincipalFromContext(r.Context())
	a.audit.Record(r.Context(), "auth.deny", p.Subject, p.Role.String(), p.Tenant, map[string]any{
		"reason": reason, "method": r.Method, "path": r.URL.Path, "remote": a.ips.Of(r),
	})
}

// orEmpty is a board with nothing on it as [], not null, on which a script that walks the list
// fails. The stores in the database return no list at all when there are no rows.
func orEmpty[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

// listSuppressions handles GET /suppressions - the triage board for the tenant
// (includes expired entries so lapsed decisions stay visible). Viewer is enough.
func (a *API) listSuppressions(w http.ResponseWriter, r *http.Request) {
	list, err := a.suppress.List(r.Context(), tenantOf(r.Context()))
	if err != nil {
		// Saying the store is unreachable beats returning an empty board: an analyst
		// would read that as "nothing is suppressed" and re-triage decisions they
		// already made.
		slog.Error("suppression store read failed", "err", err)
		writeJSONError(w, http.StatusServiceUnavailable, "suppression store unreachable - see the server log")
		return
	}
	if ids := a.scopedPathIDs(r.Context()); ids != nil {
		kept := make([]suppress.Record, 0, len(list))
		for _, rec := range list {
			if ids[rec.PathID] {
				kept = append(kept, rec)
			}
		}
		list = kept
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"suppressions": orEmpty(list),
		"persistent":   a.suppress.Persistent(),
	})
}

// putSuppression handles POST /suppressions - record or replace a triage decision
// for one attack path. Admin-only.
func (a *API) putSuppression(w http.ResponseWriter, r *http.Request) {
	if !a.adminWritable(r) {
		writeJSONError(w, http.StatusForbidden, "admin role required to suppress paths")
		return
	}
	var req suppressRequest
	if !decodeDecision(w, r, &req) {
		return
	}
	// Suppressing hides a path from the board. An app-scoped admin hiding another
	// team's finding is the sharp end of this endpoint, so the path has to be one the
	// caller can see.
	if !a.mayActOnPath(r.Context(), req.PathID) {
		writeJSONError(w, http.StatusNotFound, "attack path not found (or out of your scope)")
		return
	}

	path, warning := a.view(r.Context()).decidedPath(req.PathID)
	rec := suppress.Record{
		PathID:     req.PathID,
		Tenant:     tenantOf(r.Context()),
		Reason:     suppress.Reason(req.Reason),
		Owner:      req.Owner,
		Note:       req.Note,
		RouteNames: namesOn(path),
	}
	now := time.Now().UTC()
	switch {
	case req.TTLDays < 0 || req.TTLDays > maxTTLDays:
		writeJSONError(w, http.StatusBadRequest,
			fmt.Sprintf("ttlDays has to be from 1 to %d: leave it out for a suppression without an end", maxTTLDays))
		return
	case req.ExpiresAt != "":
		t, err := time.Parse(time.RFC3339, req.ExpiresAt)
		// A year has four digits in what is stored and in every answer. An offset can add one.
		if err != nil || !t.After(now) || t.UTC().Year() > 9999 {
			writeJSONError(w, http.StatusBadRequest,
				"expiresAt has to be a date to come, in RFC3339 as "+now.AddDate(0, 0, 30).Format(time.RFC3339)+": leave it out for a suppression without an end")
			return
		}
		rec.ExpiresAt = &t
	case req.TTLDays > 0:
		t := now.AddDate(0, 0, req.TTLDays)
		rec.ExpiresAt = &t
	}

	stored, err := a.suppress.Put(r.Context(), rec)
	if err != nil {
		// Validation failures (bad reason, missing owner/path) are client errors.
		switch {
		case errors.Is(err, suppress.ErrInvalidReason),
			errors.Is(err, suppress.ErrMissingOwner),
			errors.Is(err, suppress.ErrMissingPathID):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		default:
			notSaved(w, "could not persist suppression", err)
		}
		return
	}
	p := auth.PrincipalFromContext(r.Context())
	a.audit.Record(r.Context(), "suppress.put", p.Subject, p.Role.String(), p.Tenant, map[string]any{
		"path": stored.PathID, "reason": string(stored.Reason), "owner": stored.Owner,
	})
	writeJSON(w, http.StatusOK, struct {
		suppress.Record
		Warning string `json:"warning,omitempty"`
	}{stored, warning})
}

// deleteSuppression handles DELETE /suppressions/{pathID} - un-suppress a path,
// returning it to the active board. Admin-only.
func (a *API) deleteSuppression(w http.ResponseWriter, r *http.Request) {
	if !a.adminWritable(r) {
		writeJSONError(w, http.StatusForbidden, "admin role required to un-suppress paths")
		return
	}
	pathID := r.PathValue("pathID")
	if pathID == "" {
		writeJSONError(w, http.StatusBadRequest, "path id required")
		return
	}
	if !a.mayActOnPath(r.Context(), pathID) {
		writeJSONError(w, http.StatusNotFound, "attack path not found (or out of your scope)")
		return
	}
	if err := a.suppress.Delete(r.Context(), tenantOf(r.Context()), pathID); err != nil {
		notSaved(w, "could not delete suppression", err)
		return
	}
	p := auth.PrincipalFromContext(r.Context())
	a.audit.Record(r.Context(), "suppress.delete", p.Subject, p.Role.String(), p.Tenant, map[string]any{
		"path": pathID,
	})
	w.WriteHeader(http.StatusNoContent)
}

// notSaved answers a write that the store refused, which changed nothing. The reason, a full
// disk for one, is the operator's to read: it was in no log.
func notSaved(w http.ResponseWriter, msg string, err error) {
	slog.Error(msg, "err", err)
	writeJSONError(w, http.StatusInternalServerError, msg+": nothing has changed - see the server log")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
