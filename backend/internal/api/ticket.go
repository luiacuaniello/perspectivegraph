package api

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/history"
	"github.com/luiacuaniello/perspectivegraph/internal/ticket"
)

// ticketRequest is the POST /tickets body.
type ticketRequest struct {
	PathID string `json:"pathId"`
	Title  string `json:"title"`
	Owner  string `json:"owner"`
	Route  string `json:"route"`
}

// listedTicket is a ticket as the board has it. An open one has the state of its route too:
// nothing closes a ticket by itself, and the route leaves the attack paths when its fix works.
type listedTicket struct {
	ticket.Ticket
	RouteState      string     `json:"route_state,omitempty"` // open, resolved or unlisted; none before the first pass, or when the history cannot be read
	RouteResolvedAt *time.Time `json:"route_resolved_at,omitempty"`
}

// listTickets handles GET /tickets - the remediation work board for the tenant.
// Viewer is enough.
func (a *API) listTickets(w http.ResponseWriter, r *http.Request) {
	list, err := a.ticket.List(r.Context(), tenantOf(r.Context()))
	if err != nil {
		// An empty board read from a broken database looks like "no outstanding work",
		// and a team would open tickets that already exist.
		slog.Error("ticket store read failed", "err", err)
		writeJSONError(w, http.StatusServiceUnavailable, "ticket store unreachable - see the server log")
		return
	}
	v := a.view(r.Context())
	listed := map[string]bool{}
	for _, p := range v.latest() {
		listed[p.ID] = true
	}
	analyzed := v.status().Passes > 0
	var unread error // the history's, which is not asked again then: each question can take seconds
	board := []listedTicket{}
	for _, tk := range v.ownTickets(list) {
		row := listedTicket{Ticket: forAnswer(tk)}
		if tk.Status == ticket.StatusOpen && analyzed {
			row.RouteState = "open"
			if !listed[tk.PathID] {
				var rec history.PathRecord
				known := false
				if unread == nil {
					rec, known, unread = v.pathHistory(tk.PathID)
				}
				// A route that a likelier one hides is not listed either: the history has it as open.
				switch {
				case unread != nil:
					row.RouteState = ""
				case !known:
					row.RouteState = "unlisted"
				case !rec.Open:
					row.RouteState, row.RouteResolvedAt = "resolved", rec.ResolvedAt
				}
			}
		}
		board = append(board, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tickets":    board,
		"persistent": a.ticket.Persistent(),
		"dispatches": a.ticket.Dispatches(),
	})
}

// forAnswer leaves out what the store keeps for the engine's own use: the applications on the
// route, of which the caller's may be one among several.
func forAnswer(t ticket.Ticket) ticket.Ticket {
	t.Apps = nil
	return t
}

// createTicket handles POST /tickets - open an owned remediation ticket for a
// path (idempotent per open path: the answer says when there was one). Admin-only.
func (a *API) createTicket(w http.ResponseWriter, r *http.Request) {
	if !a.adminWritable(r) {
		writeJSONError(w, http.StatusForbidden, "admin role required to open tickets")
		return
	}
	var req ticketRequest
	if !decodeDecision(w, r, &req) {
		return
	}
	if !a.mayActOnPath(r.Context(), req.PathID) {
		writeJSONError(w, http.StatusNotFound, "attack path not found (or out of your scope)")
		return
	}
	there, had, err := a.ticket.OpenForPath(r.Context(), tenantOf(r.Context()), req.PathID)
	if err != nil {
		notSaved(w, "could not create ticket", err)
		return
	}
	t := ticket.Ticket{
		PathID: req.PathID,
		Tenant: tenantOf(r.Context()),
		Title:  req.Title,
		Owner:  req.Owner,
		Route:  req.Route,
	}
	path, warning := a.view(r.Context()).decidedPath(req.PathID)
	t.Apps = applications(graph.Snapshot{Nodes: path.Nodes})
	if t.Route == "" {
		t.Route = path.Route()
	}
	tk, err := a.ticket.Create(r.Context(), t)
	if err != nil {
		switch {
		case errors.Is(err, ticket.ErrMissingPathID), errors.Is(err, ticket.ErrMissingOwner):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		default:
			notSaved(w, "could not create ticket", err)
		}
		return
	}
	existing := had && there.ID == tk.ID // nothing was opened, and no record says it was
	if !existing {
		p := auth.PrincipalFromContext(r.Context())
		a.audit.Record(r.Context(), "ticket.create", p.Subject, p.Role.String(), p.Tenant, map[string]any{
			"id": tk.ID, "path": tk.PathID, "owner": tk.Owner,
		})
	}
	writeJSON(w, http.StatusOK, struct {
		ticket.Ticket
		Existing bool   `json:"existing,omitempty"`
		Warning  string `json:"warning,omitempty"`
	}{forAnswer(tk), existing, warning})
}

// closeTicket handles POST /tickets/{id}/close - mark the work done. Admin-only.
func (a *API) closeTicket(w http.ResponseWriter, r *http.Request) {
	if !a.adminWritable(r) {
		writeJSONError(w, http.StatusForbidden, "admin role required to close tickets")
		return
	}
	// Addressed by ticket id, not path id, so whose it is has to be looked up before the
	// mutation. Only for a scoped caller: an unrestricted one skips the read.
	id := r.PathValue("id")
	if v := a.view(r.Context()); v.restricted() {
		list, err := a.ticket.List(r.Context(), v.tenant)
		if err != nil {
			slog.Error("ticket store read failed", "err", err)
			writeJSONError(w, http.StatusServiceUnavailable, "ticket store unreachable - see the server log")
			return
		}
		if !slices.ContainsFunc(v.ownTickets(list), func(t ticket.Ticket) bool { return t.ID == id }) {
			writeJSONError(w, http.StatusNotFound, "ticket not found (or out of your scope)")
			return
		}
	}
	tk, err := a.ticket.Close(r.Context(), tenantOf(r.Context()), id)
	if err != nil {
		if errors.Is(err, ticket.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "ticket not found")
			return
		}
		notSaved(w, "could not close ticket", err)
		return
	}
	p := auth.PrincipalFromContext(r.Context())
	a.audit.Record(r.Context(), "ticket.close", p.Subject, p.Role.String(), p.Tenant, map[string]any{
		"id": tk.ID, "path": tk.PathID,
	})
	writeJSON(w, http.StatusOK, forAnswer(tk))
}
