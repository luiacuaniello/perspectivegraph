package action

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
)

// mockGL is one merge request on GitLab.
type mockGL struct {
	mu                sync.Mutex
	notes             []glNote       // the id is the place, from 1
	events, hidden    map[int64]bool // those that GitLab wrote itself, and those that the token may not see
	silent            bool           // the answer does not say which page is next
	endless           bool           // it says that there is always one more
	gets, posts, puts int
}

func (m *mockGL) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if r.Header.Get("PRIVATE-TOKEN") == "" {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodGet:
			m.gets++
			notes := slices.Clone(m.notes)
			if r.URL.Query().Get("activity_filter") == "only_comments" {
				notes = slices.DeleteFunc(notes, func(n glNote) bool { return m.events[n.ID] })
			}
			if r.URL.Query().Get("sort") != "asc" {
				slices.Reverse(notes) // GitLab gives the newest first
			}
			notes, next := cutPage(notes, r)
			if m.endless {
				next = "2"
			}
			if !m.silent {
				w.Header().Set("X-Next-Page", next)
			}
			// What the token may not see goes out of the page when it is cut.
			_ = json.NewEncoder(w).Encode(slices.DeleteFunc(notes, func(n glNote) bool { return m.hidden[n.ID] }))
		case http.MethodPost:
			m.posts++
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			m.notes = append(m.notes, glNote{ID: int64(len(m.notes) + 1), Body: in["body"]})
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(m.notes[len(m.notes)-1])
		case http.MethodPut:
			m.puts++
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			id, _ := strconv.Atoi(path.Base(r.URL.Path))
			m.notes[id-1].Body = in["body"]
			_ = json.NewEncoder(w).Encode(m.notes[id-1])
		default:
			http.Error(w, "unexpected", http.StatusTeapot)
		}
	})
}

// cutPage is the page of a list that a request asks for, and the number of the next one, if any.
func cutPage[T any](all []T, r *http.Request) (page []T, next string) {
	n, _ := strconv.Atoi(r.URL.Query().Get("page"))
	per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	from, to := min((n-1)*per, len(all)), min(n*per, len(all))
	if to < len(all) {
		next = strconv.Itoa(n + 1)
	}
	return all[from:to], next
}

func TestGitLabCommenterCreateAndUpdate(t *testing.T) {
	mock := &mockGL{}
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()
	ctx := context.Background()

	c := NewGitLabCommenter(GitLabConfig{Token: "glpat-x", BaseURL: srv.URL, Allow: mustAllow(t, "acme/*")})

	c.pass(ctx, "default", []analyzer.AttackPath{samplePath(0.58)})
	if mock.posts != 1 || len(mock.notes) != 1 {
		t.Fatalf("expected 1 note created, posts=%d notes=%d", mock.posts, len(mock.notes))
	}
	if !strings.Contains(mock.notes[0].Body, "perspectivegraph:attack-path:ap-test-1") {
		t.Error("note missing marker")
	}

	// Cold-cache commenter with changed body must update via marker, not repost.
	c2 := NewGitLabCommenter(GitLabConfig{Token: "glpat-x", BaseURL: srv.URL, Allow: mustAllow(t, "acme/*")})
	c2.pass(ctx, "default", []analyzer.AttackPath{samplePath(0.42)})
	if mock.posts != 1 || mock.puts != 1 {
		t.Errorf("expected update not repost: posts=%d puts=%d", mock.posts, mock.puts)
	}
}

// The last comment says how many routes have none, and it is the last here too: a restart
// finds the comments as they were written, and writes none again.
func TestGitLabCommentsKeepTheirPlace(t *testing.T) {
	mock := &mockGL{}
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()
	for range 2 {
		c := NewGitLabCommenter(GitLabConfig{Token: "glpat-x", BaseURL: srv.URL, Allow: mustAllow(t, "acme/*")})
		c.pass(context.Background(), "default", routesOn(maxComments+1))
	}
	if mock.posts != maxComments || mock.puts != 0 {
		t.Errorf("%d comments made and %d written again, want %d and none", mock.posts, mock.puts, maxComments)
	}
}

// The engine finds its own comments on whatever page they are: a new text goes into them, also after a
// restart, and there are never more than ten. A page can be short though another follows, for GitLab
// cuts it first, and then takes out what the token may not see.
func TestGitLabCommentsAreFoundOnEveryPage(t *testing.T) {
	for _, tc := range []struct {
		what             string
		events, comments int
		hidden           int64
		silent           bool
	}{
		{"one is hidden from the token", 0, 130, 11, false},
		{"as many as GitLab takes", 0, 5000 - maxComments, 0, false},
		{"more events than comments", 6000, 5, 0, false},
		{"the answer does not say which page is next", 0, 130, 11, true},
	} {
		mock := &mockGL{events: map[int64]bool{}, hidden: map[int64]bool{tc.hidden: true}, silent: tc.silent}
		for id := range int64(tc.events + tc.comments) {
			mock.notes = append(mock.notes, glNote{ID: id + 1, Body: "a note"})
			mock.events[id+1] = id < int64(tc.events)
		}
		srv := httptest.NewServer(mock.handler())
		start := func() *Commenter {
			return NewGitLabCommenter(GitLabConfig{Token: "glpat-x", BaseURL: srv.URL, Allow: mustAllow(t, "acme/*")})
		}
		c := start()
		for pass := range 3 {
			if pass == 2 {
				c = start()
			}
			routes := routesOn(14)
			for i := range routes {
				routes[i].Score -= float64(pass) / 10
			}
			c.pass(context.Background(), "default", routes)
			if mock.posts != maxComments || mock.puts != pass*maxComments {
				t.Errorf("%s, pass %d: %d comments made and %d written again, want %d and %d", tc.what, pass, mock.posts, mock.puts, maxComments, pass*maxComments)
			}
		}
		srv.Close()
	}
}

// A server that always says there is another page is asked for as many as a merge request can have.
func TestAListOfCommentsThatDoesNotEndIsLeft(t *testing.T) {
	mock := &mockGL{endless: true}
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()
	c := NewGitLabCommenter(GitLabConfig{Token: "glpat-x", BaseURL: srv.URL, Allow: mustAllow(t, "acme/*")})
	c.pass(context.Background(), "default", routesOn(1))
	if mock.gets != maxCommentPages || mock.posts != 1 {
		t.Errorf("%d pages read and %d comments made, want %d and 1", mock.gets, mock.posts, maxCommentPages)
	}
}
