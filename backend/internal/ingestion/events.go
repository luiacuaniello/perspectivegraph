package ingestion

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// readEvents reads the body of /ingest/events: one event, or a list of them. Somebody wrote
// them, or a script did, and no collector put them in order. So what can never be right is an
// error that names the element by its path in the body, as jq writes it. Taken all the same,
// as it was, it did nothing, and only the route that never showed told.
func readEvents(body []byte, notes *Notes) ([]ontology.Event, error) {
	raws, list := []json.RawMessage{body}, bytes.HasPrefix(bytes.TrimSpace(body), []byte("["))
	if list {
		raws = nil
		if err := json.Unmarshal(body, &raws); err != nil {
			return nil, notEvents("", err)
		}
	}
	events := make([]ontology.Event, len(raws))
	var unread []string
	edges, unweighted, first := 0, 0, ""
	for i, raw := range raws {
		at, ev := "", &events[i]
		if list {
			at = fmt.Sprintf(".[%d]", i)
		}
		if err := json.Unmarshal(raw, ev); err != nil {
			element, err := misread(raw, err)
			return nil, notEvents(at+element, err)
		}
		others, err := otherFields(raw)
		if err != nil {
			return nil, notEvents(at, err)
		}
		if err := ontology.ValidateValues(*ev); err != nil {
			return nil, fmt.Errorf("%s%w", at, err)
		}
		unread, edges = append(unread, others...), edges+len(ev.Edges)
		for j, e := range ev.Edges {
			if e.ExploitProbability != 0 {
				continue
			}
			if unweighted++; unweighted == 1 {
				first = fmt.Sprintf("%s.edges[%d]", at, j)
			}
		}
	}
	if len(unread) > 0 {
		notes.Warn("nothing reads the field(s) %s", Quoted(unread))
	}
	if unweighted > 0 {
		notes.Warn("%d of %d edge(s) have no exploit_probability, or 0, and count as 0.01; the first is %s", unweighted, edges, first)
	}
	return events, nil
}

func notEvents(path string, err error) error {
	if path != "" {
		path += ": "
	}
	return fmt.Errorf("body must be an Event or array of Events: %s%w", path, err)
}

// misread finds the node or the edge that an error of reading an event is about: the error
// names the field, and not which of them it is in.
func misread(raw []byte, err error) (string, error) {
	var parts struct{ Nodes, Edges []json.RawMessage }
	_ = json.Unmarshal(raw, &parts)
	for i, n := range parts.Nodes {
		if err := json.Unmarshal(n, new(ontology.Node)); err != nil {
			return fmt.Sprintf(".nodes[%d]", i), err
		}
	}
	for i, e := range parts.Edges {
		if err := json.Unmarshal(e, new(ontology.Edge)); err != nil {
			return fmt.Sprintf(".edges[%d]", i), err
		}
	}
	return "", err
}

// eventFields are the names of an event's fields in JSON.
var eventFields = func() []string {
	var names []string
	for _, f := range reflect.VisibleFields(reflect.TypeFor[ontology.Event]()) {
		if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); name != "-" {
			names = append(names, name)
		}
	}
	return names
}()

// otherFields lists the fields of an event that nobody reads. With neither nodes nor edges
// they are why it seems empty - a misspelt list, or another document - and are an error. One
// whose name starts with "_", as in "_comment", is a note of the sender's own.
func otherFields(raw []byte) ([]string, error) {
	its, others := map[string]bool{}, []string(nil)
	err := eachField(raw, func(name string) bool {
		i := slices.IndexFunc(eventFields, func(f string) bool { return strings.EqualFold(f, name) })
		switch {
		case i >= 0:
			its[eventFields[i]] = true
		case !strings.HasPrefix(name, "_"):
			others = append(others, name)
		}
		return true
	})
	switch {
	case err != nil:
		return nil, err
	case len(others) > 0 && !its["nodes"] && !its["edges"]:
		return nil, fmt.Errorf("it has neither nodes nor edges, and nothing reads %s", Quoted(others))
	case len(its) == 0:
		return nil, errors.New("it has none of the fields of an event")
	}
	return others, nil
}
