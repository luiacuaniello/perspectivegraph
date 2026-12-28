package ingestion

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// answered is what POST /ingest/events makes of a body.
func answered(t *testing.T, body string) (status int, text string, warnings []string, taken int) {
	t.Helper()
	pub := &capturingPublisher{}
	rec := do(NewServer(pub).Handler(), httptest.NewRequest(http.MethodPost, "/ingest/events", strings.NewReader(body)))
	var answer struct {
		Warnings []string `json:"warnings"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &answer)
	return rec.Code, rec.Body.String(), answer.Warnings, len(pub.got)
}

// A value that can never be right is refused, and the answer says where it is. It was taken
// with a 202: nobody reads the flag "true", 50 for 50% counted as a certainty, and a misspelt
// list was an event with nothing in it.
func TestEventsRefusesWhatCanNeverBeRight(t *testing.T) {
	const notEvents = "body must be an Event or array of Events: "
	node := func(properties string) string {
		return `{"source":"x","nodes":[{"id":"a","label":"Container"},{"id":"b","label":"LoadBalancer","name":"edge","properties":{` + properties + `}}]}`
	}
	edge := func(e string) string { return `{"source":"x","edges":[` + e + `]}` }
	for _, tc := range []struct{ name, body, want string }{
		{"a flag in quotes", node(`"internet_exposed":"true"`), `.nodes[1] ("edge"): internet_exposed is "true", and must be true or false, without quotes`},
		{"a flag as a number", node(`"crown_jewel":1`), `.nodes[1] ("edge"): crown_jewel is 1, and must be true or false`},
		{"no id", `{"nodes":[{"label":"Container","name":"web"}]}`, `.nodes[0] ("web"): it has no id`},
		{"an id of spaces", `{"nodes":[{"id":" ","label":"Container"}]}`, `.nodes[0] (""): it has no id`},
		{"an edge from nowhere", edge(`{"type":"HOSTS","to":"b","exploit_probability":1}`), `.edges[0] (HOSTS "" -> "b"): it has no from`},
		{"an edge to nowhere", edge(`{"type":"HOSTS","from":"a","exploit_probability":1}`), `.edges[0] (HOSTS "a" -> ""): it has no to`},
		{"a probability in percent", edge(`{"type":"HOSTS","from":"a","to":"b","exploit_probability":50}`),
			`.edges[0] (HOSTS "a" -> "b"): exploit_probability is 50, and must be between 0 and 1 (50% is 0.5)`},
		{"a probability below 0", edge(`{"type":"HOSTS","from":"a","to":"b","exploit_probability":-0.5}`), `exploit_probability is -0.5, and must be`},
		{"a probability in quotes", edge(`{"type":"HOSTS","from":"a","to":"b"},{"type":"HOSTS","from":"a","to":"b","exploit_probability":"0.5"}`),
			notEvents + `.edges[1]: json: cannot unmarshal string into Go struct field Edge.exploit_probability of type float64`},
		{"an id that is a number", `{"nodes":[{"id":5}]}`, notEvents + `.nodes[0]: json: cannot unmarshal number into Go struct field Node.id of type string`},
		{"misspelt lists", `{"source":"x","Nodez":[],"edgez":[]}`, notEvents + `it has neither nodes nor edges, and nothing reads "Nodez", "edgez"`},
		{"another document", `{"message":"Forbidden"}`, notEvents + `it has neither nodes nor edges, and nothing reads "message"`},
		{"an object of nothing", `{}`, notEvents + `it has none of the fields of an event`},
		{"null", `null`, notEvents + `it is not a JSON object`},
		{"one event of a list", `[{"source":"x"},` + node(`"kev":"yes"`) + `]`, `.[1].nodes[1] ("edge"): kev is "yes"`},
		{"one event of a list that is none", `[{"source":"x"},{"Nodez":[]}]`, notEvents + `.[1]: it has neither nodes nor edges`},
		{"a node of an event of a list", `[{"source":"x","nodes":[{"id":5}]}]`, notEvents + `.[0].nodes[0]: json: cannot unmarshal number`},
		{"a long value", node(`"kev":"` + strings.Repeat("x", 5000) + `"`), `kev is "` + strings.Repeat("x", 63) + `…, and must be`},
	} {
		status, text, _, taken := answered(t, tc.body)
		if status != http.StatusBadRequest || !strings.Contains(text, tc.want) || taken != 0 {
			t.Errorf("%s: %d %s, %d event(s) taken; want a 400 with %s", tc.name, status, text, taken, tc.want)
		}
	}
}

// What an event may leave out keeps its meaning, and what may be a slip is taken with a
// remark. The sender's own notes and a value that is not given are neither.
func TestEventsRemarksOnWhatMayBeASlip(t *testing.T) {
	const edge = `{"type":"HOSTS","from":"a","to":"b"`
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"nothing to say", `{"_comment":"mine","source":"x","Nodes":[{"id":"a","label":"Container","properties":{"crown_jewel":null,"team":"web"}}],"edges":[` + edge + `,"exploit_probability":0.5}]}`, nil},
		{"nothing at all", `{"source":"x"}`, nil},
		{"certain", `{"edges":[` + edge + `,"exploit_probability":1}]}`, nil},
		{"no probability", `[{"source":"x"},{"edges":[` + edge + `,"exploit_probability":1},` + edge + `},` + edge + `,"exploit_probability":0}]}]`,
			[]string{"2 of 3 edge(s) have no exploit_probability, or 0, and count as 0.01; the first is .[1].edges[1]"}},
		{"fields nobody reads", `[{"nodes":[],"edgez":[],"ref":1},{"nodes":[],"edgez":[]}]`, []string{`nothing reads the field(s) "edgez", "ref"`}},
	} {
		status, text, warnings, _ := answered(t, tc.body)
		if status != http.StatusAccepted || !slices.Equal(warnings, tc.want) || strings.Contains(text, "warnings") != (tc.want != nil) {
			t.Errorf("%s: %d %s, want it taken with %q", tc.name, status, text, tc.want)
		}
	}
}
