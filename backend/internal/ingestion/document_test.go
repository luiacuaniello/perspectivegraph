package ingestion

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// A document is told by its fields, wherever they stand in it and whatever they hold.
func TestADocumentIsToldByItsFields(t *testing.T) {
	type bundle struct {
		Instances []struct {
			ID string `json:"id"`
		} `json:"instances"`
	}
	for _, tc := range []struct {
		name, doc, wantErr string
		want               int
	}{
		{"its field first", `{"instances":[{"id":"i-1"}],"other":1}`, "", 1},
		{"its field last", `{"other":{"instances":[]},"more":[1,{"a":[]}],"instances":[{"id":"i-1"},{"id":"i-2"}]}`, "", 2},
		{"in another case, as encoding/json reads it", `{"Instances":[{"id":"i-1"}]}`, "", 1},
		{"there and empty", `{"instances":[]}`, "", 0},
		{"there and null", `{"instances":null}`, "", 0},
		{"only inside something else", `{"Reservations":[{"instances":[{"id":"i-1"}]}]}`, "none of the fields this source reads (groups, instances)", 0},
		{"no field at all", `{}`, "none of the fields", 0},
		{"no object", `[{"instances":[]}]`, "not a JSON object", 0},
		{"null", `null`, "not a JSON object", 0},
		{"its field of another type", `{"instances":"i-1"}`, "cannot unmarshal string", 0},
		{"cut short", `{"instances":[{"id":"i-1"}`, "unexpected EOF", 0},
	} {
		var b bundle
		err := json.NewDecoder(strings.NewReader(tc.doc)).Decode(Document(&b, "groups", "instances"))
		if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.wantErr)
		}
		if len(b.Instances) != tc.want {
			t.Errorf("%s: read %d instances, want %d", tc.name, len(b.Instances), tc.want)
		}
	}
}

// A report is one document: what follows it is an error, unless it is only white space, and
// so is a body that could not be read to its end - which is not taken for a second document.
func TestAReportIsOneDocument(t *testing.T) {
	for _, tc := range []struct{ name, body, wantErr string }{
		{"alone", `{"a":1}`, ""},
		{"with an end of line", "{\"a\":1}\r\n \t\n", ""},
		{"two in one file", "{\"a\":1}\n{\"a\":2}\n", "something follows the first JSON document"},
		{"a second one cut short", `{"a":1}{"a":`, "something follows"},
		{"text after it", "{\"a\":1}\nFound 3 findings", "something follows"},
		{"a bracket too many", `{"a":1}}`, "something follows"},
		{"cut short itself", `{"a":1`, "unexpected EOF"},
	} {
		var v struct{ A int }
		err := Decode(strings.NewReader(tc.body), &v)
		if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.wantErr)
		}
	}
	tooLong := errors.New("http: request body too large")
	body := io.MultiReader(strings.NewReader(`{"a":1}`), iotest.ErrReader(tooLong))
	if err := Decode(body, new(any)); !errors.Is(err, tooLong) {
		t.Errorf("a body that fails after the document: err = %v, want the reader's", err)
	}
}
