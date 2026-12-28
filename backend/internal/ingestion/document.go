package ingestion

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Decode reads a report, which is one JSON document, into v.
//
// A json.Decoder stops after the first document. Of two reports in one file, as
// `cat a.json b.json` makes one, it read the first; the rest was lost, and the answer was
// that all had been taken. So anything after the document is an error.
func Decode(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	if err := dec.Decode(v); err != nil {
		return err
	}
	return NothingAfter(dec)
}

// NothingAfter is that rule for a caller that needs its own decoder.
func NothingAfter(dec *json.Decoder) error {
	_, err := dec.Token()
	if err == io.EOF {
		return nil
	}
	if err != nil && !errors.As(err, new(*json.SyntaxError)) {
		return err // the body could not be read to its end
	}
	return errors.New("something follows the first JSON document, and a report is one document; nothing of it was taken. " +
		"Send each report by itself")
}

// Document makes encoding/json read a collector's document into v, and refuse an object that
// has none of the fields the collector reads:
//
//	ingestion.Decode(r, ingestion.Document(&bundle, "clusters"))
//
// encoding/json passes over a field it does not know, so a document of another shape - the
// output of another command, the error a proxy answers with - was read as a report with
// nothing in it: accepted and, sent as a complete snapshot, believed when it seemed to say
// that everything was gone. The shape decides, never what the report holds: a field that is
// there and empty, or null, is a report that found nothing.
func Document(v any, fields ...string) json.Unmarshaler {
	return &document{into: v, fields: fields}
}

type document struct {
	into   any
	fields []string
}

func (d *document) UnmarshalJSON(raw []byte) error {
	its := false
	err := eachField(raw, func(name string) bool {
		its = slices.ContainsFunc(d.fields, func(f string) bool { return strings.EqualFold(f, name) })
		return !its
	})
	if err != nil {
		return err
	}
	if its {
		return json.Unmarshal(raw, d.into)
	}
	return fmt.Errorf("it has none of the fields this source reads (%s), so it is another document; nothing of it was taken",
		strings.Join(d.fields, ", "))
}

// eachField calls next with the name of each field of a JSON object, until it returns false.
// Case does not matter to encoding/json, so it must not to next.
func eachField(raw []byte, next func(name string) bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return errors.New("it is not a JSON object")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		if !next(key.(string)) {
			return nil
		}
		if err := dec.Decode(&passedOver{}); err != nil {
			return err
		}
	}
	return nil
}

// passedOver is a JSON value nobody needs.
type passedOver struct{}

func (*passedOver) UnmarshalJSON([]byte) error { return nil }
