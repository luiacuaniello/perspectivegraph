package terraform

import (
	"encoding/json"
	"testing"
)

// The AWS managed policies a plan may attach are read from a table in the code, and a
// document there that does not parse would be read as granting nothing - its error is not
// checked where it is used, and an AdministratorAccess that grants nothing turns a FAIL
// into a PASS. Every entry has to parse, and allow something, or deny everything.
func TestEveryAWSManagedPolicyInTheTableParses(t *testing.T) {
	if len(awsManaged) == 0 {
		t.Fatal("the table of AWS managed policies is empty")
	}
	for name, text := range awsManaged {
		var doc struct {
			Version   string `json:"Version"`
			Statement []struct {
				Effect    string `json:"Effect"`
				Action    any    `json:"Action"`
				NotAction any    `json:"NotAction"`
				Resource  any    `json:"Resource"`
			} `json:"Statement"`
		}
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			t.Errorf("%s does not parse: %v", name, err)
			continue
		}
		if doc.Version != "2012-10-17" || len(doc.Statement) == 0 {
			t.Errorf("%s: version %q, %d statement(s)", name, doc.Version, len(doc.Statement))
		}
		allows := false
		for _, st := range doc.Statement {
			if (st.Effect == "Allow" || name == "AWSDenyAll" && st.Effect == "Deny") && (st.Action != nil || st.NotAction != nil) && st.Resource != nil {
				allows = true
			}
		}
		if !allows {
			t.Errorf("%s allows nothing, and does not deny everything", name)
		}
	}
}
