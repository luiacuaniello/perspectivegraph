package ingestion

import "testing"

// A session is of the role its ARN names, less the path that role is under.
func TestASessionIsOfItsRole(t *testing.T) {
	for arn, role := range map[string]string{
		"arn:aws:sts::111122223333:assumed-role/deploy/ci-42":      "arn:aws:iam::111122223333:role/deploy",
		"arn:aws-us-gov:sts::111122223333:assumed-role/deploy/a/b": "arn:aws-us-gov:iam::111122223333:role/deploy",
		"arn:aws:sts::111122223333:assumed-role/deploy":            "arn:aws:iam::111122223333:role/deploy",
		"arn:aws:sts::111122223333:assumed-role/":                  "",
		"arn:aws:sts::111122223333:federated-user/ana":             "",
		"arn:aws:iam::111122223333:role/deploy":                    "",
		"arn:aws:iam::111122223333:role/assumed-role/deploy":       "",
		"111122223333": "",
		"*":            "",
	} {
		if got := RoleOfSession(arn); got != role {
			t.Errorf("the role of %s = %q, want %q", arn, got, role)
		}
	}
	for arn, less := range map[string]string{
		"arn:aws:iam::111122223333:role/deploy":           "arn:aws:iam::111122223333:role/deploy",
		"arn:aws:iam::111122223333:role/team/role/deploy": "arn:aws:iam::111122223333:role/deploy",
		"arn:aws:iam::111122223333:user/team/ana":         "arn:aws:iam::111122223333:user/team/ana",
	} {
		if got := WithoutPath(arn); got != less {
			t.Errorf("%s without its path = %q, want %q", arn, got, less)
		}
	}
}
