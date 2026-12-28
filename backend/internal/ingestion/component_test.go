package ingestion

import (
	"testing"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// A package that Trivy and an SBOM write in two ways is one node. Two packages stay two, and
// an id that a scan gave before stays: a decision on a route through it would be lost.
func TestAPackageIsOneHoweverItIsWritten(t *testing.T) {
	type pkg struct{ name, version, purl string }
	id := func(p pkg) string { return ComponentID(ontology.LabelLibrary, p.name, p.version, p.purl) }
	for _, tc := range []struct {
		scan, sbom pkg
		one        bool
	}{
		{pkg{"typing_extensions", "4.8.0", "pkg:pypi/typing-extensions@4.8.0"}, pkg{"typing-extensions", "4.8.0", "pkg:pypi/typing-extensions@4.8.0"}, true},
		{pkg{"ruamel.yaml", "0.17.21", "pkg:pypi/ruamel.yaml@0.17.21"}, pkg{"ruamel-yaml", "0.17.21", "pkg:pypi/ruamel-yaml@0.17.21"}, true},
		{pkg{"stdlib", "v1.21.0", "pkg:golang/stdlib@v1.21.0"}, pkg{"stdlib", "go1.21.0", "pkg:golang/stdlib@1.21.0"}, true},
		{pkg{"stdlib", "1.21.0", ""}, pkg{"stdlib", "go1.21.0", "pkg:golang/stdlib@1.21.0"}, true}, // an older Trivy
		{pkg{"typing_extensions", "4.8.0", "pkg:pypi/typing-extensions@4.8.0"}, pkg{"typing-extensions", "4.9.0", "pkg:pypi/typing-extensions@4.9.0"}, false},
		{pkg{"lodash.merge", "4.6.2", "pkg:npm/lodash.merge@4.6.2"}, pkg{"lodash-merge", "4.6.2", "pkg:npm/lodash-merge@4.6.2"}, false},
	} {
		if one := id(tc.scan) == id(tc.sbom); one != tc.one {
			t.Errorf("%v and %v are one package: %v, want %v", tc.scan, tc.sbom, one, tc.one)
		}
	}
	for _, p := range []pkg{
		{"stdlib", "v1.21.0", "pkg:golang/stdlib@v1.21.0"},
		{"golang.org/x/net", "v0.17.0", "pkg:golang/golang.org/x/net@v0.17.0"},
		{"python-multipart", "0.0.6", "pkg:pypi/python-multipart@0.0.6"},
		{"Flask-Cors", "3.0.10", "pkg:pypi/flask-cors@3.0.10"},
		{"typing_extensions", "4.8.0", ""},
	} {
		if got, want := id(p), ontology.NewID(ontology.LabelLibrary, p.name, p.version); got != want {
			t.Errorf("%v is %s, and was %s", p, got, want)
		}
	}
}

// A scanner names some packages with their namespace: Trivy reports Log4j as
// org.apache.logging.log4j:log4j-core, where an SBOM component says log4j-core and keeps
// the group in its PURL. Reading the PURL the scanner's way is what lets the two meet.
func TestScannerNameReadsThePURLAsTrivyNamesThePackage(t *testing.T) {
	for purl, want := range map[string]string{
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1":                  "org.apache.logging.log4j:log4j-core",
		"pkg:maven/org.springframework/spring-beans@5.3.16?type=jar":            "org.springframework:spring-beans",
		"pkg:npm/%40babel/traverse@7.23.2":                                      "@babel/traverse",
		"pkg:npm/lodash@4.17.20":                                                "lodash",
		"pkg:golang/github.com/gorilla/websocket@v1.5.0":                        "github.com/gorilla/websocket",
		"pkg:composer/guzzlehttp/guzzle@7.4.0":                                  "guzzlehttp/guzzle",
		"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12":   "libssl3",
		"pkg:apk/alpine/busybox@1.36.1-r5?arch=x86_64":                          "busybox",
		"pkg:pypi/django@4.2.0":                                                 "django",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1#META-INF/x.class": "org.apache.logging.log4j:log4j-core",
		"":           "",
		"not-a-purl": "",
		"pkg:maven":  "",
	} {
		if got := ScannerName(purl); got != want {
			t.Errorf("ScannerName(%q) = %q, want %q", purl, got, want)
		}
	}
}

// The Region of a resource is read from what the export carries: its ARN, or the
// availability zone an instance runs in. A global resource has none.
func TestRegionOfAResource(t *testing.T) {
	for arn, want := range map[string]string{
		"arn:aws:rds:eu-west-1:111111111111:db:prod-db":                                         "eu-west-1",
		"arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/web-alb/0123abcd": "us-east-1",
		"arn:aws-us-gov:rds:us-gov-west-1:111111111111:db:x":                                    "us-gov-west-1",
		"arn:aws:iam::111111111111:role/ops":                                                    "",
		"arn:aws:s3:::customer-exports":                                                         "",
		"prod-db":                                                                               "",
	} {
		if got := RegionFromARN(arn); got != want {
			t.Errorf("RegionFromARN(%q) = %q, want %q", arn, got, want)
		}
	}
	for zone, want := range map[string]string{
		"eu-west-1a": "eu-west-1", "us-gov-west-1b": "us-gov-west-1", "us-west-2-lax-1a": "us-west-2-lax-1", "": "", "eu-west-1": "",
	} {
		if got := RegionFromZone(zone); got != want {
			t.Errorf("RegionFromZone(%q) = %q, want %q", zone, got, want)
		}
	}
}
