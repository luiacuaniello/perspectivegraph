package terraform_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each plan under testdata/gate is one Terraform would write, cut down to what its verdict
// rests on, in the folder of the verdict it is owed: clean, unknown or blocked. Its name says
// what it does. <name>.live.json beside it holds the feeds of the account it is read with, as
// with aws-region, and <name>.graph.json those the engine's graph was made of. One judged
// alone is owed the same with a read of a Region it has nothing in, which tells nothing of it.
func TestEachPlanGetsTheVerdictItIsOwed(t *testing.T) {
	plans, err := filepath.Glob(filepath.Join("testdata", "gate", "*", "*.json"))
	if err != nil || len(plans) == 0 {
		t.Fatalf("no plan to judge: %v", err)
	}
	for _, file := range plans {
		name, _ := strings.CutSuffix(file, ".json")
		if strings.HasSuffix(name, ".live") || strings.HasSuffix(name, ".graph") {
			continue // read with its plan
		}
		want := filepath.Base(filepath.Dir(file))
		t.Run(want+"/"+filepath.Base(name), func(t *testing.T) {
			plan, err := os.ReadFile(file) // #nosec G304 -- a file of testdata
			if err != nil {
				t.Fatal(err)
			}
			judge := func(how string, feeds map[string][]byte, live bool) {
				r := verdictFeeds(t, string(plan), feeds, live)
				got := "clean"
				switch {
				case len(r.Blocking) > 0:
					got = "blocked"
				case r.Incomplete != "":
					got = "unknown"
				}
				if got != want {
					t.Errorf("%s%s: routes %v, not known %q", got, how, routes(r), r.Incomplete)
				}
			}
			feeds, live := feedsOf(t, name+".live.json"), true
			if feeds == nil {
				feeds, live = feedsOf(t, name+".graph.json"), false
			}
			judge("", feeds, live)
			if feeds == nil {
				judge(" with another Region read", map[string][]byte{
					"cloudnet": []byte(`{"provider": "aws", "vpcs": [{"VpcId": "vpc-0far", "MainRouteTableId": "rtb-0far"}],
						"route_tables": [{"RouteTableId": "rtb-0far", "Routes": []}]}`),
					"apigateway": []byte(`{"region": "us-west-2", "rest_apis": [], "http_apis": []}`)}, true)
			}
		})
	}
}

// feedsOf reads the feeds a file holds, by their names, and nil where there is no such file.
func feedsOf(t *testing.T, file string) map[string][]byte {
	t.Helper()
	b, err := os.ReadFile(file) // #nosec G304 -- a file of testdata
	if os.IsNotExist(err) {
		return nil
	}
	held := map[string]json.RawMessage{}
	if err == nil {
		err = json.Unmarshal(b, &held)
	}
	if err != nil {
		t.Fatal(err)
	}
	feeds := make(map[string][]byte, len(held))
	for name, feed := range held {
		feeds[name] = feed
	}
	return feeds
}
