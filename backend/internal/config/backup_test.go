package config

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// The backup service of the single-VM recipe. After a reboot Docker starts it before the
// database answers, so a dump that fails must not wait for the next day; and the dumps it keeps
// are counted, so a restart must not take one more.
func TestTheBackupRetriesSoonAndARestartTakesNoDump(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on this host to run the script with")
	}
	script := mustRead(t, repoRoot(t), "deploy", "backup", "pg-backup.sh")
	for _, c := range []struct {
		name   string
		hours  string        // BACKUP_HOURS
		newest time.Duration // the age of the newest dump; 0: there is none
		fails  int           // how many dumps fail before one succeeds
		want   []string
	}{
		{"the first start", "", 0, 0, []string{"wrote", "sleep 300", "sleep 300", "sleep 300"}},
		{"the database is not up yet", "", 0, 2, []string{"failed", "sleep 300", "failed", "sleep 600", "wrote", "sleep 300"}},
		{"it stays down", "1", 0, 9, []string{"failed", "sleep 300", "failed", "sleep 600", "failed", "sleep 1200",
			"failed", "sleep 2400", "failed", "sleep 3600", "failed", "sleep 3600"}},
		{"a restart, with a dump of today", "", 23 * time.Hour, 0, []string{"sleep 300", "sleep 300", "sleep 300"}},
		{"a dump is due", "", 25 * time.Hour, 0, []string{"wrote", "sleep 300", "sleep 300", "sleep 300"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			backups, password := filepath.Join(dir, "backups"), filepath.Join(dir, "password")
			if err := os.Mkdir(backups, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(password, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if c.newest > 0 {
				dump, then := filepath.Join(backups, "pg-graph-20200101T000000Z.dump"), time.Now().Add(-c.newest)
				if err := os.WriteFile(dump, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(dump, then, then); err != nil {
					t.Fatal(err)
				}
			}
			// Functions stand in for the two programs: the last sleep of the case ends the script.
			stubs := fmt.Sprintf(`tried=0 slept=0
pg_dump() {
	tried=$((tried + 1)); [ "$tried" -gt %d ] || return 1
	for a in "$@"; do case $a in --file=*) : >"${a#--file=}" ;; esac; done
}
sleep() { echo "sleep $1"; slept=$((slept + 1)); [ "$slept" -lt %d ] || exit 0; }
`, c.fails, strings.Count(strings.Join(c.want, " "), "sleep"))
			run := strings.NewReplacer("/backups", backups, "/run/secrets/postgres_password", password).Replace(script)
			cmd := exec.Command("sh", "-c", stubs+run)
			cmd.Env = append(os.Environ(), "BACKUP_HOURS="+c.hours)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if got := regexp.MustCompile(`wrote|failed|sleep \d+`).FindAllString(string(out), -1); !slices.Equal(got, c.want) {
				t.Errorf("the service did %q, want %q\n%s", got, c.want, out)
			}
		})
	}
}
