package history

import (
	"bytes"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
)

// failingSealer refuses to seal while broken is set, as a key that cannot be used would.
type failingSealer struct{ broken bool }

func (s *failingSealer) Seal(b []byte) ([]byte, error) {
	if s.broken {
		return nil, errors.New("the key cannot be used")
	}
	return b, nil
}
func (s *failingSealer) Open(b []byte) ([]byte, error) { return b, nil }
func (s *failingSealer) Enabled() bool                 { return false }

// A history file that cannot be saved - a full disk, a sealer that fails - used to be
// skipped without a word: every change since the last save was lost at the next restart,
// and nothing said why. A failed save is now logged, as the database store logs a failed
// write, and the history stays in memory; the next save that succeeds writes all of it,
// since the file is rewritten whole.
func TestAFailedSaveIsLoggedAndTheNextOneCatchesUp(t *testing.T) {
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	path := filepath.Join(t.TempDir(), "history.json")
	sealer := &failingSealer{broken: true}
	s, err := New(path, WithSealer(sealer))
	if err != nil {
		t.Fatal(err)
	}
	s.ObservePass("acme", obs("p1"), 10)
	if !strings.Contains(logged.String(), "history: saving the history file failed") ||
		!strings.Contains(logged.String(), "the key cannot be used") {
		t.Fatalf("a failed save was not logged with its cause: %q", logged.String())
	}

	sealer.broken = false
	s.ObservePass("acme", obs("p1", "p2"), 20)
	back, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"p1", "p2"} {
		if _, ok, _ := back.Get("acme", id); !ok {
			t.Errorf("%s is missing after the save that succeeded: it did not catch up", id)
		}
	}
}
