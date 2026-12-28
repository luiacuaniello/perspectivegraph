package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// multiConnector collects several AWS accounts as one source.
//
// A real estate is not one account, and the connector's shape - one transport, one set
// of credentials, one account - is right per account and wrong for the estate. Rather
// than teach the transport to be several accounts at once, this fans out over one
// connector per account and concatenates what they return. The scheduler above still
// sees a single "aws" source, so nothing downstream learns a new concept.
type multiConnector struct {
	accounts []*Connector
	first    int // the account the next pass begins with
}

// Mode reports the shared transport mode plus how many accounts are behind it, because
// "sdk" alone in a status endpoint does not tell an operator whether the second account
// they configured is actually being read.
func (m *multiConnector) Mode() string {
	if len(m.accounts) == 0 {
		return "sdk"
	}
	return fmt.Sprintf("%s x%d accounts", m.accounts[0].Mode(), len(m.accounts))
}

func (*multiConnector) Source() string { return "aws" }

// accountsAtOnce is how many accounts are read at the same time. One that takes all the time
// a pass has must not keep the others from being read.
const accountsAtOnce = 4

// Collect pulls every account. One account failing does not sink the rest: its error is
// joined, under the role it was read with, and the others' events are still returned, for the
// same reason a failed feed does not sink its siblings. An estate where one role has expired
// should lose that account's assets for a pass, not the whole picture.
//
// Each pass begins with the accounts the last one did not begin with. Where there are more
// slow ones than are read at once, the time runs out on others each time, not always on those
// at the end of the list.
func (m *multiConnector) Collect(ctx context.Context) ([]ontology.Event, error) {
	n, first := len(m.accounts), m.first
	m.first = (first + accountsAtOnce) % max(n, 1)
	evs, errs := make([][]ontology.Event, n), make([]error, n)
	atOnce(accountsAtOnce, n, func(i int) {
		i = (first + i) % n
		c := m.accounts[i]
		var err error
		if err = ctx.Err(); err == nil {
			evs[i], err = c.Collect(ctx)
		}
		if err != nil {
			errs[i] = fmt.Errorf("account %s: %w", c.role, err)
		}
	})
	return slices.Concat(evs...), errors.Join(errs...)
}

// atOnce calls do for 0 up to n, at most limit of them at a time, and returns when all are
// done.
func atOnce(limit, n int, do func(i int)) {
	var wg sync.WaitGroup
	free := make(chan struct{}, limit)
	for i := range n {
		free <- struct{}{}
		wg.Go(func() {
			defer func() { <-free }()
			do(i)
		})
	}
	wg.Wait()
}

// splitARNs parses the comma-separated role list. Empty entries are dropped rather than
// turned into "the current account", so a trailing comma or a copied-in blank cannot
// silently add a whole account's worth of assets to the pull.
func splitARNs(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
