package aws

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Source is what NewFromConfig returns: the scheduler's connector contract plus the
// Mode() the wiring logs. Declared structurally rather than by importing the scheduler,
// so this package keeps depending only on the ontology - and it is an interface rather
// than *Connector because one account and several are different types with the same job.
type Source interface {
	Source() string
	Mode() string
	Collect(ctx context.Context) ([]ontology.Event, error)
}

// Config selects and configures the AWS connector's transport.
type Config struct {
	// Mode is "fixtures" (default, demo/test from local JSON) or "sdk" (live
	// AWS via aws-sdk-go-v2).
	Mode string
	// FixturesDir is the directory of describe-* JSON for fixtures mode.
	FixturesDir string
	// Region and RoleARN configure sdk mode: the AWS region and an optional
	// cross-account read-only role to assume (the "customer grants you a role"
	// agentless model).
	//
	// RoleARN accepts SEVERAL roles, comma-separated - one per account - because an
	// estate is rarely one account. The single-value and empty forms are untouched:
	// empty reads the ambient credentials' own account, one role reads that role's
	// account, and N roles read N accounts in one pass. Each account's assets are
	// qualified with the account id AWS reports for its credentials, so ids that
	// collide across accounts (i-…, sg-…) stay distinct. A role the engine has already,
	// as a pod on EKS does, need not trust itself (roleToRead).
	Region  string
	RoleARN string
	// Tap, when set, is handed each feed's raw JSON - the describe-* shapes themselves -
	// once its collector has parsed it, with the account it was read from. The gate reads
	// a Terraform plan's network against the account's, and the events alone no longer
	// say which instances use which security group. It is called for one feed at a time.
	Tap func(feed Feed, account string, raw []byte)
}

// NewFromConfig builds the AWS connector with the transport chosen by cfg.Mode:
// "fixtures" (local describe-* JSON, no credentials) or "sdk" (live AWS via
// aws-sdk-go-v2; read-only, optional cross-account AssumeRole).
func NewFromConfig(ctx context.Context, cfg Config) (Source, error) {
	switch cfg.Mode {
	case "sdk":
		if strings.Contains(cfg.Region, ",") {
			return nil, fmt.Errorf("the region is %q: one Region, not a list; the manual says how to send what runs in another", cfg.Region)
		}
		roles := splitARNs(cfg.RoleARN)
		if len(roles) <= 1 {
			// One account: the shape this connector has always had.
			if len(roles) == 1 {
				cfg.RoleARN = roles[0] // without the blanks around it
			}
			t, err := newSDK(ctx, cfg)
			if err != nil {
				return nil, err
			}
			c := New(t)
			c.tap = cfg.Tap
			return c, nil
		}
		multi := &multiConnector{}
		tap := cfg.Tap
		if tap != nil {
			var one sync.Mutex // several accounts are read at the same time
			tap = func(feed Feed, account string, raw []byte) {
				one.Lock()
				defer one.Unlock()
				cfg.Tap(feed, account, raw)
			}
		}
		for _, role := range roles {
			perAccount := cfg
			perAccount.RoleARN = role
			t, err := newSDK(ctx, perAccount)
			if err != nil {
				return nil, fmt.Errorf("account %s: %w", role, err)
			}
			c := New(t)
			c.role, c.tap = role, tap
			multi.accounts = append(multi.accounts, c)
		}
		return multi, nil
	case "", "fixtures":
		c := New(Fixtures(cfg.FixturesDir))
		c.tap = cfg.Tap
		// Fixtures is the default mode, so a Region and a role set without a mode end here.
		// A run that read nothing would count as a success, and its empty board would look
		// like a clean account. Said at each run, because the files may arrive later.
		c.nothing = fmt.Errorf("nothing is read: AWS_CONNECTOR_MODE is fixtures, and AWS_FIXTURES_DIR=%q holds neither "+
			"cloudnet-sample.json nor iam-sample.json; to read the account, set AWS_CONNECTOR_MODE=sdk", cfg.FixturesDir)
		return c, nil
	default:
		return nil, fmt.Errorf("unknown aws connector mode %q (want fixtures|sdk)", cfg.Mode)
	}
}
