package graph

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/luiacuaniello/perspectivegraph/internal/tenant"
)

// DefaultTenant is the tenant a single-tenant deployment (and any event with no
// tenant) maps to.
const DefaultTenant = tenant.Default

// StoreFactory creates the backing store for a tenant (e.g. an Apache AGE graph
// named per-tenant, or a fresh in-memory store).
type StoreFactory func(ctx context.Context, tenant string) (Store, error)

// Manager owns one VersionedStore per tenant, created lazily on first use so a
// tenant's data is isolated in its own graph. It is safe for concurrent use.
type Manager struct {
	factory StoreFactory

	mu     sync.RWMutex
	stores map[string]*VersionedStore
}

// NewManager returns a manager and eagerly instantiates the default tenant so
// the analyzer and API have something to serve out of the box.
func NewManager(ctx context.Context, factory StoreFactory) (*Manager, error) {
	m := &Manager{factory: factory, stores: map[string]*VersionedStore{}}
	if _, err := m.For(ctx, DefaultTenant); err != nil {
		return nil, err
	}
	return m, nil
}

// For returns the store for a tenant, creating it on first reference. An empty
// tenant resolves to the default tenant.
func (m *Manager) For(ctx context.Context, tenant string) (*VersionedStore, error) {
	tenant = NormalizeTenant(tenant)

	m.mu.RLock()
	s := m.stores[tenant]
	m.mu.RUnlock()
	if s != nil {
		return s, nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.stores[tenant]; s != nil { // double-check after acquiring write lock
		return s, nil
	}
	inner, err := m.factory(ctx, tenant)
	if err != nil {
		return nil, err
	}
	vs := NewVersionedStore(inner)
	m.stores[tenant] = vs
	return vs, nil
}

// Open opens the store of every tenant named, as For does, and stops at the first that
// fails. Startup opens the tenants the configuration names with it: a tenant opened only
// at its first write was not analysed until then, and the API served it as an empty
// graph - so after every restart its board read "no attack paths" over a full graph.
func (m *Manager) Open(ctx context.Context, tenants ...string) error {
	for _, t := range tenants {
		if _, err := m.For(ctx, t); err != nil {
			return fmt.Errorf("tenant %q: %w", NormalizeTenant(t), err)
		}
	}
	return nil
}

// Lookup returns a tenant's store if it already exists, and never creates one.
//
// Reads go through here. A tenant used to be created by the first reference of any
// kind, so an SSO user whose token named a tenant nobody had configured created a graph
// and a store just by opening the dashboard - and with it the analyzer loop that tenant
// would get. Writes are bounded by configuration (the ingest secrets name the tenants
// that may write); reads now do not add to that.
func (m *Manager) Lookup(tenant string) (*VersionedStore, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.stores[NormalizeTenant(tenant)]
	return s, s != nil
}

// Tenants lists the instantiated tenants, sorted.
func (m *Manager) Tenants() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.stores))
	for t := range m.stores {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Close closes every tenant store.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var firstErr error
	for _, s := range m.stores {
		if err := s.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// NormalizeTenant lowercases and reduces a tenant id to [a-z0-9_], so it is safe
// to embed in a graph/index name; empty → DefaultTenant. It is tenant.Normalize, the one
// spelling every store keys a tenant by.
func NormalizeTenant(t string) string { return tenant.Normalize(t) }
