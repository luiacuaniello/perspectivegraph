package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/compliance"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// signExport stamps the detached-signature headers on an export response when an
// export signer is configured. Must be called before the body is written.
func (a *API) signExport(w http.ResponseWriter, body []byte) {
	if a.exportSigner.Enabled() {
		w.Header().Set("X-PerspectiveGraph-Signature", a.exportSigner.Sign(body))
		w.Header().Set("X-PerspectiveGraph-PublicKey", a.exportSigner.PublicKeyB64())
	}
}

// exportPubKey serves the Ed25519 public key consumers use to verify a signed
// export. Open (the key is public); 404 when export signing is disabled.
func (a *API) exportPubKey(w http.ResponseWriter, _ *http.Request) {
	if !a.exportSigner.Enabled() {
		http.Error(w, "export signing is not enabled", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"algorithm":  "ed25519",
		"public_key": a.exportSigner.PublicKeyB64(),
	})
}

// enrichment is one SIEM enrichment record: an asset that sits on a critical
// attack path, with the risk context a SIEM uses to prioritize alerts about it
// ("this host is on 3 critical paths, KEV present"). The shape is flat on
// purpose so Splunk/Elastic/Sentinel can index and correlate it directly; the decisions
// alone are objects, one for each suppressed path.
type enrichment struct {
	Schema           string   `json:"@schema"`
	Tenant           string   `json:"tenant"`
	AssetID          string   `json:"asset_id"`
	AssetName        string   `json:"asset_name"`
	Label            string   `json:"label"`
	OnCriticalPath   bool     `json:"on_critical_path"`
	PathCount        int      `json:"path_count"`
	MaxPathScore     float64  `json:"max_path_score"`
	RuntimeConfirmed bool     `json:"runtime_confirmed"`
	KEV              bool     `json:"kev"`         // the asset is a known-exploited weakness
	KEVOnPath        bool     `json:"kev_on_path"` // one is on a path through the asset
	InternetExposed  bool     `json:"internet_exposed"`
	CrownJewel       bool     `json:"crown_jewel"`
	PathIDs          []string `json:"path_ids"`
	// Entries is how an attack gets in on the paths through the asset, each way once.
	Entries []analyzer.Entry `json:"entries"`
	// Suppressed is true when the team has taken every path through the asset off the board.
	// Suppressions says which of them it has, and why; the fields above count them all.
	Suppressed   bool          `json:"suppressed"`
	Suppressions []suppression `json:"suppressions,omitempty"`
}

// suppression is the decision on one path, as the records of its assets carry it.
type suppression struct {
	PathID    string          `json:"path_id"`
	Reason    suppress.Reason `json:"reason"`
	Owner     string          `json:"owner"`
	ExpiresAt *time.Time      `json:"expires_at,omitempty"`
}

// analysed is the analysis an export is made from. While there is none it answers 503 and
// returns false: the file would say, signed, that an environment nobody has read has no
// attack path - before the first scan, before the first pass after a start, and for a token
// whose tenant or applications are misspelt.
func (a *API) analysed(w http.ResponseWriter, v view) (st analyzer.Status, ok bool) {
	st = v.status()
	ok = st.Passes > 0 && st.Assets != 0
	// The caller's part can be empty where the tenant's graph is not. A pass that does not say
	// how many assets it read is no reason to refuse: the graph says whether there are any.
	if ok && (v.restricted() || st.Assets < 0) {
		snap, err := v.snapshot()
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "the graph cannot be read")
			return st, false
		}
		ok = len(snap.Nodes) > 0
	}
	if !ok {
		of := fmt.Sprintf("tenant %q", v.tenant)
		if v.restricted() {
			of += " and the applications your token is limited to (" + strings.Join(v.apps, ", ") + ")"
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"code": "not_analysed",
			"error": "nothing has been analysed yet for " + of + ": no data has arrived, or its first analysis has not finished"})
		return st, false
	}
	if st.Assets > 0 {
		w.Header().Set("X-PerspectiveGraph-AssetsRead", strconv.Itoa(st.Assets))
	}
	w.Header().Set("X-PerspectiveGraph-AnalysedAt", st.AnalyzedAt.UTC().Format(time.RFC3339))
	return st, true
}

// notAllClear says in a header why an export without an open path is not an all-clear, and
// returns it. The SIEM feed has no other place for it: without a path it is an empty body.
func (a *API) notAllClear(w http.ResponseWriter, v view, paths []analyzer.AttackPath, suppressed map[string]suppress.Record) (why string, ok bool) {
	why, err := v.notAllClear(paths, suppressed)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "the graph cannot be read")
		return "", false
	}
	if why != "" {
		w.Header().Set("X-PerspectiveGraph-NotAllClear", why)
	}
	return why, true
}

// exportNDJSON streams one enrichment record per asset on a critical path, as
// newline-delimited JSON - the format Splunk HEC / Elastic / Sentinel ingest.
// Scoped to the caller's tenant; auth-gated like the GraphQL endpoint.
func (a *API) exportNDJSON(w http.ResponseWriter, r *http.Request) {
	v := a.view(r.Context())
	if _, ok := a.analysed(w, v); !ok {
		return
	}
	suppressed, err := v.suppressions()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "the suppressions cannot be read")
		return
	}
	paths := v.latest()
	if _, ok := a.notAllClear(w, v, paths, suppressed); !ok {
		return
	}
	records := buildEnrichment(v.tenant, paths, suppressed)

	// Exporting streams the whole attack map out of the tool - audit who did it.
	a.auditView(r.Context(), "export.ndjson", map[string]any{"assets": len(records), "paths": len(paths)})

	// Buffer so the body can be signed (the signature header must precede it).
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, rec := range records {
		if err := enc.Encode(rec); err != nil {
			http.Error(w, "encode export", http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	a.signExport(w, buf.Bytes())
	_, _ = w.Write(buf.Bytes())
}

// exportOSCAL returns the tenant's attack-path posture as a NIST OSCAL 1.1.2
// assessment-results document - the artifact GRC tooling and auditors consume.
// Same tenant scoping + auth as the GraphQL endpoint.
func (a *API) exportOSCAL(w http.ResponseWriter, r *http.Request) {
	v := a.view(r.Context())
	st, ok := a.analysed(w, v)
	if !ok {
		return
	}
	suppressed, err := v.suppressions()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "the suppressions cannot be read")
		return
	}
	paths := v.latest()
	why, ok := a.notAllClear(w, v, paths, suppressed)
	if !ok {
		return
	}
	doc := compliance.Build(compliance.Assessment{Tenant: v.tenant, Apps: v.apps, Paths: paths,
		Assets: max(st.Assets, 0), AnalyzedAt: st.AnalyzedAt, Suppressed: suppressed, NotAllClear: why}, time.Now())

	a.auditView(r.Context(), "export.oscal", map[string]any{"paths": len(paths)})

	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		http.Error(w, "encode export", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="perspectivegraph-oscal.json"`)
	a.signExport(w, body)
	_, _ = w.Write(body)
}

func buildEnrichment(tenant string, paths []analyzer.AttackPath, suppressed map[string]suppress.Record) []enrichment {
	byID := map[string]*enrichment{}
	for _, p := range paths {
		decided, off := suppressed[p.ID]
		isKEV := func(n ontology.Node) bool { return n.Label == ontology.LabelCVE && n.Bool(ontology.PropKEV) }
		kev := slices.ContainsFunc(p.Nodes, isKEV)
		for _, n := range p.Nodes {
			rec := byID[n.ID]
			if rec == nil {
				rec = &enrichment{
					Schema: "perspectivegraph.enrichment.v1", Tenant: tenant,
					AssetID: n.ID, AssetName: n.Name, Label: string(n.Label),
					OnCriticalPath:  true,
					InternetExposed: n.InternetExposed(),
					CrownJewel:      n.Bool(ontology.PropCrownJewel),
					KEV:             isKEV(n),
				}
				byID[n.ID] = rec
			}
			rec.PathCount++
			rec.PathIDs = append(rec.PathIDs, p.ID)
			if in := p.Entry(); !slices.Contains(rec.Entries, in) {
				rec.Entries = append(rec.Entries, in)
			}
			if off {
				rec.Suppressions = append(rec.Suppressions, suppression{PathID: p.ID, Reason: decided.Reason, Owner: decided.Owner, ExpiresAt: decided.ExpiresAt})
			}
			if p.Score > rec.MaxPathScore {
				rec.MaxPathScore = p.Score
			}
			if p.RuntimeConfirmed {
				rec.RuntimeConfirmed = true
			}
			if kev {
				rec.KEVOnPath = true
			}
		}
	}

	out := make([]enrichment, 0, len(byID))
	for _, rec := range byID {
		rec.Suppressed = len(rec.Suppressions) == rec.PathCount
		slices.Sort(rec.Entries)
		out = append(out, *rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MaxPathScore != out[j].MaxPathScore {
			return out[i].MaxPathScore > out[j].MaxPathScore
		}
		return out[i].AssetID < out[j].AssetID
	})
	return out
}
