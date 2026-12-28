// Package falco converts Falco runtime alerts into ontology events.
//
// Falco watches kernel syscalls (via eBPF) and fires when a container does
// something suspicious at runtime - spawning a shell, opening an unexpected
// socket, writing to a sensitive path. PerspectiveGraph turns each alert into a
// runtime annotation on the affected Container node (runtime_alert=true). The
// analyzer then flags any attack path that traverses such a node as *actively
// confirmed* rather than merely theoretical, which is what should jump the
// queue for a responder - for as long as the alert is recent (graph.SetAlertWindow).
//
// Input may be a single Falco JSON alert, a JSON array, or newline-delimited
// JSON (as emitted by `falco -o json_output=true` or falcosidekick).
package falco

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

type alert struct {
	Hostname     string         `json:"hostname"` // the machine Falco runs on
	Rule         string         `json:"rule"`
	Priority     string         `json:"priority"`
	Output       string         `json:"output"`
	Time         string         `json:"time"`
	OutputFields map[string]any `json:"output_fields"`
}

type Collector struct{}

func New() *Collector             { return &Collector{} }
func (*Collector) Source() string { return "falco" }

func (c *Collector) Parse(r io.Reader, opts ingestion.Options) ([]ontology.Event, error) {
	alerts, err := decode(r)
	if err != nil {
		return nil, err
	}
	if len(alerts) > 0 && !slices.ContainsFunc(alerts, func(a alert) bool { return a.Rule != "" || a.Output != "" || a.OutputFields != nil }) {
		return nil, errors.New("decode falco alert: it has no rule, output or output_fields, so it is another document; nothing of it was taken")
	}

	// One node per affected container; keep its latest alert.
	containers := map[string]ontology.Node{}
	kept := map[string]alert{}
	nameless := 0
	for _, a := range alerts {
		name := fieldStr(a.OutputFields, "container.name")
		if name == "" {
			name = fieldStr(a.OutputFields, "container.id")
		}
		pod, ns := fieldStr(a.OutputFields, "k8s.pod.name"), fieldStr(a.OutputFields, "k8s.ns.name")
		if name == "" && pod == "" {
			continue // not a container-scoped alert
		}
		// In Kubernetes the alert belongs to the pod, keyed as the cluster dump keys it -
		// namespace/pod, in the cluster named with ?cluster= - so it lands on the workload
		// the dump describes and marks the routes through it. It used to be keyed by the
		// container's own name, which the dump never uses: the alert sat on a node of its
		// own and no route through the pod was ever runtime-confirmed. Outside Kubernetes
		// the container's name is all there is.
		label, containerID := ontology.LabelContainer, fieldStr(a.OutputFields, "container.id")
		id, nodeName := ontology.NewID(label, name), name
		if pod != "" && ns != "" {
			id, nodeName = ingestion.KubeID(label, opts.Cluster, ns+"/"+pod), pod
		} else if containerID == "host" || containerID == "" && name == "host" {
			// So Falco calls what runs in no container. It is an alert of the machine, and
			// "host" is the word for it on every machine.
			if a.Hostname != "" {
				label, nodeName = ontology.LabelVirtualMachine, a.Hostname
				id = ingestion.KubeID(label, opts.Cluster, a.Hostname)
			} else {
				nameless++
			}
		}

		incoming := ontology.Node{
			ID:    id,
			Label: label,
			Name:  nodeName,
			Properties: map[string]any{
				"container_name": name,
				"k8s_pod":        fieldStr(a.OutputFields, "k8s.pod.name"),
				"k8s_ns":         fieldStr(a.OutputFields, "k8s.ns.name"),
			},
		}
		if a.counts() {
			incoming.Properties[ontology.PropRuntimeAlert] = true
			incoming.Properties[ontology.PropRuntimeAlertAt] = a.Time // read, and checked, where it is stored
			incoming.Properties[ontology.PropRuntimeRule] = a.Rule
			incoming.Properties[ontology.PropRuntimePriority] = a.Priority
			incoming.Properties["runtime_output"] = a.Output
			incoming.Properties["proc_cmdline"] = fieldStr(a.OutputFields, "proc.cmdline")
		}
		if ref := imageRef(a.OutputFields); ref != "" {
			incoming.Properties[ontology.PropImageRef] = ref // lets the resolver link to the scanned image
		}
		if cur, ok := kept[id]; !ok || a.instead(cur) {
			containers[id], kept[id] = incoming, a
		}
	}

	if nameless > 0 {
		opts.Notes.Warn(`%d alert(s) of a machine do not say which, as Falco's "hostname" does: they are on "host", with those of every other machine`, nameless)
	}

	nodes := make([]ontology.Node, 0, len(containers))
	for _, n := range containers {
		nodes = append(nodes, n)
	}

	return []ontology.Event{{
		Source:     c.Source(),
		Kind:       ontology.KindRuntime,
		ObservedAt: time.Now().UTC(),
		Nodes:      nodes,
	}}, nil
}

// counts reports whether the alert marks its container. Informational and Debug are Falco's
// levels for a log; its rules for what an attacker does, a shell in a container among them,
// start at Notice.
func (a alert) counts() bool {
	switch strings.ToLower(a.Priority) {
	case "informational", "info", "debug":
		return false
	}
	return true
}

// instead reports whether a is kept in place of b, another alert on the same container: one
// that counts before one that does not, then the later - without a time it fired just now -
// and of two that fired together the more severe.
func (a alert) instead(b alert) bool {
	if a.counts() != b.counts() {
		return a.counts()
	}
	at, dated := a.firedAt()
	bt, bDated := b.firedAt()
	if dated != bDated {
		return !dated
	}
	if !at.Equal(bt) {
		return at.After(bt)
	}
	return severityRank(a.Priority) > severityRank(b.Priority)
}

func (a alert) firedAt() (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, a.Time)
	return t, err == nil
}

// decode accepts a single alert (compact or pretty-printed), a JSON array, or
// NDJSON / any concatenation of JSON objects.
func decode(r io.Reader) ([]alert, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}

	if trimmed[0] == '[' {
		var arr []alert
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, fmt.Errorf("decode falco array: %w", err)
		}
		return arr, nil
	}

	// A streaming decoder reads consecutive JSON objects wherever the
	// boundaries fall - unlike line-splitting, which broke on pretty-printed
	// single alerts spanning multiple lines.
	var out []alert
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	for {
		var a alert
		if err := dec.Decode(&a); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode falco alert: %w", err)
		}
		out = append(out, a)
	}
	return out, nil
}

// imageRef assembles the container image reference from Falco's image fields.
func imageRef(f map[string]any) string {
	if full := fieldStr(f, "container.image"); full != "" {
		return full
	}
	repo := fieldStr(f, "container.image.repository")
	if repo == "" {
		return ""
	}
	if tag := fieldStr(f, "container.image.tag"); tag != "" {
		return repo + ":" + tag
	}
	return repo
}

func fieldStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

// severityRank orders Falco priorities, the most urgent highest.
func severityRank(p string) int {
	switch strings.ToLower(p) {
	case "emergency":
		return 7
	case "alert":
		return 6
	case "critical":
		return 5
	case "error":
		return 4
	case "warning":
		return 3
	case "notice":
		return 2
	case "informational", "info":
		return 1
	default:
		return 0
	}
}
