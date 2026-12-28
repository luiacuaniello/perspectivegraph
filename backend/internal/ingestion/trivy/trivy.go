// Package trivy converts an Aqua Trivy JSON report into ontology events.
//
// Edge orientation note: PerspectiveGraph orients edges in the direction of attack
// *progression* (asset → vulnerability), so an attacker who reaches an image
// reaches its libraries, and from a library reaches the CVEs it exposes. This
// keeps Dijkstra traversal (internet → crown jewel) natural while still using
// the ontology's AFFECTS / DEPENDS_ON edge types.
package trivy

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"path"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// report is the subset of the Trivy schema we consume.
type report struct {
	ArtifactName string `json:"ArtifactName"`
	ArtifactType string `json:"ArtifactType"`
	// Metadata carries the image's own reference, which is what names it when
	// ArtifactName does not - see imageName.
	Metadata struct {
		Reference string   `json:"Reference"`
		RepoTags  []string `json:"RepoTags"`
		// RepoDigests names the image by its digest, once for each repository it is in.
		RepoDigests []string `json:"RepoDigests"`
	} `json:"Metadata"`
	Results []struct {
		Target string `json:"Target"`
		// Class is what Trivy looked at: os-pkgs and lang-pkgs are packages, whose CVEs it
		// reports; secret, license and config are the results of its other scanners.
		Class           string `json:"Class"`
		Type            string `json:"Type"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			PkgIdentifier    struct{ PURL string }
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
			CVSS             map[string]struct {
				V3Score  float64 `json:"V3Score"`
				V40Score float64 `json:"V40Score"`
			} `json:"CVSS"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// sameImageProb weighs the step from an image's digest to the tag that was scanned: a tag can
// move to another image after the scan.
const sameImageProb = 0.9

type Collector struct{}

func New() *Collector             { return &Collector{} }
func (*Collector) Source() string { return "trivy" }

func (c *Collector) Parse(r io.Reader, opts ingestion.Options) ([]ontology.Event, error) {
	var rep report
	if err := ingestion.Decode(r, &rep); err != nil {
		return nil, fmt.Errorf("decode trivy report: %w", err)
	}
	if rep.ArtifactName == "" {
		return nil, fmt.Errorf("trivy report missing ArtifactName")
	}

	imageProps := map[string]any{"artifact_type": rep.ArtifactType}
	name := imageName(rep, imageProps)
	if rep.ArtifactType == "filesystem" || rep.ArtifactType == "repository" {
		name = filesName(rep, opts)
	}
	imageID := ontology.NewID(ontology.LabelImage, name)
	for k, v := range opts.PRProps() { // PR context for the action layer
		imageProps[k] = v
	}
	image := ontology.Node{
		ID:         imageID,
		Label:      ontology.LabelImage,
		Name:       name,
		Properties: imageProps,
	}

	nodes := []ontology.Node{image}
	var edges []ontology.Edge
	if rep.ArtifactType == "container_image" && !strings.Contains(name, "@") {
		// Scanned by its tag, the image is run by its digest too: a workload pinned to the
		// digest the tag had reaches what the scan found through this edge. It belongs to
		// the scan of the tag, and goes when that finds the tag on another image. Its weight
		// leaves a workload that names the tag its shorter way, and so its route the same.
		for _, digest := range rep.Metadata.RepoDigests {
			id := ontology.NewID(ontology.LabelImage, digest)
			nodes = append(nodes, ontology.Node{ID: id, Label: ontology.LabelImage, Name: digest, Properties: maps.Clone(imageProps)})
			edges = append(edges, ontology.Edge{Type: ontology.EdgeHosts, From: id, To: imageID, ExploitProbability: sameImageProb})
		}
	}
	seenLib := map[string]bool{}
	seenCVE := map[string]bool{}

	for _, res := range rep.Results {
		for _, v := range res.Vulnerabilities {
			if v.VulnerabilityID == "" || v.PkgName == "" {
				continue
			}

			libID := ingestion.ComponentID(ontology.LabelLibrary, v.PkgName, v.InstalledVersion, v.PkgIdentifier.PURL)
			if !seenLib[libID] {
				seenLib[libID] = true
				nodes = append(nodes, ontology.Node{
					ID:    libID,
					Label: ontology.LabelLibrary,
					Name:  fmt.Sprintf("%s@%s", v.PkgName, v.InstalledVersion),
					Properties: map[string]any{
						"ecosystem": res.Type,
						"version":   v.InstalledVersion,
					},
				})
				// Image depends on the library (attacker on image reaches lib).
				edges = append(edges, ontology.Edge{
					Type:               ontology.EdgeDependsOn,
					From:               imageID,
					To:                 libID,
					ExploitProbability: ingestion.DependsOnProb,
				})
			}

			cveID := ontology.NewID(ontology.LabelCVE, v.VulnerabilityID)
			if !seenCVE[cveID] {
				seenCVE[cveID] = true
				props := map[string]any{
					ontology.PropSeverity:     strings.ToUpper(v.Severity),
					ontology.PropFixedVersion: v.FixedVersion,
					"title":                   v.Title,
				}
				if score := cvssScore(v.CVSS); score > 0 { // 0 is not a score: none is known
					props[ontology.PropCVSS] = score
				}
				nodes = append(nodes, ontology.Node{ID: cveID, Label: ontology.LabelCVE, Name: v.VulnerabilityID, Properties: props})
			}
			// Library exposes (is affected by) the CVE.
			edges = append(edges, ontology.Edge{
				Type:               ontology.EdgeAffects,
				From:               libID,
				To:                 cveID,
				ExploitProbability: severityProbability(v.Severity),
				Properties: map[string]any{
					ontology.PropSeverity:     strings.ToUpper(v.Severity),
					ontology.PropFixedVersion: v.FixedVersion,
				},
			})
		}
	}

	ev := ontology.Event{
		Source:     c.Source(),
		Kind:       ontology.KindFinding,
		ObservedAt: time.Now().UTC(),
		Nodes:      nodes,
		Edges:      edges,
	}
	if completeScan(rep, name, opts) {
		ev.Snapshot = &ontology.Snapshot{Scope: ontology.ImageScopePrefix + name}
	}
	return []ontology.Event{ev}, nil
}

// completeScan reports whether the report describes its image in full - every library
// and CVE the image carries - so that a CVE missing from it is one the image no longer
// has, and can be retracted.
//
// Only an image scanned by reference qualifies: a filesystem or repository scan names
// its target by a path ("."), which two different projects share, and so does an
// archive saved without a tag. A report with no scanned target at all saw nothing and
// proves nothing, and neither does one of a scan that did not look for vulnerabilities
// (lookedForCVEs). And a pull request's scan describes an image that may never run.
// A scan filtered by severity or fixability is complete for its filter only; a pipeline
// that sends one beside an unfiltered feed of the same image says so with
// ?snapshot=none (see the ingest webhook).
func completeScan(rep report, name string, opts ingestion.Options) bool {
	return rep.ArtifactType == "container_image" && !isArchivePath(name) && lookedForCVEs(rep) &&
		opts.PRProps() == nil
}

// lookedForCVEs reports whether vulnerabilities are among what the scan looked for: one of
// its results is of packages, or lists vulnerabilities. A scan for secrets alone
// (`trivy --scanners secret`), licenses or misconfigurations has results too, and says nothing
// of the CVEs another scan found. Results without a class, as old versions of Trivy wrote
// them, are taken to be of packages.
func lookedForCVEs(rep report) bool {
	other := false
	for _, res := range rep.Results {
		if res.Class == "os-pkgs" || res.Class == "lang-pkgs" || res.Vulnerabilities != nil {
			return true
		}
		other = other || res.Class != ""
	}
	return len(rep.Results) > 0 && !other
}

// imageName is the name the scanned image is known by in the estate: the key a running
// workload is joined to it on.
//
// Usually that is ArtifactName. Scanning an archive - `trivy image --input image.tar`,
// the usual way to scan in CI without a Docker daemon - makes ArtifactName the FILE PATH
// instead, and a path matches no workload. The libraries and CVEs then arrive joined to
// nothing, and a gate reading the report answers CLEAN for a commit it never connected
// to anything: a false negative that looks exactly like a pass. Trivy still records the
// tag the archive was saved with, in Metadata.Reference and RepoTags, so the name is
// recoverable.
//
// It is recovered only in place of a path, never in place of a name somebody scanned by.
// What was substituted is recorded on the node, so the graph shows where the name came from.
func imageName(rep report, props map[string]any) string {
	if rep.ArtifactType != "container_image" || !isArchivePath(rep.ArtifactName) {
		return rep.ArtifactName
	}
	props["scanned_archive"] = rep.ArtifactName
	if ref := rep.Metadata.Reference; ref != "" && !isArchivePath(ref) {
		props["name_source"] = "Metadata.Reference"
		return ref
	}
	for _, tag := range rep.Metadata.RepoTags {
		if tag != "" {
			props["name_source"] = "Metadata.RepoTags"
			return tag
		}
	}
	// An archive saved by image ID carries no tag at all. Nothing in the report says which
	// workload runs it, so it is kept under its path - and says so, rather than passing
	// for an image that was looked at and found unreachable.
	props["name_note"] = "scanned from an archive saved without an image tag, so nothing says which workload runs it " +
		"and it cannot join the estate; save it with a tag (docker save name:tag) or scan the image by reference"
	return rep.ArtifactName
}

// filesName is the name of a scan of files, for which Trivy has the path it was given and no
// more. That is "." for whoever scans the project they stand in, so all projects were one
// asset. What the sender calls the repository comes first, and a folder inside it after. The
// "./" keeps it apart from an image of that name.
func filesName(rep report, opts ingestion.Options) string {
	dir := path.Clean(rep.ArtifactName)
	named := dir != "." && !strings.HasPrefix(dir, "..") && !path.IsAbs(dir)
	if rep.ArtifactType == "repository" && named {
		return rep.ArtifactName // the URL it was cloned from
	}
	name := "."
	if repo := cmp.Or(opts.Repository, opts.RepoSlug); repo != "" {
		name += "/" + repo
	}
	if named {
		name += "/" + dir
	}
	if name == "." {
		opts.Notes.Warn("nothing names what was scanned: its findings are on %q, with those of every other scan of that path; name it with ?repo= (ingest -repo)", rep.ArtifactName)
		return rep.ArtifactName
	}
	return name
}

// isArchivePath reports whether an ArtifactName is a filesystem path rather than an
// image reference. A reference always starts with a letter or digit, so a leading "/",
// "." or "~" - or a Windows separator - is a path; so is an archive extension, which
// covers a relative "image.tar".
func isArchivePath(name string) bool {
	if name == "" {
		return false
	}
	if strings.ContainsAny(name[:1], "/.~") || strings.Contains(name, `\`) {
		return true
	}
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".tar") || strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz")
}

// severityProbability maps Trivy severity to an exploit probability for the
// AFFECTS edge via the shared cross-collector scale.
func severityProbability(sev string) float64 {
	return ingestion.SeverityProbability(sev)
}

// cvssScore returns the highest V3 base score across reporting sources, the highest V4 score of
// an advisory that is scored with CVSS 4 alone, and 0 for one without a score.
func cvssScore(sources map[string]struct {
	V3Score  float64 `json:"V3Score"`
	V40Score float64 `json:"V40Score"`
}) float64 {
	var v3, v4 float64
	for _, s := range sources {
		v3, v4 = max(v3, s.V3Score), max(v4, s.V40Score)
	}
	if v3 == 0 {
		return v4
	}
	return v3
}
