package tracing

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
)

// Config is the OpenTelemetry SDK's own environment, the subset this engine reads - so a
// platform that sets it for every workload configures this one too.
type Config struct {
	// Endpoint is OTEL_EXPORTER_OTLP_ENDPOINT, the collector's base URL: spans go to
	// <Endpoint>/v1/traces. Empty, with no TracesEndpoint, turns tracing off.
	Endpoint string
	// TracesEndpoint is OTEL_EXPORTER_OTLP_TRACES_ENDPOINT, the full URL, used as given.
	TracesEndpoint string
	// Headers is OTEL_EXPORTER_OTLP_HEADERS: key=value pairs, comma-separated, values
	// percent-encoded - where a hosted backend takes its API key.
	Headers string
	// Protocol is OTEL_EXPORTER_OTLP_PROTOCOL. Only http/protobuf is spoken; empty means it.
	Protocol string
	// ServiceName is OTEL_SERVICE_NAME, what the trace viewer lists the spans under.
	ServiceName string
	// Sampler and SamplerArg are OTEL_TRACES_SAMPLER and OTEL_TRACES_SAMPLER_ARG.
	Sampler    string
	SamplerArg string
	// ResourceAttributes is OTEL_RESOURCE_ATTRIBUTES: key=value pairs describing the
	// process - deployment.environment.name=production, say.
	ResourceAttributes string
	// Version is the build's release, recorded as service.version.
	Version string
}

// Enabled reports whether the configuration names somewhere to send spans.
func (c Config) Enabled() bool { return c.Endpoint != "" || c.TracesEndpoint != "" }

// New builds a tracer from c, or returns nil when c names no endpoint. A value it cannot
// honour is an error rather than a silently different setup: a sampler that is not the one
// configured, or spans sent in a protocol the collector does not expect, read as missing
// traces long after anyone could tell why.
func New(c Config) (*Tracer, error) {
	if !c.Enabled() {
		return nil, nil
	}
	if p := strings.TrimSpace(c.Protocol); p != "" && p != "http/protobuf" {
		return nil, fmt.Errorf("OTEL_EXPORTER_OTLP_PROTOCOL=%s: only http/protobuf is supported - set it, with the collector's OTLP/HTTP port (4318 by default)", p)
	}
	endpoint, err := tracesURL(c)
	if err != nil {
		return nil, err
	}
	headers, err := parsePairs("OTEL_EXPORTER_OTLP_HEADERS", c.Headers)
	if err != nil {
		return nil, err
	}
	for k := range headers {
		if !validHeaderName(k) {
			return nil, errors.New("OTEL_EXPORTER_OTLP_HEADERS: a key in it is not a valid header name")
		}
	}
	smp, err := newSampler(c.Sampler, c.SamplerArg)
	if err != nil {
		return nil, err
	}
	res, err := resourceAttributes(c)
	if err != nil {
		return nil, err
	}
	return newTracer(endpoint, headers, smp, res, c.Version), nil
}

// tracesURL is where spans are posted: the signal's own endpoint as given, else the base
// endpoint with /v1/traces appended, as the OTLP specification has exporters do.
func tracesURL(c Config) (string, error) {
	raw, name := strings.TrimSpace(c.TracesEndpoint), "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
	if raw == "" {
		raw, name = strings.TrimSpace(c.Endpoint), "OTEL_EXPORTER_OTLP_ENDPOINT"
	}
	u, err := httpx.Address(raw)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	if u.User != nil {
		return "", fmt.Errorf("%s carries credentials in the URL, where every log of it would show them: put them in OTEL_EXPORTER_OTLP_HEADERS", name)
	}
	if name == "OTEL_EXPORTER_OTLP_ENDPOINT" {
		u.Path = strings.TrimRight(u.Path, "/") + "/v1/traces"
	}
	return u.String(), nil
}

// parsePairs reads the OpenTelemetry key=value list: comma-separated, whitespace around
// each part dropped, values percent-decoded. Its error does not repeat a part that is wrong: that
// can be the token itself.
func parsePairs(name, raw string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range strings.Split(raw, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return nil, fmt.Errorf("%s: a part of it is not key=value", name)
		}
		decoded, err := url.PathUnescape(strings.TrimSpace(v))
		if err != nil {
			return nil, fmt.Errorf("%s: the value of %q is not percent-encoded correctly", name, k)
		}
		out[k] = decoded
	}
	return out, nil
}

// validHeaderName is RFC 9110's token: what net/http would refuse to send otherwise.
func validHeaderName(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// resourceAttributes describes the process every span comes from. OTEL_SERVICE_NAME wins
// over a service.name in OTEL_RESOURCE_ATTRIBUTES, as the specification has it.
func resourceAttributes(c Config) ([]Attr, error) {
	extra, err := parsePairs("OTEL_RESOURCE_ATTRIBUTES", c.ResourceAttributes)
	if err != nil {
		return nil, err
	}
	service := strings.TrimSpace(c.ServiceName)
	if service == "" {
		service = extra["service.name"]
	}
	if service == "" {
		service = "perspectivegraph"
	}
	attrs := []Attr{
		String("service.name", service),
		String("service.instance.id", newTraceID().String()), // one per process: which replica
		String("telemetry.sdk.name", "perspectivegraph"),
		String("telemetry.sdk.language", "go"),
	}
	if c.Version != "" {
		attrs = append(attrs, String("service.version", c.Version), String("telemetry.sdk.version", c.Version))
	}
	if host, err := os.Hostname(); err == nil && host != "" {
		attrs = append(attrs, String("host.name", host))
	}
	seen := map[string]bool{}
	for _, a := range attrs {
		seen[a.Key] = true
	}
	for k, v := range extra {
		if !seen[k] {
			attrs = append(attrs, String(k, v))
		}
	}
	return attrs, nil
}

// sampler decides which traces are recorded. Parent-based, it follows the decision of the
// span a trace arrived with; otherwise, or for a trace that starts here, its root rule.
type sampler struct {
	parentBased bool
	threshold   uint64 // a trace is kept when its id's low 63 bits fall under this
	always      bool
}

func newSampler(name, arg string) (sampler, error) {
	name = strings.TrimSpace(name)
	ratio := 1.0
	if strings.HasSuffix(name, "traceidratio") && strings.TrimSpace(arg) != "" {
		r, err := strconv.ParseFloat(strings.TrimSpace(arg), 64)
		if err != nil || math.IsNaN(r) || r < 0 || r > 1 {
			return sampler{}, fmt.Errorf("OTEL_TRACES_SAMPLER_ARG=%q: a ratio between 0 and 1", arg)
		}
		ratio = r
	}
	switch name {
	case "", "parentbased_always_on":
		return sampler{parentBased: true, always: true}, nil
	case "always_on":
		return sampler{always: true}, nil
	case "always_off":
		return sampler{}, nil
	case "parentbased_always_off":
		return sampler{parentBased: true}, nil
	case "traceidratio":
		return ratioSampler(false, ratio), nil
	case "parentbased_traceidratio":
		return ratioSampler(true, ratio), nil
	}
	return sampler{}, errors.New("OTEL_TRACES_SAMPLER=" + name + ": one of always_on, always_off, traceidratio, " +
		"parentbased_always_on (the default), parentbased_always_off, parentbased_traceidratio")
}

func ratioSampler(parentBased bool, ratio float64) sampler {
	if ratio >= 1 {
		return sampler{parentBased: parentBased, always: true}
	}
	return sampler{parentBased: parentBased, threshold: uint64(ratio * (1 << 63))}
}

// sample decides for a span of trace id with parent (invalid for a root). The ratio rule
// reads the trace id alone, as the OpenTelemetry SDKs do, so every process holding the
// trace decides alike.
func (s sampler) sample(parent SpanContext, id TraceID) bool {
	if s.parentBased && parent.IsValid() {
		return parent.Sampled
	}
	if s.always {
		return true
	}
	return binary.BigEndian.Uint64(id[8:16])>>1 < s.threshold
}
