package tracing

import (
	"net/http"
	"strings"
)

// Handler traces each request mux serves as a server span, a child of the caller's trace
// when the request carries one. The span is named after the route the request matched -
// "POST /ingest/{source}", not the path, so a trace viewer groups requests the way the
// code does. It wraps the mux itself, which records the route on the request it routes.
//
// /healthz and /metrics are not traced: an orchestrator's probes and a scraper's polls
// would bury every other span.
func Handler(mux http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t := global.Load()
		if t == nil || r.URL.Path == "/healthz" || r.URL.Path == "/metrics" {
			mux.ServeHTTP(w, r)
			return
		}
		ctx := Extract(r.Context(), r.Header)
		ctx, span := t.start(ctx, KindServer, r.Method, []Attr{
			String("http.request.method", r.Method),
			String("url.path", r.URL.Path),
		})
		rec := &statusRecorder{ResponseWriter: w}
		routed := r.WithContext(ctx)
		defer func() {
			if route := routeOf(routed.Pattern); route != "" {
				span.SetName(r.Method + " " + route)
				span.SetAttributes(String("http.route", route))
			}
			status := rec.status
			if status == 0 {
				status = http.StatusOK
			}
			span.SetAttributes(Int("http.response.status_code", status))
			if status >= 500 {
				span.Fail(http.StatusText(status))
			}
			span.End()
		}()
		mux.ServeHTTP(rec, routed)
	})
}

// routeOf is a ServeMux pattern without its method and host: the http.route attribute.
func routeOf(pattern string) string {
	if i := strings.IndexByte(pattern, ' '); i >= 0 {
		pattern = strings.TrimSpace(pattern[i+1:])
	}
	if i := strings.IndexByte(pattern, '/'); i > 0 {
		pattern = pattern[i:]
	}
	return pattern
}

// statusRecorder notes the status a handler answered with. It unwraps for
// http.ResponseController and passes Flush on, so a streaming handler streams as before.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
