package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNopDisabled(t *testing.T) {
	c := New(Config{})
	if c.Enabled() {
		t.Fatal("client with no API key should be disabled")
	}
	if _, err := c.Complete(context.Background(), "s", "u"); err == nil {
		t.Error("disabled client should error on Complete")
	}
}

// TestComplete drives the real HTTP path against a fake Anthropic endpoint:
// it asserts the request shape (model, headers, message) and that text blocks
// are concatenated while thinking blocks are ignored.
func TestComplete(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" || r.Method != http.MethodPost {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("x-api-key") != "test-key" || r.Header.Get("anthropic-version") == "" {
			t.Errorf("missing auth/version headers: %v", r.Header)
		}
		var req request
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if req.Model != defaultModel || len(req.Messages) != 1 || req.Messages[0].Content != "hello" {
			t.Errorf("unexpected request body: %+v", req)
		}
		// Thinking must be sent explicitly, not left to the model's default. On the
		// current Opus, omitting it enables adaptive thinking, and max_tokens caps
		// thinking and response text together - so a budget sized for prose alone
		// starts truncating answers. Enabling it is a decision with a bill attached,
		// not something a model-id bump should make on the operator's behalf.
		if req.Thinking == nil || req.Thinking.Type != "disabled" || req.OutputConfig != nil {
			t.Errorf("thinking must be sent explicitly as disabled, got %s", body)
		}
		// Sampling parameters are rejected outright by the current Opus models. The
		// hand-rolled body has never carried them; this fails if one is ever added.
		var raw map[string]any
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{"temperature", "top_p", "top_k"} {
			if _, present := raw[banned]; present {
				t.Errorf("%s is rejected by current Opus models and must not be sent", banned)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"content":[{"type":"thinking","text":""},{"type":"text","text":"the answer"}],"stop_reason":"end_turn"}`)
	}))
	defer srv.Close()

	c := New(Config{APIKey: "test-key", BaseURL: srv.URL})
	if !c.Enabled() {
		t.Fatal("client with a key should be enabled")
	}
	got, err := c.Complete(context.Background(), "you are helpful", "hello")
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if got != (Answer{Text: "the answer"}) {
		t.Errorf("got %+v, want the whole answer", got)
	}
}

// Several current models answer 400 to a request with thinking off, whatever else is in it. With
// one of them in ANTHROPIC_MODEL every question failed.
func TestAModelThatAlwaysThinks(t *testing.T) {
	var asked []request
	creditGone := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		asked = append(asked, req)
		if creditGone || req.Thinking != nil {
			http.Error(w, `{"type":"error","error":{"type":"invalid_request_error","message":"no"}}`, http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, `{"content":[{"type":"thinking","thinking":""},{"type":"text","text":"yes"}],"stop_reason":"end_turn"}`)
	}))
	defer srv.Close()
	c := New(Config{APIKey: "k", BaseURL: srv.URL, Model: "claude-that-thinks"})
	ask := func(want string, requests int) {
		t.Helper()
		asked = nil
		got, err := c.Complete(context.Background(), "s", "u")
		if got.Text != want || (err == nil) != (want != "") || len(asked) != requests {
			t.Fatalf("got %q, %v after %d requests, want %q after %d", got.Text, err, len(asked), want, requests)
		}
	}

	creditGone = true // another reason for a 400: it says nothing about thinking
	ask("", 2)
	creditGone = false
	ask("yes", 2)
	if last := asked[1]; last.Thinking != nil || last.OutputConfig == nil || last.OutputConfig.Effort != "low" {
		t.Errorf("the second request is %+v, want no word on thinking and the lowest effort", last)
	}
	ask("yes", 1) // it is known now
	creditGone = true
	ask("", 1)
}

// Questions asked at the same moment after a start all go out with thinking off, and all get the
// 400. Only the first of them was asked again.
func TestAModelThatAlwaysThinksAnswersQuestionsAskedAtOnce(t *testing.T) {
	const questions = 3
	var off atomic.Int32
	allAsked := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if req.Thinking == nil {
			_, _ = io.WriteString(w, `{"content":[{"type":"text","text":"yes"}],"stop_reason":"end_turn"}`)
			return
		}
		if off.Add(1) == questions {
			close(allAsked)
		}
		select {
		case <-allAsked:
		case <-r.Context().Done():
		}
		http.Error(w, `{"type":"error","error":{"type":"invalid_request_error","message":"no"}}`, http.StatusBadRequest)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := New(Config{APIKey: "k", BaseURL: srv.URL, Model: "claude-that-thinks"})
	errs := make(chan error, questions)
	for range questions {
		go func() {
			_, err := c.Complete(ctx, "s", "u")
			errs <- err
		}()
	}
	for range questions {
		if err := <-errs; err != nil {
			t.Errorf("a question had no answer: %v", err)
		}
	}
}

func TestRefusalIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"content":[],"stop_reason":"refusal"}`)
	}))
	defer srv.Close()

	c := New(Config{APIKey: "k", BaseURL: srv.URL})
	if _, err := c.Complete(context.Background(), "", "x"); err == nil || !strings.Contains(err.Error(), "declined") {
		t.Errorf("a refusal should surface as a 'declined' error, got %v", err)
	}
}

// TestHuggingFaceComplete drives the OpenAI-compatible path against a fake HF
// router: it asserts the chat-completions request shape (bearer token, model,
// system+user messages) and that the assistant message text is returned.
func TestHuggingFaceComplete(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" || r.Method != http.MethodPost {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer hf-test-token" {
			t.Errorf("missing/bad bearer auth: %q", r.Header.Get("Authorization"))
		}
		var req chatRequest
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if req.Model != "test-model" || len(req.Messages) != 2 ||
			req.Messages[0].Role != "system" || req.Messages[1].Role != "user" || req.Messages[1].Content != "hello" {
			t.Errorf("unexpected request body: %+v", req)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"the answer"},"finish_reason":"stop"}]}`)
	}))
	defer srv.Close()

	// No Anthropic key → the HF (OpenAI-compatible) client is selected.
	c := New(Config{HFToken: "hf-test-token", HFModel: "test-model", HFBaseURL: srv.URL})
	if !c.Enabled() {
		t.Fatal("client with an HF token should be enabled")
	}
	got, err := c.Complete(context.Background(), "you are helpful", "hello")
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if got != (Answer{Text: "the answer"}) {
		t.Errorf("got %+v, want the whole answer", got)
	}
}

// An answer that a length limit cut says so. It came back like a complete one, and a list of
// routes to fix can end before the last ones.
func TestAnAnswerThatWasCutSaysSo(t *testing.T) {
	const claude, openAI = `{"content":[{"type":"text","text":"The most urgent route is"}],"stop_reason":%q}`,
		`{"choices":[{"message":{"role":"assistant","content":"The most urgent route is"},"finish_reason":%q}]}`
	for _, tc := range []struct {
		body, reason string
		want         bool
	}{
		{claude, "end_turn", false},
		{claude, "max_tokens", true},
		{claude, "model_context_window_exceeded", true},
		{openAI, "stop", false},
		{openAI, "length", true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, tc.body, tc.reason)
		}))
		cfg := Config{APIKey: "k", BaseURL: srv.URL}
		if tc.body == openAI {
			cfg = Config{HFToken: "k", HFBaseURL: srv.URL}
		}
		got, err := New(cfg).Complete(context.Background(), "", "what first?")
		srv.Close()
		if err != nil || got.Text != "The most urgent route is" || got.Truncated != tc.want {
			t.Errorf("%s: %+v, %v, want the text with truncated=%v", tc.reason, got, err, tc.want)
		}
	}
}

// A model that thinks can use up the whole limit before it writes a word. That read like a
// provider that is down, and nothing named the setting.
func TestALimitUsedUpBeforeTheAnswerNamesTheSetting(t *testing.T) {
	for _, tc := range []struct {
		body  string
		named bool
	}{
		{`{"content":[{"type":"thinking","thinking":""}],"stop_reason":"max_tokens"}`, true},
		{`{"content":[],"stop_reason":"end_turn"}`, false},
		{`{"choices":[{"message":{"role":"assistant","content":""},"finish_reason":"length"}]}`, true},
		{`{"choices":[{"message":{"role":"assistant","content":""},"finish_reason":"stop"}]}`, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, tc.body)
		}))
		cfg := Config{APIKey: "k", BaseURL: srv.URL}
		if strings.Contains(tc.body, "choices") {
			cfg = Config{HFToken: "k", HFBaseURL: srv.URL}
		}
		_, err := New(cfg).Complete(context.Background(), "", "what first?")
		srv.Close()
		if err == nil || errors.Is(err, ErrNoRoom) != tc.named || strings.Contains(err.Error(), "AI_MAX_TOKENS") != tc.named {
			t.Errorf("%s: %v, want an error that names AI_MAX_TOKENS: %v", tc.body, err, tc.named)
		}
	}
}

// TestProviderSelection pins the credential precedence: Anthropic wins when both
// are set; HF is used when only its token is present; neither → disabled Nop.
func TestProviderSelection(t *testing.T) {
	cases := []struct {
		name         string
		cfg          Config
		wantProvider string
		wantEnabled  bool
	}{
		{"anthropic only", Config{APIKey: "a"}, "anthropic", true},
		{"hf only", Config{HFToken: "h"}, "huggingface", true},
		{"both → anthropic wins", Config{APIKey: "a", HFToken: "h"}, "anthropic", true},
		{"neither", Config{}, "none", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := New(tc.cfg).Enabled(); got != tc.wantEnabled {
				t.Errorf("Enabled() = %v, want %v", got, tc.wantEnabled)
			}
			if p, _ := Provider(tc.cfg); p != tc.wantProvider {
				t.Errorf("Provider() = %q, want %q", p, tc.wantProvider)
			}
		})
	}
}
