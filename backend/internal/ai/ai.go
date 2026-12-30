// Package ai is the AI-native layer: it turns the attack graph into natural
// language - answer a question, brief the board, or explain a path in plain
// English.
//
// Two providers are supported, selected by which credential is set:
//   - Anthropic (Claude) - the preferred backend, via a hand-rolled call to
//     /v1/messages.
//   - HuggingFace (or any OpenAI-compatible endpoint) - for operators who want to
//     use a free/self-hosted model, via the OpenAI-style /chat/completions schema.
//
// Both transports are hand-rolled over the project's httpx helper - no SDK, no
// new dependencies, consistent with the "pure Go, easy to audit" posture of the
// rest of the engine. The layer is self-gated: with no credential the Nop client
// reports Enabled()=false and the API returns 503. Note the trust boundary - the
// graph IS the org's attack map, so sending a compacted view of it to an external
// model is a deliberate operator choice, and every AI call is audited at the API
// layer.
package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
)

const (
	// defaultModel pins the current Claude Opus. Override with ANTHROPIC_MODEL.
	defaultModel   = "claude-opus-5"
	defaultBaseURL = "https://api.anthropic.com"
	defaultMaxTok  = 4096
	anthropicVer   = "2023-06-01"

	// HuggingFace defaults: its Inference-Providers router speaks the OpenAI
	// chat-completions schema, so the same client serves any OpenAI-compatible
	// endpoint. The model must be one the token can reach - override with HF_MODEL.
	defaultHFModel   = "meta-llama/Llama-3.1-8B-Instruct"
	defaultHFBaseURL = "https://router.huggingface.co/v1"
)

// Answer is what a model wrote.
type Answer struct {
	Text string
	// Truncated is true when the model was stopped by a length limit, so the end is missing.
	Truncated bool
}

// ErrNoRoom is returned when the model had used up the length limit before it wrote any text, as
// one that thinks can.
var ErrNoRoom = errors.New("the model used up the length limit before it wrote an answer: raise AI_MAX_TOKENS")

// Client turns a system + user prompt into a text completion.
type Client interface {
	Enabled() bool
	Complete(ctx context.Context, system, user string) (Answer, error)
	// Describe names the backend that answers, as ("anthropic"|"huggingface"|"none",
	// model id). It is part of the interface rather than read from config at the call
	// site so the answer names the client that actually produced it - and never the
	// credential, which stays inside the client.
	Describe() (provider, model string)
}

// Config configures the AI layer. Anthropic (APIKey) takes precedence; if it is
// empty but HFToken is set, the OpenAI-compatible HuggingFace client is used.
type Config struct {
	// Anthropic (Claude) - preferred when set.
	APIKey    string
	Model     string // default claude-opus-5
	BaseURL   string // default https://api.anthropic.com (override for a proxy)
	MaxTokens int    // default 4096; shared by both providers

	// HuggingFace / OpenAI-compatible - used when APIKey is empty.
	HFToken   string
	HFModel   string // default meta-llama/Llama-3.1-8B-Instruct (override with HF_MODEL)
	HFBaseURL string // default https://router.huggingface.co/v1
}

// New selects a provider by credential: Anthropic when APIKey is set, else
// HuggingFace (OpenAI-compatible) when HFToken is set, else a disabled Nop.
func New(cfg Config) Client {
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = defaultMaxTok
	}
	switch {
	case cfg.APIKey != "":
		if cfg.Model == "" {
			cfg.Model = defaultModel
		}
		if cfg.BaseURL == "" {
			cfg.BaseURL = defaultBaseURL
		}
		return &claude{cfg: cfg, http: &http.Client{Timeout: 90 * time.Second}}
	case cfg.HFToken != "":
		if cfg.HFModel == "" {
			cfg.HFModel = defaultHFModel
		}
		if cfg.HFBaseURL == "" {
			cfg.HFBaseURL = defaultHFBaseURL
		}
		return &openAICompat{cfg: cfg, http: &http.Client{Timeout: 90 * time.Second}}
	default:
		return nop{}
	}
}

// Provider reports the active backend ("anthropic" | "huggingface" | "none") and
// the model id, for startup logging. It never reveals the credential.
func Provider(cfg Config) (provider, model string) {
	switch {
	case cfg.APIKey != "":
		if cfg.Model == "" {
			return "anthropic", defaultModel
		}
		return "anthropic", cfg.Model
	case cfg.HFToken != "":
		if cfg.HFModel == "" {
			return "huggingface", defaultHFModel
		}
		return "huggingface", cfg.HFModel
	default:
		return "none", ""
	}
}

type nop struct{}

func (nop) Enabled() bool              { return false }
func (nop) Describe() (string, string) { return "none", "" }
func (nop) Complete(context.Context, string, string) (Answer, error) {
	return Answer{}, errors.New("AI features are not configured (set ANTHROPIC_API_KEY, or HF_TOKEN for HuggingFace)")
}

type claude struct {
	cfg  Config
	http *http.Client
	// alwaysThinks is set once the model has refused a request that turns thinking off.
	alwaysThinks atomic.Bool
}

func (c *claude) Enabled() bool { return true }

func (c *claude) Describe() (string, string) { return "anthropic", c.cfg.Model }

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type request struct {
	Model     string    `json:"model"`
	MaxTokens int       `json:"max_tokens"`
	System    string    `json:"system,omitempty"`
	Messages  []message `json:"messages"`
	// Thinking is sent explicitly because omitting it is not neutral: on the current
	// Opus the default is adaptive thinking, and max_tokens caps thinking AND response
	// text together - so a 4096 budget sized for prose alone would start truncating
	// answers mid-sentence the moment the model id moved forward. These three calls
	// summarise data they are handed rather than reason their way to it, so thinking
	// buys little here; disabling it keeps behaviour and cost exactly as before.
	//
	// Turning it on is a deliberate, and billable, choice: raise AI_MAX_TOKENS well
	// past the prose budget first, or the same truncation returns.
	//
	// Some models refuse to have it off. They get no Thinking, and the lowest effort.
	Thinking     *thinking     `json:"thinking,omitempty"`
	OutputConfig *outputConfig `json:"output_config,omitempty"`
}

type outputConfig struct {
	Effort string `json:"effort"`
}

type thinking struct {
	Type string `json:"type"`
}

type contentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type response struct {
	Content    []contentBlock `json:"content"`
	StopReason string         `json:"stop_reason"`
}

// Complete sends a single non-streaming message and returns the concatenated
// text blocks. A safety refusal (HTTP 200, stop_reason "refusal") is surfaced as
// an error rather than empty output.
func (c *claude) Complete(ctx context.Context, system, user string) (Answer, error) {
	thinks := c.alwaysThinks.Load()
	resp, err := c.ask(ctx, system, user, thinks)
	if httpx.Status(err) == http.StatusBadRequest && !thinks {
		// Only the model's own answer says that it cannot have thinking off, so any 400 to a
		// request that turned it off is asked once more without that - also when another request
		// has found it out meanwhile. It is another mistake if that fails too.
		if resp, err = c.ask(ctx, system, user, true); err == nil {
			c.alwaysThinks.Store(true)
		}
	}
	if err != nil {
		return Answer{}, err
	}
	if resp.StopReason == "refusal" {
		return Answer{}, errors.New("the model declined to answer this request")
	}
	var sb strings.Builder
	for _, b := range resp.Content {
		if b.Type == "text" {
			sb.WriteString(b.Text)
		}
	}
	out := strings.TrimSpace(sb.String())
	switch {
	case out == "" && resp.StopReason == "max_tokens":
		return Answer{}, ErrNoRoom
	case out == "":
		return Answer{}, errors.New("empty response from the model")
	}
	cut := resp.StopReason == "max_tokens" || resp.StopReason == "model_context_window_exceeded"
	return Answer{Text: out, Truncated: cut}, nil
}

// ask sends one request. thinks says that the model cannot have thinking off.
func (c *claude) ask(ctx context.Context, system, user string, thinks bool) (resp response, err error) {
	req := request{
		Model:     c.cfg.Model,
		MaxTokens: c.cfg.MaxTokens,
		System:    system,
		Messages:  []message{{Role: "user", Content: user}},
	}
	if thinks {
		req.OutputConfig = &outputConfig{Effort: "low"}
	} else {
		req.Thinking = &thinking{Type: "disabled"}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	headers := map[string]string{
		"x-api-key":         c.cfg.APIKey,
		"anthropic-version": anthropicVer,
	}
	if err := httpx.Do(ctx, c.http, http.MethodPost, c.cfg.BaseURL+"/v1/messages", headers, "application/json", body, &resp); err != nil {
		return resp, fmt.Errorf("claude: %w", err)
	}
	return resp, nil
}

// ── HuggingFace / OpenAI-compatible ─────────────────────────────────────

type openAICompat struct {
	cfg  Config
	http *http.Client
}

func (o *openAICompat) Enabled() bool { return true }

func (o *openAICompat) Describe() (string, string) { return "huggingface", o.cfg.HFModel }

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model     string        `json:"model"`
	MaxTokens int           `json:"max_tokens"`
	Messages  []chatMessage `json:"messages"`
}

type chatChoice struct {
	Message      chatMessage `json:"message"`
	FinishReason string      `json:"finish_reason"`
}

type chatResponse struct {
	Choices []chatChoice `json:"choices"`
}

// Complete sends a single non-streaming chat completion in the OpenAI schema -
// which HuggingFace's Inference-Providers router (and any OpenAI-compatible
// endpoint) accepts - and returns the assistant message text. The system prompt,
// when present, is sent as the leading system message.
func (o *openAICompat) Complete(ctx context.Context, system, user string) (Answer, error) {
	msgs := make([]chatMessage, 0, 2)
	if system != "" {
		msgs = append(msgs, chatMessage{Role: "system", Content: system})
	}
	msgs = append(msgs, chatMessage{Role: "user", Content: user})

	body, err := json.Marshal(chatRequest{
		Model:     o.cfg.HFModel,
		MaxTokens: o.cfg.MaxTokens,
		Messages:  msgs,
	})
	if err != nil {
		return Answer{}, err
	}
	headers := map[string]string{"Authorization": "Bearer " + o.cfg.HFToken}
	var resp chatResponse
	if err := httpx.Do(ctx, o.http, http.MethodPost, o.cfg.HFBaseURL+"/chat/completions", headers, "application/json", body, &resp); err != nil {
		return Answer{}, fmt.Errorf("huggingface: %w", err)
	}
	if len(resp.Choices) == 0 {
		return Answer{}, errors.New("empty response from the model")
	}
	cut := resp.Choices[0].FinishReason == "length"
	out := strings.TrimSpace(resp.Choices[0].Message.Content)
	switch {
	case out == "" && cut:
		return Answer{}, ErrNoRoom
	case out == "":
		return Answer{}, errors.New("empty response from the model")
	}
	return Answer{Text: out, Truncated: cut}, nil
}
