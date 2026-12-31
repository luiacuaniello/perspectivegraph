// Package httpx is the minimal JSON-over-HTTP helper shared by the action
// layer (forge REST APIs) and the search indexer (OpenSearch) - one request/
// status-check/decode implementation instead of a copy per package.
package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// maxRespBytes caps the response body we buffer/decode, so a hostile or
// misbehaving upstream (JWKS, forge API, OpenSearch) can't exhaust memory with
// an unbounded reply. Every caller exchanges small JSON documents.
const maxRespBytes = 16 << 20 // 16 MiB

// StatusError is an answer that is no success, for a caller that acts on its status.
type StatusError struct {
	Code    int
	wait    time.Duration
	request string // the method and the address
	answer  string // the status and the (truncated) body
}

func (e *StatusError) Error() string { return e.request + ": " + e.answer }

// Status is the status of the answer an error comes from, 0 when there was no answer.
func Status(err error) int {
	if s := (*StatusError)(nil); errors.As(err, &s) {
		return s.Code
	}
	return 0
}

// Refused reports whether an error is the answer of a receiver that does not take what it was
// sent: it is too long, or not what the receiver knows how to read. The same again gets the same
// answer. A receiver that is away, or does not know the sender, is another matter.
func Refused(err error) bool {
	switch Status(err) {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

// Wait is how long the answer an error comes from asks to be left alone, 0 when it does not say.
func Wait(err error) time.Duration {
	if s := (*StatusError)(nil); errors.As(err, &s) {
		return s.wait
	}
	return 0
}

// Reason is what went wrong with a request, without the address it went to: a webhook's is a
// credential, and has no place in a log or a record. In an address that cannot be read a password
// can be anywhere, so the pieces of it that the error quotes stay out as well.
func Reason(err error) string {
	if s := (*StatusError)(nil); errors.As(err, &s) {
		return s.answer
	}
	if u := (*url.Error)(nil); errors.As(err, &u) {
		if u.Op == "parse" {
			return quoted.ReplaceAllString(u.Err.Error(), `"..."`) + " - a password in an address has to be percent-encoded"
		}
		return u.Err.Error()
	}
	return err.Error()
}

var quoted = regexp.MustCompile(`"(\\.|[^"\\])*"`)

// Address reads an address that somebody configured. Its error does not repeat it.
func Address(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil && strings.Contains(raw, "://") {
		return nil, errors.New(Reason(err))
	}
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("the address does not begin with http:// or https:// and a host")
	}
	return u, nil
}

// waitAsked reads it: Retry-After, in seconds or as a date, or the time at which GitHub's
// hourly limit starts over.
func waitAsked(h http.Header) time.Duration {
	after := h.Get("Retry-After")
	if seconds, err := strconv.Atoi(after); err == nil {
		return max(0, time.Duration(seconds)*time.Second)
	}
	if at, err := http.ParseTime(after); err == nil {
		return max(0, time.Until(at))
	}
	if reset, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil && h.Get("X-RateLimit-Remaining") == "0" {
		return max(0, time.Until(time.Unix(reset, 0)))
	}
	return 0
}

// Do performs the request and, when out is non-nil, decodes the JSON response
// into it. Non-2xx responses become a StatusError carrying the (truncated) body. The
// caller's client SHOULD set a Timeout (or the ctx a deadline); the response
// body is size-capped regardless.
func Do(ctx context.Context, client *http.Client, method, url string, headers map[string]string, contentType string, body []byte, out any) error {
	if _, err := Address(url); err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if from := resp.Request.Response; from != nil && resp.Request.Method != method {
		// 301, 302 and 303 ask for a page with a GET: a sign-in most often, or an address that
		// moved to https. What was sent stays behind, whatever that page answers.
		return &StatusError{Code: from.StatusCode, request: method + " " + url,
			answer: fmt.Sprintf("%s: it leads to %s, which does not get what is sent", from.Status, resp.Request.URL.Host)}
	}
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return &StatusError{Code: resp.StatusCode, wait: waitAsked(resp.Header),
			request: method + " " + url, answer: fmt.Sprintf("%s: %s", resp.Status, bytes.TrimSpace(msg))}
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, maxRespBytes)).Decode(out)
	}
	return nil
}
