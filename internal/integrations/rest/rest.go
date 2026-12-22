// Package rest is the HTTP client that integrations share.
package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

var ErrNotFound = errors.New("not found")

// refusal is an error for a request that surely did nothing.
type refusal struct {
	error
	status int // 0 if the request never arrived
	after  time.Duration
}

func (r refusal) Unwrap() error { return r.error }

// Status is the 4xx status of an answer that led to err, or 0.
func Status(err error) int {
	var r refusal
	errors.As(err, &r)
	return r.status
}

// RetryAfter is how long a system that was too busy asked to wait, or 0.
func RetryAfter(err error) time.Duration {
	var r refusal
	errors.As(err, &r)
	return r.after
}

const maxResponse = 64 << 20

type Client struct {
	System string // named in errors
	Base   string
	Sign   func(r *http.Request, body []byte)
	// Head gets the headers of each answer, if it is set.
	Head func(http.Header)

	// Every is the least time between requests, for systems with a quota.
	Every time.Duration
	// Busy is how long to wait after a 429 that does not say.
	Busy time.Duration
	// Leave returns a 429 straight away, for quotas that take long to refill.
	Leave bool
	// Open means that it can be used without credentials, so a 403 is not about them.
	Open bool
	// Explain may turn a 4xx answer into a better error than the default one. It
	// returns nil to leave it.
	Explain func(status int, body []byte) error
	// Backoff is the first wait after other failures. The default is 2s.
	Backoff time.Duration
}

// turn is when the next request to a system may start. Clients for the same
// address share it, because they share its quota.
type turn struct {
	mu   sync.Mutex
	next time.Time
}

var turns sync.Map // from Client.Base to *turn

// Format is the media types of a request that is not plain JSON.
type Format struct{ Content, Accept string }

var transport = &http.Client{
	Timeout: 60 * time.Second,
	// A signature is only good for one address.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Call sends in, if it is not nil, and decodes the answer into out, or keeps it
// as it is if out is a *[]byte. It is only
// for requests that read, because it repeats the ones that fail.
func (c *Client) Call(ctx context.Context, method, path, accept string, in, out any) error {
	backoff := c.Backoff
	if backoff == 0 {
		backoff = 2 * time.Second
	}
	for attempt := 1; ; attempt++ {
		if err := c.takeTurn(ctx); err != nil {
			return err
		}
		wait, err := c.once(ctx, method, path, Format{Accept: accept}, in, out)
		if err == nil || wait < 0 || attempt == 4 || c.Leave && Status(err) == http.StatusTooManyRequests {
			return err
		}
		if err := sleep(ctx, max(wait, backoff<<(attempt-1))); err != nil {
			return err
		}
	}
}

// Change is Call for a request that changes something. It is only repeated
// while the system says that it is too busy. It returns an integrations.Unsure
// if the system may have done it all the same.
func (c *Client) Change(ctx context.Context, method, path string, in, out any) error {
	return c.ChangeAs(ctx, method, path, Format{Accept: "application/json"}, in, out)
}

func (c *Client) ChangeAs(ctx context.Context, method, path string, as Format, in, out any) error {
	for attempt := 1; ; attempt++ {
		if err := c.takeTurn(ctx); err != nil {
			return err
		}
		wait, err := c.once(ctx, method, path, as, in, out)
		var refused refusal
		if err != nil && !errors.As(err, &refused) {
			return &integrations.Unsure{Err: err}
		}
		if err == nil || refused.status != http.StatusTooManyRequests || attempt == 4 {
			return err
		}
		if err := sleep(ctx, max(wait, time.Second)); err != nil {
			return err
		}
	}
}

func (c *Client) takeTurn(ctx context.Context) error {
	if c.Every == 0 {
		return ctx.Err()
	}
	shared, _ := turns.LoadOrStore(c.Base, &turn{})
	t := shared.(*turn)
	t.mu.Lock()
	mine := time.Now()
	if t.next.After(mine) {
		mine = t.next
	}
	t.next = mine.Add(c.Every)
	t.mu.Unlock()
	return sleep(ctx, time.Until(mine))
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// once returns a negative wait if trying again would not help.
func (c *Client) once(ctx context.Context, method, path string, as Format, in, out any) (wait time.Duration, err error) {
	var body []byte
	if in != nil {
		if body, err = json.Marshal(in); err != nil {
			return -1, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, bytes.NewReader(body))
	if err != nil {
		return -1, err
	}
	if body != nil {
		content := as.Content
		if content == "" {
			content = "application/json"
		}
		req.Header.Set("Content-Type", content)
	}
	req.Header.Set("Accept", as.Accept)
	c.Sign(req, body)

	res, err := transport.Do(req)
	if err != nil {
		var dial *net.OpError
		if errors.As(err, &dial) && dial.Op == "dial" {
			return 0, refusal{fmt.Errorf("%s could not be reached: %w", c.System, err), 0, 0}
		}
		if ctx.Err() != nil {
			return -1, ctx.Err()
		}
		return 0, fmt.Errorf("%s could not be reached: %w", c.System, err)
	}
	defer res.Body.Close()
	if c.Head != nil {
		c.Head(res.Header)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return 0, fmt.Errorf("the answer from %s was cut off: %w", c.System, err)
	}
	if len(data) > maxResponse {
		return -1, fmt.Errorf("the answer from %s was too large", c.System)
	}
	status := fmt.Errorf("%s answered with status %d", c.System, res.StatusCode)
	if res.StatusCode >= 400 && res.StatusCode < 500 {
		seconds, _ := strconv.Atoi(res.Header.Get("Retry-After"))
		defer func() { err = refusal{err, res.StatusCode, time.Duration(seconds) * time.Second} }()
	}
	if c.Explain != nil && res.StatusCode/100 == 4 && res.StatusCode != http.StatusTooManyRequests {
		if err := c.Explain(res.StatusCode, data); err != nil {
			return -1, err
		}
	}
	raw, isRaw := out.(*[]byte)
	switch {
	case out == nil && res.StatusCode/100 == 2:
		return 0, nil
	case res.StatusCode == http.StatusOK && isRaw:
		*raw = data
		return 0, nil
	case res.StatusCode == http.StatusOK || method != http.MethodGet && (res.StatusCode == http.StatusCreated || res.StatusCode == http.StatusAccepted):
		if err := json.Unmarshal(data, out); err != nil {
			return -1, fmt.Errorf("the answer from %s could not be read: %w", c.System, err)
		}
		return 0, nil
	case res.StatusCode == http.StatusNotFound:
		return -1, fmt.Errorf("%s: %w", c.System, ErrNotFound)
	case res.StatusCode == http.StatusUnauthorized:
		return -1, fmt.Errorf("%s rejected the credentials. Check them, and that this server's clock is right", c.System)
	case res.StatusCode == http.StatusForbidden && !c.Open:
		return -1, fmt.Errorf("the credentials for %s are not allowed to do this", c.System)
	case res.StatusCode == http.StatusTooManyRequests:
		if seconds, _ := strconv.Atoi(res.Header.Get("Retry-After")); seconds > 0 {
			return time.Duration(min(seconds, 300)) * time.Second, status
		}
		return c.Busy, status
	case res.StatusCode >= 500:
		return 0, status
	}
	if why := reason(data); why != "" {
		status = fmt.Errorf("%s refused: %s", c.System, why)
	}
	return -1, status
}

// reason finds the explanation in an error answer, if there is one.
func reason(body []byte) string {
	var answer struct {
		Message string `json:"message"`
		Error   any    `json:"error"`
		Detail  string `json:"detail"` // RFC 9457
		// Some send a list of these, others something of their own.
		Errors json.RawMessage `json:"errors"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return ""
	}
	why := answer.Message
	if text, ok := answer.Error.(string); ok && why == "" {
		why = text
	}
	if why == "" {
		why = answer.Detail
	}
	var list []struct {
		Message string `json:"message"`
	}
	if why == "" && json.Unmarshal(answer.Errors, &list) == nil && len(list) > 0 {
		why = list[0].Message
	}
	if len(why) > 500 {
		why = why[:500] + "…"
	}
	return strings.ToValidUTF8(why, "")
}
