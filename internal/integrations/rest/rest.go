// Package rest is the HTTP client that integrations share. It is only for
// requests that read, because it repeats the ones that fail.
package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

var ErrNotFound = errors.New("not found")

const maxResponse = 64 << 20

type Client struct {
	System string // named in errors
	Base   string
	Sign   func(r *http.Request, body []byte)

	// Every is the least time between requests, for systems with a quota.
	Every time.Duration
	// Busy is how long to wait after a 429 that does not say.
	Busy time.Duration
	// Backoff is the first wait after other failures. The default is 2s.
	Backoff time.Duration

	mu   sync.Mutex
	next time.Time
}

var transport = &http.Client{
	Timeout: 60 * time.Second,
	// A signature is only good for one address.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Call sends in, if it is not nil, and decodes the answer into out.
func (c *Client) Call(ctx context.Context, method, path, accept string, in, out any) error {
	backoff := c.Backoff
	if backoff == 0 {
		backoff = 2 * time.Second
	}
	for attempt := 1; ; attempt++ {
		if err := c.takeTurn(ctx); err != nil {
			return err
		}
		wait, err := c.once(ctx, method, path, accept, in, out)
		if err == nil || wait < 0 || attempt == 4 {
			return err
		}
		if err := sleep(ctx, max(wait, backoff<<(attempt-1))); err != nil {
			return err
		}
	}
}

func (c *Client) takeTurn(ctx context.Context) error {
	c.mu.Lock()
	turn := time.Now()
	if c.next.After(turn) {
		turn = c.next
	}
	c.next = turn.Add(c.Every)
	c.mu.Unlock()
	return sleep(ctx, time.Until(turn))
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
func (c *Client) once(ctx context.Context, method, path, accept string, in, out any) (wait time.Duration, err error) {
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
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", accept)
	c.Sign(req, body)

	res, err := transport.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return -1, ctx.Err()
		}
		return 0, fmt.Errorf("%s could not be reached: %w", c.System, err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return 0, fmt.Errorf("the answer from %s was cut off: %w", c.System, err)
	}
	if len(data) > maxResponse {
		return -1, fmt.Errorf("the answer from %s was too large", c.System)
	}
	status := fmt.Errorf("%s answered with status %d", c.System, res.StatusCode)
	switch {
	case res.StatusCode == http.StatusOK:
		if err := json.Unmarshal(data, out); err != nil {
			return -1, fmt.Errorf("the answer from %s could not be read: %w", c.System, err)
		}
		return 0, nil
	case res.StatusCode == http.StatusNotFound:
		return -1, fmt.Errorf("%s: %w", c.System, ErrNotFound)
	case res.StatusCode == http.StatusUnauthorized:
		return -1, fmt.Errorf("%s rejected the credentials. Check them, and that this server's clock is right", c.System)
	case res.StatusCode == http.StatusForbidden:
		return -1, fmt.Errorf("the credentials for %s are not allowed to read this", c.System)
	case res.StatusCode == http.StatusTooManyRequests:
		if seconds, _ := strconv.Atoi(res.Header.Get("Retry-After")); seconds > 0 {
			return time.Duration(min(seconds, 300)) * time.Second, status
		}
		return c.Busy, status
	case res.StatusCode >= 500:
		return 0, status
	}
	return -1, status
}
