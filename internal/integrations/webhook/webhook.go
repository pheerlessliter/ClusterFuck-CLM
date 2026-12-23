// Package webhook sends alerts to a Slack channel, or as JSON to any address.
package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

type client struct {
	url    string
	http   *http.Client
	system string
	body   func(integrations.Message) any
}

var _ integrations.Notifier = (*client)(nil)

// Kinds returns the alert channels. control can refuse addresses, as in
// net.Dialer. An http address is only for trying things out.
func Kinds(control func(network, address string, c syscall.RawConn) error, allowHTTP bool) []integrations.Kind {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: control}).DialContext
	sender := &http.Client{
		Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	connect := func(system string, slack bool, body func(integrations.Message) any) func(map[string]string) (any, error) {
		return func(s map[string]string) (any, error) {
			u, err := url.Parse(s["url"])
			if err != nil || u.Host == "" || u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
				return nil, errors.New("enter a webhook address that starts with https://")
			}
			if slack && u.Hostname() != "hooks.slack.com" && u.Hostname() != "hooks.slack-gov.com" {
				return nil, errors.New("a Slack webhook address starts with https://hooks.slack.com/")
			}
			return &client{url: s["url"], http: sender, system: system, body: body}, nil
		}
	}
	return []integrations.Kind{
		{
			ID: "slack", Name: "Slack", Category: integrations.CategoryAlerts, Alerts: true,
			Description: "Posts to a channel when a certificate, renewal, domain or hostname needs attention, and when it is fixed.",
			Fields: []integrations.Field{
				{Name: "url", Label: "Webhook URL", Secret: true, Help: "From an incoming webhook in Slack. It decides which channel gets the alerts."},
			},
			Connect: connect("Slack", true, slackBody),
		},
		{
			ID: "webhook", Name: "Webhook", Category: integrations.CategoryAlerts, Alerts: true,
			Description: "Sends the same alerts as JSON to any address, for other chat, paging and automation tools.",
			Fields: []integrations.Field{
				{Name: "url", Label: "Address", Secret: true, Help: "It must start with https:// and accept a POST request."},
			},
			Connect: connect("The webhook", false, func(m integrations.Message) any { return m }),
		},
	}
}

func (c *client) Notify(ctx context.Context, m integrations.Message) error {
	body, err := json.Marshal(c.body(m))
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return errors.New("the webhook address is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		// The usual error repeats the address, which is a secret.
		var wrapped *url.Error
		if errors.As(err, &wrapped) {
			err = wrapped.Err
		}
		return fmt.Errorf("%s could not be reached: %w", c.system, err)
	}
	defer res.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(res.Body, 200))
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("%s answered with status %d: %s", c.system, res.StatusCode, strings.TrimSpace(string(answer)))
	}
	return nil
}

var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func slackBody(m integrations.Message) any {
	link := func(text, url string) string {
		text = slackEscape.Replace(text)
		if url == "" {
			return "*" + text + "*"
		}
		return "*<" + url + "|" + strings.ReplaceAll(text, "|", "¦") + ">*"
	}
	lines := []string{link(m.Title, m.URL)}
	for _, a := range m.Alerts {
		mark := "🟡"
		if a.Urgent {
			mark = "🔴"
		}
		lines = append(lines, mark+" "+link(a.Title, a.URL)+" "+slackEscape.Replace(a.Detail))
	}
	if m.More > 0 {
		lines = append(lines, fmt.Sprintf("And %d more.", m.More))
	}
	if len(m.Fixed) > 0 {
		fixed := "✅ No longer a problem: " + slackEscape.Replace(strings.Join(m.Fixed, ", "))
		if m.MoreFixed > 0 {
			fixed += fmt.Sprintf(" and %d more", m.MoreFixed)
		}
		lines = append(lines, fixed)
	}
	return map[string]any{"text": strings.Join(lines, "\n"), "unfurl_links": false}
}
