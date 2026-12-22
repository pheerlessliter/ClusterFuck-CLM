package ns1

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

// Writer is a Client that may write validation records.
type Writer struct{ *Client }

var _ integrations.RecordWriter = Writer{}

// record keeps answers as they are, because they can carry settings that this
// does not know.
type record struct {
	Zone    string            `json:"zone,omitempty"`
	Domain  string            `json:"domain,omitempty"`
	Type    string            `json:"type,omitempty"`
	TTL     int               `json:"ttl,omitempty"`
	Answers []json.RawMessage `json:"answers"`
}

func holds(value string) func(json.RawMessage) bool {
	return func(raw json.RawMessage) bool {
		var a struct {
			Answer []string `json:"answer"`
		}
		return json.Unmarshal(raw, &a) == nil && strings.Join(a.Answer, "") == value
	}
}

func (w Writer) read(ctx context.Context, z integrations.Zone, name string) (path string, r record, err error) {
	path = "/zones/" + url.PathEscape(z.Name) + "/" + url.PathEscape(name) + "/TXT"
	return path, r, w.rest.Call(ctx, "GET", path, "application/json", nil, &r)
}

func (w Writer) AddTXT(ctx context.Context, z integrations.Zone, name, value string) error {
	answer, err := json.Marshal(map[string][]string{"answer": {value}})
	if err != nil {
		return err
	}
	path, r, err := w.read(ctx, z, name)
	if errors.Is(err, rest.ErrNotFound) {
		return w.rest.Change(ctx, "PUT", path, record{z.Name, name, "TXT", 60, []json.RawMessage{answer}}, nil)
	}
	if err != nil || slices.ContainsFunc(r.Answers, holds(value)) {
		return err
	}
	return w.rest.Change(ctx, "POST", path, record{Answers: append(r.Answers, answer)}, nil)
}

func (w Writer) RemoveTXT(ctx context.Context, z integrations.Zone, name, value string) error {
	path, r, err := w.read(ctx, z, name)
	if errors.Is(err, rest.ErrNotFound) {
		return nil
	}
	if err != nil || !slices.ContainsFunc(r.Answers, holds(value)) {
		return err
	}
	left := slices.DeleteFunc(r.Answers, holds(value))
	if len(left) == 0 {
		return w.rest.Change(ctx, "DELETE", path, nil, nil)
	}
	return w.rest.Change(ctx, "POST", path, record{Answers: left}, nil)
}
