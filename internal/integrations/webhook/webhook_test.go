package webhook

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
)

func TestSlackMessage(t *testing.T) {
	got := slackBody(integrations.Message{
		Title: "2 things need attention", URL: "https://clm.example/",
		Alerts: []integrations.Alert{
			{Title: "*.shop.example", Detail: "Ends in 2 days. Owner: R&D <web>.", URL: "https://clm.example/certificates/1", Urgent: true},
			{Title: "a|b", URL: "https://clm.example/x"},
		},
		More: 3, Fixed: []string{"old.example"}, MoreFixed: 1,
	}).(map[string]any)["text"]
	want := `*<https://clm.example/|2 things need attention>*
🔴 *<https://clm.example/certificates/1|*.shop.example>* Ends in 2 days. Owner: R&amp;D &lt;web&gt;.
🟡 *<https://clm.example/x|a¦b>* ` + `
And 3 more.
✅ No longer a problem: old.example and 1 more`
	if got != want {
		t.Errorf("got\n%s", got)
	}
}

func TestSend(t *testing.T) {
	var body []byte
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(status)
		w.Write([]byte("no_service"))
	}))
	kinds := Kinds(nil, true)
	made, err := kinds[1].Connect(map[string]string{"url": srv.URL + "/secret-token"})
	if err != nil {
		t.Fatal(err)
	}
	send := made.(integrations.Notifier)
	if err := send.Notify(t.Context(), integrations.Message{Title: "Hello", Alerts: []integrations.Alert{}}); err != nil {
		t.Fatal(err)
	}
	var m integrations.Message
	if json.Unmarshal(body, &m); m.Title != "Hello" || !strings.Contains(string(body), `"alerts":[]`) {
		t.Errorf("got %s", body)
	}
	status = http.StatusNotFound
	if err := send.Notify(t.Context(), m); err == nil || !strings.Contains(err.Error(), "404: no_service") {
		t.Errorf("got %v", err)
	}
	srv.Close()
	if err := send.Notify(t.Context(), m); err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Errorf("the error must not give the address away: %v", err)
	}
}

func TestAddresses(t *testing.T) {
	kinds := Kinds(nil, false)
	for url, want := range map[string][2]bool{ // Slack, any webhook
		"https://hooks.slack.com/services/x":             {true, true},
		"https://hooks.slack.com.evil.example/services/": {false, true},
		"http://hooks.slack.com/services/x":              {false, false},
		"hooks.slack.com":                                {false, false},
	} {
		for i := range want {
			if _, err := kinds[i].Connect(map[string]string{"url": url}); (err == nil) != want[i] {
				t.Errorf("%s with %s: got %v", kinds[i].ID, url, err)
			}
		}
	}
}
