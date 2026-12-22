package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/pheerlessliter/clusterfuck-clm/internal/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/auth"
	"github.com/pheerlessliter/clusterfuck-clm/internal/testidp"
)

func TestSingleSignOn(t *testing.T) {
	f := setup(t)
	idp := testidp.New()
	okta := httptest.NewServer(idp)
	t.Cleanup(okta.Close)
	idp.URL = okta.URL

	sso := &auth.SSO{Name: "Okta", Issuer: okta.URL, ClientID: testidp.ClientID, ClientSecret: testidp.ClientSecret,
		Scopes: []string{"openid", "groups"}, GroupsClaim: "groups"}
	handler, err := (&api.Server{Store: f.store, Version: "test", Kinds: f.kinds, Secrets: f.secrets, SSO: sso}).Handler()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/", handler)
	mux.HandleFunc("/", func(http.ResponseWriter, *http.Request) {}) // the web UI
	app := httptest.NewServer(mux)
	t.Cleanup(app.Close)
	sso.RedirectURL = app.URL + api.SSOCallback
	f.url = app.URL + "/api/v1"
	admin := f.signIn("admin", password)

	// browser signs in and returns where it ended up, and as whom.
	browser := func(jar http.CookieJar, back string) (string, *api.Me) {
		t.Helper()
		c := &http.Client{Jar: jar}
		res, err := c.Get(f.url + "/session/sso?return=" + url.QueryEscape(back))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		end := res.Request.URL.RequestURI()
		if res.Request.URL.Host != strings.TrimPrefix(app.URL, "http://") {
			t.Fatalf("ended up at %s", res.Request.URL)
		}
		res, err = c.Get(f.url + "/me")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return end, nil
		}
		me := &api.Me{}
		if err := json.NewDecoder(res.Body).Decode(me); err != nil {
			t.Fatal(err)
		}
		return end, me
	}
	jar := func() http.CookieJar { j, _ := cookiejar.New(nil); return j }

	// Nobody has set up any groups: everyone is a viewer.
	idp.Set(obj{"sub": "1", "preferred_username": "kim@corp.example", "name": "Kim", "groups": []string{"Edge-Team", "Everyone"}}, false, false)
	kim := jar()
	end, me := browser(kim, "/domains?q=x")
	if end != "/domains?q=x" || me == nil || me.Username != "kim@corp.example" || me.DisplayName != "Kim" || me.Role != api.Viewer || !me.Sso {
		t.Fatalf("got %s and %+v", end, me)
	}

	// A team's group makes Kim a member of it at once, without a new sign-in.
	var team api.Team
	admin.want(201, "POST", "/teams", obj{"name": "Edge", "memberIds": []string{}, "ssoGroup": " edge-TEAM "}, &team)
	if len(team.Members) != 1 || !team.Members[0].ViaGroup || *team.SsoGroup != "edge-TEAM" {
		t.Fatalf("got %+v", team)
	}
	whoami := func(j http.CookieJar) (me api.Me) {
		t.Helper()
		res, err := (&http.Client{Jar: j}).Get(f.url + "/me")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		json.NewDecoder(res.Body).Decode(&me)
		return me
	}
	if me := whoami(kim); me.Role != api.Member || len(me.Teams) != 1 {
		t.Fatalf("got %+v", me)
	}
	var groups api.RoleGroups
	admin.want(200, "PUT", "/role-groups", obj{"admin": []string{}, "operator": []string{"EVERYONE", "everyone", " "}, "member": []string{}}, &groups)
	if len(groups.Operator) != 1 || !slices.Equal(groups.Seen, []string{"edge-team", "everyone"}) {
		t.Fatalf("got %+v", groups)
	}
	if me := whoami(kim); me.Role != api.Operator {
		t.Fatalf("got %+v", me)
	}

	// Kim leaves both groups. The next sign-in takes everything away again.
	idp.Set(obj{"sub": "1", "preferred_username": "kim@corp.example", "name": "Kim L", "groups": "Other"}, true, false)
	if _, me := browser(kim, "/"); me == nil || me.Role != api.Viewer || len(me.Teams) != 0 || me.DisplayName != "Kim L" {
		t.Fatalf("got %+v", me)
	}

	// The name of a local account does not give access to it.
	idp.Set(obj{"sub": "2", "preferred_username": "Admin", "groups": []string{}}, false, false)
	_, me = browser(jar(), "/")
	if me == nil || me.Username != "Admin (SSO)" || me.Role != api.Viewer {
		t.Fatalf("got %+v", me)
	}
	admin.want(409, "PATCH", "/users/"+me.Id.String(), obj{"password": "a long enough password"}, nil)
	var user api.User
	admin.want(200, "PATCH", "/users/"+me.Id.String(), obj{"role": "operator"}, &user)
	if !user.Sso || user.EffectiveRole != api.Operator {
		t.Fatalf("got %+v", user)
	}
	client{fixture: f}.want(401, "POST", "/session", obj{"username": "Admin (SSO)", "password": "x"}, nil)

	// Tokens stop once their owner has not signed in for a while.
	secret, hash := auth.NewSecret("clm_")
	if _, err := f.store.Exec(t.Context(), `INSERT INTO api_tokens (user_id, name, token_hash, role, expires_at) VALUES ($1, 't', $2, 'viewer', now() + interval '1 day')`, me.Id, hash); err != nil {
		t.Fatal(err)
	}
	token := client{fixture: f, bearer: secret}
	token.want(200, "GET", "/me", nil, nil)
	if _, err := f.store.Exec(t.Context(), `UPDATE users SET sso_signed_in_at = now() - interval '31 days' WHERE id = $1`, me.Id); err != nil {
		t.Fatal(err)
	}
	token.want(401, "GET", "/me", nil, nil)

	admin.want(200, "PATCH", "/users/"+me.Id.String(), obj{"disabled": true}, nil)
	if end, me := browser(jar(), "/"); me != nil || end != "/?sso=disabled" {
		t.Fatalf("got %s and %+v", end, me)
	}

	// Things that must not sign anyone in.
	idp.Set(obj{"sub": "3", "preferred_username": "eve"}, false, true)
	if end, me := browser(jar(), "/"); me != nil || end != "/?sso=failed" {
		t.Fatalf("a token from another sign-in: got %s and %+v", end, me)
	}
	idp.Set(nil, false, false)
	if end, me := browser(jar(), "/"); me != nil || end != "/?sso=refused" {
		t.Fatalf("got %s and %+v", end, me)
	}
	res, err := http.Get(app.URL + api.SSOCallback + "?state=&code=x")
	if err != nil || res.Request.URL.RequestURI() != "/?sso=expired" {
		t.Fatalf("a callback that this browser did not start: got %v: %v", res, err)
	}
	idp.Set(obj{"sub": "1", "preferred_username": "kim@corp.example"}, false, false)
	for _, back := range []string{"https://evil.example/", "//evil.example", `/\evil.example`, "domains"} {
		if end, _ := browser(jar(), back); end != "/" {
			t.Errorf("%s: ended up at %s", back, end)
		}
	}
}
