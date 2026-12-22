// Package testidp is a small OpenID Connect provider for tests. It signs in
// whoever Claims describes, without asking.
package testidp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	ClientID     = "clm"
	ClientSecret = "test-secret"
)

type Provider struct {
	URL string // set it once the server has an address

	mu       sync.Mutex
	key      *rsa.PrivateKey
	claims   map[string]any
	thin     bool
	badNonce bool
	codes    map[string]login
}

type login struct{ nonce, challenge, redirect string }

func New() *Provider {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return &Provider{key: key, codes: map[string]login{}}
}

// Set chooses who signs in next. A thin provider leaves everything but the
// subject out of the ID token, as Okta can.
func (p *Provider) Set(claims map[string]any, thin, badNonce bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.claims, p.thin, p.badNonce = claims, thin, badNonce
}

var b64 = base64.RawURLEncoding.EncodeToString

func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	answer := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		answer(map[string]any{
			"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/keys", "userinfo_endpoint": p.URL + "/userinfo", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	case "/keys":
		answer(map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "1",
			"n": b64(p.key.N.Bytes()), "e": b64(big.NewInt(int64(p.key.E)).Bytes()),
		}}})
	case "/authorize":
		q := r.URL.Query()
		back := url.Values{"state": {q.Get("state")}}
		if p.claims == nil {
			back.Set("error", "access_denied")
		} else {
			code := rand.Text()
			p.codes[code] = login{q.Get("nonce"), q.Get("code_challenge"), q.Get("redirect_uri")}
			back.Set("code", code)
		}
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
	case "/token":
		id, secret, _ := r.BasicAuth()
		code := r.PostFormValue("code")
		l, ok := p.codes[code]
		delete(p.codes, code)
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if !ok || id != ClientID || secret != ClientSecret || b64(sum[:]) != l.challenge || r.PostFormValue("redirect_uri") != l.redirect {
			w.WriteHeader(http.StatusBadRequest)
			answer(map[string]any{"error": "invalid_grant"})
			return
		}
		claims := map[string]any{"iss": p.URL, "aud": ClientID, "sub": p.claims["sub"], "nonce": l.nonce,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
		if p.badNonce {
			claims["nonce"] = "someone else's"
		}
		if !p.thin {
			for k, v := range p.claims {
				claims[k] = v
			}
		}
		answer(map[string]any{"access_token": "access", "token_type": "Bearer", "expires_in": 3600, "id_token": p.sign(claims)})
	case "/userinfo":
		if !strings.EqualFold(r.Header.Get("Authorization"), "Bearer access") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		answer(p.claims)
	default:
		http.NotFound(w, r)
	}
}

func (p *Provider) sign(claims map[string]any) string {
	body, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}
	head := b64([]byte(`{"alg":"RS256","kid":"1"}`)) + "." + b64(body)
	sum := sha256.Sum256([]byte(head))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return head + "." + b64(sig)
}
