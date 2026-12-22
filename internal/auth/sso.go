package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// SSO signs people in through an OpenID Connect provider, such as Okta.
type SSO struct {
	Name         string // on the sign-in button
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
	GroupsClaim  string

	mu       sync.Mutex
	provider *oidc.Provider
}

// Person is who the provider says has signed in.
type Person struct {
	Subject  string // unique across providers
	Username string
	Name     string
	Groups   []string // lowercase
}

var ssoHTTP = &http.Client{Timeout: 15 * time.Second}

// connect reads the provider's configuration when it is first needed, so that
// this server also starts while the provider is down.
func (s *SSO) connect(ctx context.Context) (*oidc.Provider, *oauth2.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.provider == nil {
		// The provider keeps this context to refresh its keys later.
		p, err := oidc.NewProvider(oidc.ClientContext(context.WithoutCancel(ctx), ssoHTTP), s.Issuer)
		if err != nil {
			return nil, nil, err
		}
		s.provider = p
	}
	return s.provider, &oauth2.Config{
		ClientID: s.ClientID, ClientSecret: s.ClientSecret, RedirectURL: s.RedirectURL,
		Endpoint: s.provider.Endpoint(), Scopes: s.Scopes,
	}, nil
}

// Start returns the provider's page to send a browser to.
func (s *SSO) Start(ctx context.Context, state, nonce, verifier string) (string, error) {
	_, cfg, err := s.connect(ctx)
	if err != nil {
		return "", err
	}
	return cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), nil
}

// Finish turns the code that the browser came back with into a person.
func (s *SSO) Finish(ctx context.Context, code, nonce, verifier string) (Person, error) {
	provider, cfg, err := s.connect(ctx)
	if err != nil {
		return Person{}, err
	}
	ctx = oidc.ClientContext(ctx, ssoHTTP)
	token, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return Person{}, err
	}
	raw, _ := token.Extra("id_token").(string)
	if raw == "" {
		return Person{}, errors.New("the provider sent no ID token")
	}
	id, err := provider.Verifier(&oidc.Config{ClientID: s.ClientID}).Verify(ctx, raw)
	if err != nil {
		return Person{}, err
	}
	if id.Nonce != nonce {
		return Person{}, errors.New("the ID token belongs to another sign-in")
	}
	claims := map[string]json.RawMessage{}
	if err := id.Claims(&claims); err != nil {
		return Person{}, err
	}
	// Okta leaves claims out of the ID token when it also issues an access token.
	if provider.UserInfoEndpoint() != "" && (claims[s.GroupsClaim] == nil || claims["preferred_username"] == nil) {
		info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err != nil {
			return Person{}, fmt.Errorf("user info: %w", err)
		}
		if info.Subject != id.Subject {
			return Person{}, errors.New("the user info belongs to someone else")
		}
		more := map[string]json.RawMessage{}
		if err := info.Claims(&more); err != nil {
			return Person{}, err
		}
		for k, v := range more {
			if claims[k] == nil {
				claims[k] = v
			}
		}
	}
	text := func(names ...string) (out string) {
		for _, n := range names {
			if json.Unmarshal(claims[n], &out); out != "" {
				return out
			}
		}
		return id.Subject
	}
	p := Person{Subject: id.Issuer + "|" + id.Subject, Username: text("preferred_username", "email"), Groups: []string{}}
	p.Name = p.Username
	if n := text("name"); n != id.Subject {
		p.Name = n
	}
	var groups []string
	if err := json.Unmarshal(claims[s.GroupsClaim], &groups); err != nil {
		var one string // some providers send a single group on its own
		if json.Unmarshal(claims[s.GroupsClaim], &one); one != "" {
			groups = []string{one}
		}
	}
	for _, g := range groups {
		p.Groups = append(p.Groups, strings.ToLower(g))
	}
	slices.Sort(p.Groups)
	p.Groups = slices.Compact(p.Groups)
	return p, nil
}
