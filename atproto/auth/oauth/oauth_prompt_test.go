package oauth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

type promptTestTransport func(*http.Request) (*http.Response, error)

func (f promptTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAuthFlowPrompt(t *testing.T) {
	metadata, err := os.ReadFile("testdata/bsky-entryway-authorization-server.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		prompt string
		legacy bool
	}{
		{name: "legacy", legacy: true},
		{name: "empty"},
		{name: "create", prompt: "create"},
		{name: "login", prompt: "login"},
		{name: "select_account", prompt: "select_account"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			cfg := NewPublicConfig("https://client.example/metadata.json", "https://client.example/callback", []string{"atproto"})
			store := NewMemStore()
			app := NewClientApp(&cfg, store)
			var form url.Values
			var requests int
			client := &http.Client{Transport: promptTestTransport(func(req *http.Request) (*http.Response, error) {
				status := http.StatusOK
				body := string(metadata)
				headers := make(http.Header)
				switch req.URL.Path {
				case "/.well-known/oauth-authorization-server":
					if req.Method != http.MethodGet {
						t.Errorf("metadata method = %s", req.Method)
					}
				case "/oauth/par":
					requests++
					if req.Method != http.MethodPost || req.Header.Get("DPoP") == "" {
						t.Error("expected a DPoP-authenticated PAR POST")
					}
					if err := req.ParseForm(); err != nil {
						return nil, err
					}
					form = req.PostForm
					if form.Get("prompt") != tc.prompt || form.Has("prompt") != (tc.prompt != "") {
						t.Errorf("unexpected prompt: %v", form["prompt"])
					}
					if requests == 1 {
						status = http.StatusBadRequest
						headers.Set("DPoP-Nonce", "test-nonce")
						body = `{"error":"use_dpop_nonce"}`
					} else {
						status = http.StatusCreated
						body = `{"request_uri":"urn:example:request","expires_in":60}`
					}
				default:
					t.Errorf("unexpected request: %s", req.URL)
					status = http.StatusNotFound
				}
				headers.Set("Content-Type", "application/json")
				return &http.Response{
					StatusCode: status,
					Header:     headers,
					Body:       io.NopCloser(strings.NewReader(body)),
					Request:    req,
				}, nil
			})}
			app.Client = client
			app.Resolver.Client = client

			var redirect string
			var err error
			if tc.legacy {
				redirect, err = app.StartAuthFlow(ctx, "https://bsky.social")
			} else {
				redirect, err = app.StartAuthFlowWithOptions(ctx, "https://bsky.social", AuthFlowOptions{Prompt: tc.prompt})
			}
			if err != nil {
				t.Fatal(err)
			}
			if requests != 2 {
				t.Fatalf("PAR requests = %d, want 2", requests)
			}
			if form.Has("login_hint") || form.Get("code_challenge") == "" || form.Get("code_challenge_method") != "S256" {
				t.Errorf("unexpected PAR parameters: %v", form)
			}
			u, err := url.Parse(redirect)
			if err != nil {
				t.Fatal(err)
			}
			if u.Query().Has("prompt") || u.Query().Get("request_uri") != "urn:example:request" || u.Query().Get("client_id") != cfg.ClientID {
				t.Errorf("unexpected redirect: %s", redirect)
			}
			info, err := store.GetAuthRequestInfo(ctx, form.Get("state"))
			if err != nil {
				t.Fatal(err)
			}
			if info.AccountDID != nil || info.PKCEVerifier == "" || info.RequestURI != "urn:example:request" {
				t.Errorf("unexpected persisted authorization request: %+v", info)
			}
		})
	}
}

func TestSendAuthRequestPromptAndLoginHint(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		t.Run(map[bool]string{true: "legacy", false: "options"}[legacy], func(t *testing.T) {
			cfg := NewPublicConfig("https://client.example/metadata.json", "https://client.example/callback", []string{"atproto"})
			app := NewClientApp(&cfg, NewMemStore())
			meta := &AuthServerMetadata{
				Issuer:                             "https://bsky.social",
				PushedAuthorizationRequestEndpoint: "https://bsky.social/oauth/par",
			}
			app.Client = &http.Client{Transport: promptTestTransport(func(req *http.Request) (*http.Response, error) {
				if err := req.ParseForm(); err != nil {
					return nil, err
				}
				if req.PostForm.Get("login_hint") != "alice.example" {
					t.Errorf("unexpected login_hint: %v", req.PostForm["login_hint"])
				}
				if legacy && req.PostForm.Has("prompt") || !legacy && req.PostForm.Get("prompt") != "login" {
					t.Errorf("unexpected prompt: %v", req.PostForm["prompt"])
				}
				body, err := json.Marshal(PushedAuthResponse{RequestURI: "urn:example:request", ExpiresIn: 60})
				if err != nil {
					return nil, err
				}
				return &http.Response{StatusCode: http.StatusCreated, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body))), Request: req}, nil
			})}
			var err error
			if legacy {
				_, err = app.SendAuthRequest(context.Background(), meta, cfg.Scopes, "alice.example")
			} else {
				_, err = app.SendAuthRequestWithOptions(context.Background(), meta, cfg.Scopes, "alice.example", AuthFlowOptions{Prompt: "login"})
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
