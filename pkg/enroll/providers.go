package enroll

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Identity is who signed in, as one or more matchable strings:
//
//	github:<login>                 (GitHub, by login)
//	<provider>:email:<address>     (only for emails the provider verified)
//	<provider>:sub:<subject>       (the provider's stable account ID)
type Identity struct {
	Provider string
	Display  string   // shown to the user
	Keys     []string // what config "identity" entries are matched against
}

// provider runs one sign-in.
type provider interface {
	// AuthURL is where to send the browser.
	AuthURL(state, challenge, redirect string) string
	// Identify exchanges the authorization code and returns who it is.
	Identify(ctx context.Context, code, verifier, redirect string) (Identity, error)
}

var httpClient = &http.Client{Timeout: 15 * time.Second}

// pkceChallenge is the S256 code challenge for a verifier.
func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// --- GitHub (OAuth 2.0, not OpenID Connect)

type github struct {
	clientID, clientSecret string
	webBase, apiBase       string // overridable for tests
}

func newGitHub(c ProviderConfig) *github {
	g := &github{clientID: c.ClientID, clientSecret: c.ClientSecret, webBase: "https://github.com", apiBase: "https://api.github.com"}
	if c.WebBase != "" {
		g.webBase = strings.TrimRight(c.WebBase, "/")
	}
	if c.APIBase != "" {
		g.apiBase = strings.TrimRight(c.APIBase, "/")
	}
	return g
}

func (g *github) AuthURL(state, challenge, redirect string) string {
	q := url.Values{
		"client_id":             {g.clientID},
		"redirect_uri":          {redirect},
		"scope":                 {"read:user user:email"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"allow_signup":          {"false"},
	}
	return g.webBase + "/login/oauth/authorize?" + q.Encode()
}

func (g *github) Identify(ctx context.Context, code, verifier, redirect string) (Identity, error) {
	tok, err := exchange(ctx, g.webBase+"/login/oauth/access_token", url.Values{
		"client_id":     {g.clientID},
		"client_secret": {g.clientSecret},
		"code":          {code},
		"redirect_uri":  {redirect},
		"code_verifier": {verifier},
	})
	if err != nil {
		return Identity{}, err
	}
	var user struct {
		Login string `json:"login"`
		ID    int64  `json:"id"`
	}
	if err := getJSON(ctx, g.apiBase+"/user", tok, &user); err != nil {
		return Identity{}, err
	}
	if user.Login == "" || user.ID == 0 {
		return Identity{}, fmt.Errorf("github: no user in response")
	}
	id := Identity{
		Provider: "github",
		Display:  "@" + user.Login + " on GitHub",
		Keys:     []string{"github:" + strings.ToLower(user.Login), fmt.Sprintf("github:sub:%d", user.ID)},
	}
	var emails []struct {
		Email    string `json:"email"`
		Verified bool   `json:"verified"`
	}
	if getJSON(ctx, g.apiBase+"/user/emails", tok, &emails) == nil {
		for _, e := range emails {
			if e.Verified && e.Email != "" {
				id.Keys = append(id.Keys, "github:email:"+strings.ToLower(e.Email))
			}
		}
	}
	return id, nil
}

// --- Generic OpenID Connect (Google, Microsoft, others)

type oidc struct {
	name                    string
	clientID, clientSecret  string
	authEP, tokenEP, infoEP string
}

// newOIDC reads the provider's discovery document. Only the endpoints
// are used: identity comes from the userinfo endpoint, called with the
// access token we just received from the token endpoint over TLS, so no
// ID-token signature handling (or Microsoft's per-tenant issuer
// templates) is needed.
func newOIDC(ctx context.Context, name string, c ProviderConfig) (*oidc, error) {
	if c.Issuer == "" {
		return nil, fmt.Errorf("enroll: provider %q needs an issuer", name)
	}
	var disc struct {
		Auth     string `json:"authorization_endpoint"`
		Token    string `json:"token_endpoint"`
		UserInfo string `json:"userinfo_endpoint"`
	}
	if err := getJSON(ctx, strings.TrimRight(c.Issuer, "/")+"/.well-known/openid-configuration", "", &disc); err != nil {
		return nil, fmt.Errorf("enroll: %s discovery: %w", name, err)
	}
	if disc.Auth == "" || disc.Token == "" || disc.UserInfo == "" {
		return nil, fmt.Errorf("enroll: %s discovery is missing endpoints", name)
	}
	return &oidc{name: name, clientID: c.ClientID, clientSecret: c.ClientSecret, authEP: disc.Auth, tokenEP: disc.Token, infoEP: disc.UserInfo}, nil
}

func (o *oidc) AuthURL(state, challenge, redirect string) string {
	q := url.Values{
		"client_id":             {o.clientID},
		"redirect_uri":          {redirect},
		"response_type":         {"code"},
		"scope":                 {"openid email profile"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"prompt":                {"select_account"},
	}
	sep := "?"
	if strings.Contains(o.authEP, "?") {
		sep = "&"
	}
	return o.authEP + sep + q.Encode()
}

func (o *oidc) Identify(ctx context.Context, code, verifier, redirect string) (Identity, error) {
	tok, err := exchange(ctx, o.tokenEP, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {o.clientID},
		"client_secret": {o.clientSecret},
		"code":          {code},
		"redirect_uri":  {redirect},
		"code_verifier": {verifier},
	})
	if err != nil {
		return Identity{}, err
	}
	var info struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified any    `json:"email_verified"` // bool, or "true" from some providers
		Name          string `json:"name"`
	}
	if err := getJSON(ctx, o.infoEP, tok, &info); err != nil {
		return Identity{}, err
	}
	if info.Sub == "" {
		return Identity{}, fmt.Errorf("%s: userinfo has no subject", o.name)
	}
	id := Identity{Provider: o.name, Keys: []string{o.name + ":sub:" + info.Sub}}
	id.Display = info.Name
	// Only a verified email may identify anyone. Microsoft in particular
	// doesn't guarantee its email claim is verified (accounts have been
	// taken over through that); match Microsoft users by sub instead.
	if verified(info.EmailVerified) && info.Email != "" {
		id.Keys = append(id.Keys, o.name+":email:"+strings.ToLower(info.Email))
		if id.Display == "" {
			id.Display = info.Email
		}
	}
	if id.Display == "" {
		id.Display = o.name + " account " + info.Sub
	}
	return id, nil
}

func verified(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x == "true"
	}
	return false
}

// --- HTTP helpers

func exchange(ctx context.Context, endpoint string, form url.Values) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("token exchange: %w", err)
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", fmt.Errorf("token exchange: %s: %w", resp.Status, err)
	}
	if out.AccessToken == "" {
		return "", fmt.Errorf("token exchange failed: %s %s", out.Error, out.Description)
	}
	return out.AccessToken, nil
}

func getJSON(ctx context.Context, u, token string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}
