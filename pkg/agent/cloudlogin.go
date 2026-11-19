package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ratlines/pkg/agentapi"
	"ratlines/pkg/cert"
	"ratlines/pkg/coord"
)

// CloudLogin approves a sign-in to a Ratlines cloud on this device
// (certificates only: the browser shows a code, this device vouches for
// its owner).
type CloudLogin struct {
	Cert cert.Certificate
	Key  *cert.SigningIdentity
}

var cloudClient = &http.Client{Timeout: 20 * time.Second}

func cloudBase(server string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(server))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("the cloud's address should look like https://cloud.example")
	}
	return u.Scheme + "://" + u.Host, nil
}

func (c *CloudLogin) call(ctx context.Context, method, server, path string, body []byte, out any) error {
	base, err := cloudBase(server)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := coord.SignRequest(req, body, c.Cert, c.Key); err != nil {
		return err
	}
	resp, err := cloudClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("%s", strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Info is who asks to sign in with code: the browser's address and
// software.
func (c *CloudLogin) Info(ctx context.Context, server, code string) (any, error) {
	var v map[string]any
	err := c.call(ctx, http.MethodGet, server, "/api/device-login?code="+url.QueryEscape(code), nil, &v)
	return v, err
}

// Approve signs the browser showing code in as this device's owner.
func (c *CloudLogin) Approve(ctx context.Context, server, code string) (any, error) {
	base, err := cloudBase(server)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]string{"code": code, "server": base})
	var v map[string]any
	err = c.call(ctx, http.MethodPost, server, "/api/device-login", body, &v)
	return v, err
}

// API adapts it to the agent API.
func (c *CloudLogin) API() agentapi.CloudLoginControl { return c }
