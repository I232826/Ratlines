package enroll

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The device side of enrollment: Begin asks the server for a login link
// and code to show; Wait polls until someone signed in and approved it.

var client = &http.Client{Timeout: 15 * time.Second}

// Begin starts enrolling a device at server.
func Begin(ctx context.Context, server string, req StartRequest) (StartResponse, error) {
	var st StartResponse
	body, _ := json.Marshal(req)
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(server, "/")+"/v1/enroll/start", bytes.NewReader(body))
	if err != nil {
		return st, err
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(r)
	if err != nil {
		return st, fmt.Errorf("can't reach the enrollment server: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return st, fmt.Errorf("enrollment refused: %s", strings.TrimSpace(string(msg)))
	}
	return st, json.NewDecoder(resp.Body).Decode(&st)
}

// Wait polls until the enrollment is approved (returning the device's
// certificate), refused, or expired. tick, if set, is called on each
// unanswered poll (true) or failed one (false).
func Wait(ctx context.Context, server string, st StartResponse, tick func(ok bool)) (Result, error) {
	deadline := time.Now().Add(time.Duration(st.ExpiresIn) * time.Second)
	poll := strings.TrimRight(server, "/") + "/v1/enroll/poll?id=" + url.QueryEscape(st.ID) + "&token=" + url.QueryEscape(st.PollToken)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-time.After(2 * time.Second):
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, poll, nil)
		if err != nil {
			return Result{}, err
		}
		resp, err := client.Do(r)
		if err != nil {
			if tick != nil {
				tick(false)
			}
			continue
		}
		switch resp.StatusCode {
		case http.StatusAccepted:
			resp.Body.Close()
			if tick != nil {
				tick(true)
			}
			continue
		case http.StatusOK:
			var res Result
			err := json.NewDecoder(resp.Body).Decode(&res)
			resp.Body.Close()
			return res, err
		default:
			var e struct {
				Error string `json:"error"`
			}
			json.NewDecoder(resp.Body).Decode(&e)
			resp.Body.Close()
			if e.Error == "" {
				e.Error = resp.Status
			}
			return Result{}, fmt.Errorf("enrollment failed: %s", e.Error)
		}
	}
	return Result{}, fmt.Errorf("the link expired before anyone approved it")
}
