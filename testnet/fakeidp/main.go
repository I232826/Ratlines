// Command fakeidp is a GitHub stand-in for testnet/run-enroll.sh only:
// its authorize endpoint signs in instantly as the current user, which
// the test switches with POST /set-user?login=NAME. Never run it anywhere
// real.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"net/url"
	"sync"
)

func main() {
	addr := flag.String("addr", ":9000", "listen address")
	flag.Parse()
	var mu sync.Mutex
	login := "anyrat"

	http.HandleFunc("/set-user", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		login = r.URL.Query().Get("login")
		mu.Unlock()
	})
	http.HandleFunc("/login/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		u, err := url.Parse(r.URL.Query().Get("redirect_uri"))
		if err != nil {
			http.Error(w, "bad redirect_uri", 400)
			return
		}
		q := u.Query()
		q.Set("code", "code-"+r.URL.Query().Get("code_challenge"))
		q.Set("state", r.URL.Query().Get("state"))
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	http.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("client_secret") != "test-secret" {
			json.NewEncoder(w).Encode(map[string]string{"error": "incorrect_client_credentials"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"access_token": "tok", "token_type": "bearer"})
	})
	http.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"login": login, "id": len(login) + 1000})
	})
	http.HandleFunc("/user/emails", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]any{})
	})
	log.Fatal(http.ListenAndServe(*addr, nil))
}
