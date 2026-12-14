package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	testClientSecret  = "dummy-oidc-client-secret"
	authorizationCode = "code"
)

type grant struct {
	challenge, redirect, mode string
}

type provider struct {
	issuer        string
	key, wrongKey *rsa.PrivateKey
	mu            sync.Mutex
	codes         map[string]grant
	refreshes     map[string]string
}

func main() {
	issuer := flag.String("issuer", "", "test issuer URL")
	flag.Parse()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	wrongKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	p := &provider{issuer: *issuer, key: key, wrongKey: wrongKey, codes: map[string]grant{}, refreshes: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("GET /jwks", p.jwks)
	server := &http.Server{Addr: ":8443", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServeTLS("/tls/tls.crt", "/tls/tls.key"))
}

func (p *provider) jwks(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
		"kty": "RSA", "kid": "test", "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(p.key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.key.E)).Bytes()),
	}}})
}

func (p *provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != "browser-ui" || q.Get("response_type") != authorizationCode || !strings.Contains(" "+q.Get("scope")+" ", " openid ") || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "invalid authorization request", http.StatusBadRequest)
		return
	}
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || redirect.Scheme != "https" || redirect.Host != "alerts.oidc.auth-gateway.test" {
		http.Error(w, "invalid callback", http.StatusBadRequest)
		return
	}
	code := rand.Text()
	p.mu.Lock()
	p.codes[code] = grant{challenge: q.Get("code_challenge"), redirect: redirect.String(), mode: q.Get("test_mode")}
	p.mu.Unlock()
	values := redirect.Query()
	values.Set(authorizationCode, code)
	values.Set("state", q.Get("state"))
	redirect.RawQuery = values.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (p *provider) token(w http.ResponseWriter, r *http.Request) {
	client, secret, ok := r.BasicAuth()
	if !ok || client != "browser-ui" || secret != testClientSecret {
		http.Error(w, "invalid client", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	mode := ""
	p.mu.Lock()
	switch r.Form.Get("grant_type") {
	case "authorization_code":
		g, exists := p.codes[r.Form.Get(authorizationCode)]
		delete(p.codes, r.Form.Get(authorizationCode))
		digest := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !exists || g.redirect != r.Form.Get("redirect_uri") || g.challenge != base64.RawURLEncoding.EncodeToString(digest[:]) {
			p.mu.Unlock()
			http.Error(w, "invalid grant", http.StatusBadRequest)
			return
		}
		mode = g.mode
	case "refresh_token":
		var exists bool
		_, exists = p.refreshes[r.Form.Get("refresh_token")]
		if !exists {
			p.mu.Unlock()
			http.Error(w, "invalid refresh", http.StatusBadRequest)
			return
		}
		mode = "refreshed"
	default:
		p.mu.Unlock()
		http.Error(w, "invalid grant type", http.StatusBadRequest)
		return
	}
	refresh := rand.Text()
	p.refreshes[refresh] = mode
	p.mu.Unlock()
	now := time.Now()
	claims := map[string]any{"iss": p.issuer, "aud": "browser-ui", "sub": "test-user", "exp": now.Add(time.Hour).Unix(), "iat": now.Unix(), "email": "test@example.test", "groups": []string{"observability"}}
	key := p.key
	switch mode {
	case "denied":
		claims["groups"] = []string{"unrelated"}
	case "missing-subject":
		delete(claims, "sub")
	case "missing-expiry":
		delete(claims, "exp")
	case "wrong-audience":
		claims["aud"] = "other-client"
	case "wrong-issuer":
		claims["iss"] = "https://other.example.test"
	case "bad-signature":
		key = p.wrongKey
	case "refreshed":
		claims["sub"] = "refreshed-user"
	}
	header, _ := json.Marshal(map[string]string{"typ": "JWT", "alg": "RS256", "kid": "test"})
	payload, _ := json.Marshal(claims)
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		http.Error(w, "signing failed", http.StatusInternalServerError)
		return
	}
	expires := 3600
	if mode == "refresh" {
		expires = 2
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "opaque-test-access-token", "token_type": "Bearer", "expires_in": expires, "id_token": unsigned + "." + base64.RawURLEncoding.EncodeToString(signature), "refresh_token": refresh})
}
