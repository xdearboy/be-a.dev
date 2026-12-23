package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testSHA      = "0123456789abcdef0123456789abcdef01234567"
	testZone     = "$ORIGIN be-a.dev.\n$TTL 300\nbe-a.dev. 300 IN SOA ns1.be-a.dev. admin.be-a.dev. 2026122301 3600 600 604800 300\nbe-a.dev. 86400 IN NS ns1.be-a.dev.\nns1.be-a.dev. 86400 IN A 130.78.191.155\nfl.be-a.dev. 300 IN CNAME elowenmarsh.github.io.\n"
	testJWKID    = "test-key-1"
	testWorkflow = "sync-zones.yml"
)

func TestLoadConfigUsesGitHubJWKSURI(t *testing.T) {
	t.Setenv("OIDC_ISSUER", defaultIssuer)
	t.Setenv("OIDC_JWKS_URL", "")

	cfg := loadConfig()
	if want := defaultIssuer + "/.well-known/jwks"; cfg.jwksURL != want {
		t.Fatalf("JWKS URL = %q, want %q", cfg.jwksURL, want)
	}
}

func testConfig(jwksURL, k8sURL, tokenFile string) config {
	issuer := "https://token.actions.githubusercontent.com"
	return config{
		issuer:      issuer,
		jwksURL:     jwksURL,
		audience:    defaultAudience,
		repo:        defaultRepo,
		owner:       defaultOwner,
		k8sAPI:      strings.TrimRight(k8sURL, "/"),
		tokenFile:   tokenFile,
		rolloutWait: 6 * time.Second,
	}
}

func generateKeyAndJWKS(t *testing.T) (*rsa.PrivateKey, *httptest.Server) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	doc := jwksResponse{Keys: []jwk{{
		Kty: "RSA", Kid: testJWKID, Use: "sig", Alg: "RS256",
		N: base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
	}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(srv.Close)
	return priv, srv
}

func testClaims() claims {
	now := time.Now()
	return claims{
		Issuer:          "https://token.actions.githubusercontent.com",
		Audience:        defaultAudience,
		IssuedAt:        now.Unix(),
		Expires:         now.Add(5 * time.Minute).Unix(),
		Repository:      defaultRepo,
		RepositoryOwner: defaultOwner,
		Ref:             "refs/heads/main",
		EventName:       "push",
		Workflow:        "Compile & Sync Zones",
		WorkflowRef:     defaultRepo + "/.github/workflows/" + testWorkflow + "@refs/heads/main",
		JobWorkflowRef:  defaultRepo + "/.github/workflows/" + testWorkflow + "@refs/heads/main",
		SHA:             testSHA,
	}
}

func signJWT(t *testing.T, priv *rsa.PrivateKey, c claims, kid string) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	payload, _ := json.Marshal(c)
	signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifyOIDC(t *testing.T) {
	priv, jwks := generateKeyAndJWKS(t)
	v := newOIDCVerifier(testConfig(jwks.URL, "http://127.0.0.1", ""))
	valid := signJWT(t, priv, testClaims(), testJWKID)

	cases := []struct {
		name      string
		token     string
		workflow  string
		wantError bool
	}{
		{"valid", valid, testWorkflow, false},
		{"wrong workflow", valid, "deploy.yml", true},
		{"bad signature", valid[:len(valid)-4] + "AAAA", testWorkflow, true},
		{"unknown kid", signJWT(t, priv, testClaims(), "other-key"), testWorkflow, true},
		{"malformed", "not-a-jwt", testWorkflow, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.verify(tc.token, tc.workflow, time.Now())
			if tc.wantError != (err != nil) {
				t.Fatalf("wantError=%v got err=%v", tc.wantError, err)
			}
		})
	}

	mutations := map[string]func(*claims){
		"wrong audience": func(c *claims) { c.Audience = "other" },
		"array audience": func(c *claims) { c.Audience = []any{"other", defaultAudience} },
		"wrong repo":     func(c *claims) { c.Repository = "attacker/be-a.dev" },
		"wrong owner":    func(c *claims) { c.RepositoryOwner = "attacker" },
		"wrong branch":   func(c *claims) { c.Ref = "refs/heads/feature" },
		"wrong event":    func(c *claims) { c.EventName = "pull_request_target" },
		"expired":        func(c *claims) { c.Expires = time.Now().Add(-5 * time.Minute).Unix() },
		"excessive token lifetime": func(c *claims) {
			c.Expires = c.IssuedAt + int64(maxTokenAge.Seconds()) + 1
		},
		"missing iat":        func(c *claims) { c.IssuedAt = 0 },
		"future iat":         func(c *claims) { c.IssuedAt = time.Now().Add(5 * time.Minute).Unix() },
		"too old":            func(c *claims) { c.IssuedAt = time.Now().Add(-time.Hour).Unix() },
		"future nbf":         func(c *claims) { c.NotBefore = time.Now().Add(5 * time.Minute).Unix() },
		"wrong workflow ref": func(c *claims) { c.JobWorkflowRef = defaultRepo + "/.github/workflows/evil.yml@refs/heads/main" },
		"mismatched workflow_ref": func(c *claims) {
			c.WorkflowRef = defaultRepo + "/.github/workflows/evil.yml@refs/heads/main"
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			c := testClaims()
			mutate(&c)
			tok := signJWT(t, priv, c, testJWKID)
			_, err := v.verify(tok, testWorkflow, time.Now())
			wantOK := name == "array audience"
			if wantOK != (err == nil) {
				t.Fatalf("%s: wantOK=%v got err=%v", name, wantOK, err)
			}
		})
	}
}

func TestJWKSFetchCooldownAndNoRedirects(t *testing.T) {
	priv, _ := generateKeyAndJWKS(t)
	fetches := 0
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches++
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		}
		n := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
		_ = json.NewEncoder(w).Encode(jwksResponse{Keys: []jwk{{Kty: "RSA", Kid: testJWKID, Use: "sig", Alg: "RS256", N: n, E: e}}})
	}))
	defer jwks.Close()

	v := newOIDCVerifier(testConfig(jwks.URL+"/redirect", "http://127.0.0.1", ""))
	if _, err := v.verify(signJWT(t, priv, testClaims(), testJWKID), testWorkflow, time.Now()); err == nil {
		t.Fatal("redirect to metadata endpoint should not be followed")
	}

	v = newOIDCVerifier(testConfig(jwks.URL, "http://127.0.0.1", ""))
	bad := signJWT(t, priv, testClaims(), "unknown-key")
	for i := 0; i < 5; i++ {
		if _, err := v.verify(bad, testWorkflow, time.Now()); err == nil {
			t.Fatal("expected unknown kid rejection")
		}
	}
	if fetches != 2 { // 1 redirect attempt + 1 JWKS fetch, then cooldown
		t.Fatalf("expected JWKS cooldown to prevent fetch amplification, got %d fetches", fetches)
	}
}

func realisticDeployment() map[string]any {
	return map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{
			"name": portalDeploy, "namespace": portalNS, "generation": float64(3),
			"resourceVersion": "42", "labels": map[string]any{"app": portalDeploy},
			"annotations": map[string]any{"owner": "platform"},
		},
		"spec": map[string]any{
			"replicas": float64(2),
			"selector": map[string]any{"matchLabels": map[string]any{"app": portalDeploy}},
			"strategy": map[string]any{"type": "RollingUpdate"},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]any{"app": portalDeploy}},
				"spec": map[string]any{
					"imagePullSecrets": []any{map[string]any{"name": "ghcr-secret"}},
					"containers": []any{map[string]any{
						"name": portalContainer, "image": portalImage + ":latest",
						"command": []any{"/app/registry", "serve"},
						"ports":   []any{map[string]any{"containerPort": float64(8080)}},
						"resources": map[string]any{
							"limits": map[string]any{"cpu": "200m", "memory": "128Mi"},
						},
						"readinessProbe": map[string]any{"httpGet": map[string]any{"path": "/api/status"}},
					}},
				},
			},
		},
		"status": map[string]any{"observedGeneration": float64(3), "updatedReplicas": float64(2), "availableReplicas": float64(2)},
	}
}

type fakeK8s struct {
	mu         sync.Mutex
	cm         map[string]any
	dep        map[string]any
	tokenFile  string
	conflOnce  bool
	statusHits int
	hits       int
}

func (f *fakeK8s) snapshot() (map[string]any, map[string]any, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return deepCopy(f.cm), deepCopy(f.dep), f.hits, f.statusHits
}

func deepCopy(v map[string]any) map[string]any {
	if v == nil {
		return nil
	}
	b, _ := json.Marshal(v)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func (f *fakeK8s) handler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hits++
		if got := r.Header.Get("Authorization"); got != "Bearer "+strings.TrimSpace(f.readToken()) {
			t.Errorf("stale/missing SA token: %q", got)
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/platform/configmaps/public-coredns-zones":
			_ = json.NewEncoder(w).Encode(f.cm)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/namespaces/platform/configmaps/public-coredns-zones":
			var cm map[string]any
			if err := json.NewDecoder(r.Body).Decode(&cm); err != nil {
				t.Error(err)
			}
			f.cm = cm
			_ = json.NewEncoder(w).Encode(cm)
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/namespaces/sites/deployments/free-domains-portal/status":
			f.statusHits++
			_ = json.NewEncoder(w).Encode(f.dep)
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/namespaces/sites/deployments/free-domains-portal":
			_ = json.NewEncoder(w).Encode(f.dep)
		case r.Method == http.MethodPut && r.URL.Path == "/apis/apps/v1/namespaces/sites/deployments/free-domains-portal":
			var dep map[string]any
			if err := json.NewDecoder(r.Body).Decode(&dep); err != nil {
				t.Error(err)
			}
			// Emulate K8s validation: selector is required and immutable.
			spec, _ := getMap(dep, "spec")
			if spec == nil || spec["selector"] == nil {
				http.Error(w, `{"kind":"Status","message":"spec.selector: Required value"}`, http.StatusUnprocessableEntity)
				return
			}
			if f.conflOnce {
				f.conflOnce = false
				http.Error(w, `{"kind":"Status","reason":"Conflict"}`, http.StatusConflict)
				return
			}
			meta, _ := getMap(dep, "metadata")
			meta["generation"] = float64(4)
			st, _ := getMap(dep, "status")
			st["observedGeneration"] = float64(4)
			f.dep = dep
			_ = json.NewEncoder(w).Encode(dep)
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	})
}

func (f *fakeK8s) readToken() string {
	b, err := os.ReadFile(f.tokenFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func TestHandlers(t *testing.T) {
	priv, jwks := generateKeyAndJWKS(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("token-v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fake := &fakeK8s{
		cm: map[string]any{
			"apiVersion": "v1", "kind": "ConfigMap",
			"metadata": map[string]any{
				"name": zoneConfigMap, "namespace": platformNS, "resourceVersion": "1",
				"labels": map[string]any{"managed-by": "be-a-dev"},
			},
			"data": map[string]any{zoneKey: "old zone"},
		},
		dep:       realisticDeployment(),
		tokenFile: tokenFile,
	}
	k8sSrv := httptest.NewServer(fake.handler(t))
	defer k8sSrv.Close()

	cfg := testConfig(jwks.URL, k8sSrv.URL, tokenFile)
	k8s := &k8sClient{base: cfg.k8sAPI, client: k8sSrv.Client(), tokenFile: tokenFile}
	b := &broker{cfg: cfg, oidc: newOIDCVerifier(cfg), k8s: k8s}
	h := newHandler(b)

	// Unauthorized request must not touch the Kubernetes API.
	req := httptest.NewRequest(http.MethodPost, "/zones", strings.NewReader(testZone))
	req.Header.Set("X-GitHub-SHA", testSHA)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	_, _, hits, _ := fake.snapshot()
	if rec.Code != http.StatusUnauthorized || hits != 0 {
		t.Fatalf("unauth: code=%d k8s hits=%d", rec.Code, hits)
	}

	tok := signJWT(t, priv, testClaims(), testJWKID)
	authZone := func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("X-GitHub-SHA", testSHA)
	}

	// Zone origin prefix bypass must be rejected before any K8s write.
	badZone := strings.Replace(testZone, "$ORIGIN be-a.dev.", "$ORIGIN be-a.dev.evil.", 1)
	req = httptest.NewRequest(http.MethodPost, "/zones", strings.NewReader(badZone))
	authZone(req)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	cm, _, _, _ := fake.snapshot()
	data, _ := getMap(cm, "data")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("origin prefix bypass: code=%d", rec.Code)
	}
	if data[zoneKey] != "old zone" {
		t.Fatalf("zone mutated on bad input: %v", data)
	}

	// Nested $ORIGIN directive and out-of-zone owner must be rejected.
	for _, payload := range []string{
		testZone + "$ORIGIN evil.com.\n",
		testZone + "evil.com. 300 IN A 1.2.3.4\n",
	} {
		req = httptest.NewRequest(http.MethodPost, "/zones", strings.NewReader(payload))
		authZone(req)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid zone, got %d: %s", rec.Code, rec.Body.String())
		}
	}

	// Valid zone sync preserves labels and updates only db.be-a.dev.
	req = httptest.NewRequest(http.MethodPost, "/zones", strings.NewReader(testZone))
	authZone(req)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	cm, _, _, _ = fake.snapshot()
	data, _ = getMap(cm, "data")
	if rec.Code != http.StatusOK || data[zoneKey] != testZone {
		t.Fatalf("zone sync: code=%d body=%s", rec.Code, rec.Body.String())
	}
	labels, _ := getMap(cm, "metadata", "labels")
	if labels["managed-by"] != "be-a-dev" {
		t.Fatalf("configmap labels lost on PUT: %v", labels)
	}

	// Rotate the projected SA token mid-flight; next request must use the new one.
	if err := os.WriteFile(tokenFile, []byte("token-v2\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Portal rollout: preserve full Deployment spec (selector, command, probes, resources).
	depClaims := testClaims()
	depClaims.Workflow = "Build & Deploy Web Portal"
	depClaims.JobWorkflowRef = defaultRepo + "/.github/workflows/deploy.yml@refs/heads/main"
	depClaims.WorkflowRef = depClaims.JobWorkflowRef
	depTok := signJWT(t, priv, depClaims, testJWKID)
	body, _ := json.Marshal(map[string]string{"sha": testSHA})
	req = httptest.NewRequest(http.MethodPost, "/portal/rollout", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+depTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	_, dep, _, _ := fake.snapshot()
	if rec.Code != http.StatusOK {
		t.Fatalf("rollout: code=%d body=%s", rec.Code, rec.Body.String())
	}
	containers, _ := getSlice(dep, "spec", "template", "spec", "containers")
	c0 := containers[0].(map[string]any)
	if c0["image"] != portalImage+":"+testSHA {
		t.Fatalf("unexpected image %q", c0["image"])
	}
	if c0["command"] == nil || c0["resources"] == nil || c0["readinessProbe"] == nil {
		t.Fatalf("deployment container fields lost on PUT: %v", c0)
	}
	if _, ok := getMap(dep, "spec", "selector"); !ok {
		t.Fatal("deployment selector lost on PUT")
	}
	ann, _ := getMap(dep, "spec", "template", "metadata", "annotations")
	if ann[shaAnnotation] != testSHA {
		t.Fatalf("rollout annotation missing: %v", ann)
	}

	// Cross-workflow token must be rejected.
	req = httptest.NewRequest(http.MethodPost, "/portal/rollout", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("cross-workflow token: code=%d", rec.Code)
	}

	// SHA mismatch between JWT and body must be rejected.
	otherBody, _ := json.Marshal(map[string]string{"sha": "1111111111111111111111111111111111111111"})
	req = httptest.NewRequest(http.MethodPost, "/portal/rollout", bytes.NewReader(otherBody))
	req.Header.Set("Authorization", "Bearer "+depTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("sha mismatch: code=%d", rec.Code)
	}
}

func TestConflictRetries(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tokenFile, []byte("tok"), 0600)
	cmAttempts, depAttempts, statusChecks := 0, 0, 0
	cm := map[string]any{"metadata": map[string]any{"name": zoneConfigMap, "resourceVersion": "1"}, "data": map[string]any{zoneKey: "old"}}
	dep := realisticDeployment()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			switch {
			case strings.HasSuffix(r.URL.Path, "/status"):
				statusChecks++
				statusDep := deepCopy(dep)
				st, _ := getMap(statusDep, "status")
				meta, _ := getMap(statusDep, "metadata")
				gen, _ := meta["generation"].(float64)
				if statusChecks == 1 {
					st["observedGeneration"] = gen - 1
				} else {
					st["observedGeneration"] = gen
				}
				st["updatedReplicas"] = float64(2)
				st["availableReplicas"] = float64(2)
				st["unavailableReplicas"] = float64(0)
				_ = json.NewEncoder(w).Encode(statusDep)
				return
			case strings.Contains(r.URL.Path, "/configmaps/"):
				_ = json.NewEncoder(w).Encode(cm)
				return
			default:
				_ = json.NewEncoder(w).Encode(dep)
				return
			}
		}
		if strings.Contains(r.URL.Path, "/configmaps/") {
			cmAttempts++
			if cmAttempts == 1 {
				http.Error(w, "conflict", http.StatusConflict)
				return
			}
			if err := json.NewDecoder(r.Body).Decode(&cm); err != nil {
				t.Error(err)
			}
			_ = json.NewEncoder(w).Encode(cm)
			return
		}
		depAttempts++
		if depAttempts == 1 {
			http.Error(w, "conflict", http.StatusConflict)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&dep); err != nil {
			t.Error(err)
		}
		meta, _ := getMap(dep, "metadata")
		meta["generation"] = float64(4)
		st, _ := getMap(dep, "status")
		st["observedGeneration"] = float64(4)
		_ = json.NewEncoder(w).Encode(dep)
	}))
	defer srv.Close()

	k := &k8sClient{base: srv.URL, client: srv.Client(), tokenFile: tokenFile}
	if err := k.syncZone(context.Background(), []byte(testZone)); err != nil {
		t.Fatal(err)
	}
	if cmAttempts != 2 {
		t.Fatalf("expected 2 configmap PUTs, got %d", cmAttempts)
	}
	if err := k.syncZone(context.Background(), []byte(testZone)); err != nil {
		t.Fatalf("idempotent re-sync: %v", err)
	}
	if err := k.rolloutDeployment(context.Background(), portalNS, portalDeploy, portalContainer,
		portalImage+":"+testSHA, testSHA, 4*time.Second); err != nil {
		t.Fatalf("rollout after conflict retry: %v", err)
	}
	if depAttempts < 2 {
		t.Fatalf("expected deployment conflict retry, got %d PUTs", depAttempts)
	}
	if statusChecks < 2 {
		t.Fatalf("rollout accepted stale observedGeneration: status checks=%d", statusChecks)
	}
}

func TestRolloutSkipsNoopAndRejectsInvalidPutGeneration(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("tok"), 0600); err != nil {
		t.Fatal(err)
	}

	t.Run("already pinned", func(t *testing.T) {
		dep := realisticDeployment()
		containers, _ := getSlice(dep, "spec", "template", "spec", "containers")
		containers[0].(map[string]any)["image"] = portalImage + ":" + testSHA
		annotations, _ := getMap(dep, "spec", "template", "metadata", "annotations")
		if annotations == nil {
			templateMeta, _ := getMap(dep, "spec", "template", "metadata")
			annotations = map[string]any{shaAnnotation: testSHA}
			templateMeta["annotations"] = annotations
		} else {
			annotations[shaAnnotation] = testSHA
		}
		putCount, statusCount := 0, 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/status"):
				statusCount++
				_ = json.NewEncoder(w).Encode(dep)
			case r.Method == http.MethodGet:
				_ = json.NewEncoder(w).Encode(dep)
			case r.Method == http.MethodPut:
				putCount++
				http.Error(w, "unexpected no-op PUT", http.StatusInternalServerError)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		k := &k8sClient{base: srv.URL, client: srv.Client(), tokenFile: tokenFile}
		if err := k.rolloutDeployment(context.Background(), portalNS, portalDeploy, portalContainer,
			portalImage+":"+testSHA, testSHA, time.Second); err != nil {
			t.Fatal(err)
		}
		if putCount != 0 {
			t.Fatalf("no-op rollout made %d PUT requests", putCount)
		}
		if statusCount == 0 {
			t.Fatal("no-op rollout did not check Deployment status")
		}
	})

	for _, response := range []struct {
		name string
		body string
	}{
		{name: "invalid generation", body: `{"metadata":{"generation":"not-an-integer"}}`},
		{name: "missing generation", body: `{"metadata":{}}`},
	} {
		t.Run(response.name+" in PUT response", func(t *testing.T) {
			putCount := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					_ = json.NewEncoder(w).Encode(realisticDeployment())
					return
				}
				if r.Method == http.MethodPut {
					putCount++
					_, _ = w.Write([]byte(response.body))
					return
				}
				http.NotFound(w, r)
			}))
			defer srv.Close()
			k := &k8sClient{base: srv.URL, client: srv.Client(), tokenFile: tokenFile}
			err := k.rolloutDeployment(context.Background(), portalNS, portalDeploy, portalContainer,
				portalImage+":"+testSHA, testSHA, time.Second)
			if err == nil || !strings.Contains(err.Error(), "generation") {
				t.Fatalf("expected invalid generation error, got %v", err)
			}
			if putCount != 1 {
				t.Fatalf("expected one PUT, got %d", putCount)
			}
		})
	}
}

func TestValidateZoneRejectsBadInput(t *testing.T) {
	cases := map[string]string{
		"empty":              "",
		"wrong first line":   "$TTL 300\n" + testZone,
		"prefix origin":      strings.Replace(testZone, "$ORIGIN be-a.dev.", "$ORIGIN be-a.dev.evil.", 1),
		"nested origin":      testZone + "$ORIGIN evil.com.\n",
		"include":            testZone + "$INCLUDE /etc/passwd\n",
		"out-of-zone record": testZone + "evil.com. 300 IN A 1.2.3.4\n",
		"missing SOA":        strings.Replace(testZone, "300 IN SOA ns1.be-a.dev. admin.be-a.dev. 2026122301 3600 600 604800 300", "300 IN NS ns1.be-a.dev.", 1),
		"oversized":          fmt.Sprintf("$ORIGIN be-a.dev.\n; %s\n", strings.Repeat("x", maxZoneBytes)),
	}
	for name, zone := range cases {
		t.Run(name, func(t *testing.T) {
			if err := validateZone([]byte(zone)); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	if err := validateZone([]byte(testZone)); err != nil {
		t.Fatalf("valid zone rejected: %v", err)
	}
}

func TestTokenRefreshOnRotationFailure(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	_ = os.WriteFile(tokenFile, []byte("v1"), 0600)
	k := &k8sClient{base: "http://127.0.0.1", client: http.DefaultClient, tokenFile: filepath.Join(dir, "missing")}
	_, _, err := k.do(context.Background(), http.MethodGet, "/test", nil)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected token file error, got %v", err)
	}
}
