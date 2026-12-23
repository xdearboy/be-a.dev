// deploy-broker is a single-purpose in-cluster deploy gateway for be-a.dev.
//
// GitHub Actions workflows authenticate with a short-lived GitHub OIDC ID token
// (audience-bound, repo/branch/workflow/commit-scoped). The broker verifies the
// token against GitHub's JWKS and performs exactly two allow-listed Kubernetes
// API operations using its own in-cluster ServiceAccount:
//
//   - POST /zones           -> update platform/public-coredns-zones
//   - POST /portal/rollout  -> pin sites/free-domains-portal image to the pushed SHA
//
// Runners therefore need no kubeconfig, no kubectl and no Kubernetes credentials
// at all; the only credential lives in this pod and never leaves the cluster.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/xdearboy/free-domains/pkg/compiler"
)

const (
	defaultIssuer   = "https://token.actions.githubusercontent.com"
	defaultAudience = "be-a-dev-deploy"
	defaultRepo     = "xdearboy/be-a.dev"
	defaultOwner    = "xdearboy"
	defaultK8sAPI   = "https://kubernetes.default.svc"
	defaultSADir    = "/var/run/secrets/kubernetes.io/serviceaccount"

	zoneConfigMap   = "public-coredns-zones"
	zoneKey         = "db.be-a.dev"
	zoneOrigin      = "be-a.dev."
	portalNS        = "sites"
	portalDeploy    = "free-domains-portal"
	portalContainer = "web"
	portalImage     = "ghcr.io/xdearboy/be-a.dev"
	platformNS      = "platform"
	shaAnnotation   = "deploy-broker/xdearboy-sha"

	maxZoneBytes     = 64 << 10
	maxBodyBytes     = 2 << 20
	maxTokenAge      = 10 * time.Minute
	jwksCacheTTL     = 15 * time.Minute
	jwksRefreshFloor = 60 * time.Second
)

var (
	shaPattern       = regexp.MustCompile(`^[0-9a-f]{40}$`)
	errUnauthorized  = errors.New("unauthorized")
	errUnknownKey    = errors.New("unknown key id")
	errInvalidZone   = errors.New("invalid zone")
	errConflictRetry = errors.New("conflict after retry")
)

type config struct {
	addr        string
	issuer      string
	jwksURL     string
	audience    string
	repo        string
	owner       string
	k8sAPI      string
	caFile      string
	tokenFile   string
	rolloutWait time.Duration
}

func loadConfig() config {
	issuer := envOr("OIDC_ISSUER", defaultIssuer)
	return config{
		addr:        envOr("BROKER_ADDR", ":8080"),
		issuer:      issuer,
		jwksURL:     envOr("OIDC_JWKS_URL", issuer+"/.well-known/jwks.json"),
		audience:    envOr("EXPECTED_AUDIENCE", defaultAudience),
		repo:        envOr("EXPECTED_REPO", defaultRepo),
		owner:       envOr("EXPECTED_OWNER", defaultOwner),
		k8sAPI:      strings.TrimRight(envOr("K8S_API_URL", defaultK8sAPI), "/"),
		caFile:      envOr("K8S_CA_FILE", defaultSADir+"/ca.crt"),
		tokenFile:   envOr("K8S_TOKEN_FILE", defaultSADir+"/token"),
		rolloutWait: 90 * time.Second,
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

type claims struct {
	Issuer          string `json:"iss"`
	Audience        any    `json:"aud"`
	IssuedAt        int64  `json:"iat"`
	Expires         int64  `json:"exp"`
	NotBefore       int64  `json:"nbf"`
	Repository      string `json:"repository"`
	RepositoryOwner string `json:"repository_owner"`
	Ref             string `json:"ref"`
	EventName       string `json:"event_name"`
	Workflow        string `json:"workflow"`
	WorkflowRef     string `json:"workflow_ref"`
	JobWorkflowRef  string `json:"job_workflow_ref"`
	SHA             string `json:"sha"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwksResponse struct {
	Keys []jwk `json:"keys"`
}

type oidcVerifier struct {
	cfg    config
	client *http.Client

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

func newOIDCVerifier(cfg config) *oidcVerifier {
	transport := &http.Transport{
		Proxy:             nil, // ignore proxy env; broker talks directly to GitHub
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
	}
	return &oidcVerifier{
		cfg: cfg,
		client: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		keys: make(map[string]*rsa.PublicKey),
	}
}

// publicKey returns the cached JWKS key, refreshing at most once per cooldown
// window so unknown kids cannot trigger repeated outbound fetches.
func (v *oidcVerifier) publicKey(kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if key, ok := v.keys[kid]; ok && time.Since(v.fetched) < jwksCacheTTL {
		return key, nil
	}
	if !v.fetched.IsZero() && time.Since(v.fetched) < jwksRefreshFloor {
		return nil, fmt.Errorf("%w: %s", errUnknownKey, kid)
	}

	req, err := http.NewRequest(http.MethodGet, v.cfg.jwksURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	var doc jwksResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}
	parsed := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" || k.Use != "sig" || k.Alg != "RS256" {
			continue
		}
		pub, err := parseRSAPublicKey(k.N, k.E)
		if err != nil {
			continue
		}
		parsed[k.Kid] = pub
	}
	if len(parsed) == 0 {
		return nil, errors.New("no usable RSA keys in JWKS")
	}
	v.keys, v.fetched = parsed, time.Now()
	if key, ok := parsed[kid]; ok {
		return key, nil
	}
	return nil, fmt.Errorf("%w: %s", errUnknownKey, kid)
}

func parseRSAPublicKey(nB64, eB64 string) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil {
		return nil, err
	}
	if len(nBytes)*8 < 2048 || len(eBytes) == 0 || len(eBytes) > 4 {
		return nil, errors.New("invalid RSA key size")
	}
	e := 0
	for _, b := range eBytes {
		e = e<<8 | int(b)
	}
	if e < 3 || e%2 == 0 {
		return nil, errors.New("invalid RSA exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}, nil
}

// verify checks signature, standard OIDC claims and GitHub Actions context.
// workflowFile restricts the caller to one specific workflow in this repository.
func (v *oidcVerifier) verify(raw, workflowFile string, now time.Time) (claims, error) {
	var c claims
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return c, fmt.Errorf("%w: malformed JWT", errUnauthorized)
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return c, fmt.Errorf("%w: bad header", errUnauthorized)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Alg != "RS256" || header.Kid == "" {
		return c, fmt.Errorf("%w: unsupported alg or missing kid", errUnauthorized)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return c, fmt.Errorf("%w: bad signature", errUnauthorized)
	}
	pub, err := v.publicKey(header.Kid)
	if err != nil {
		return c, fmt.Errorf("%w: %v", errUnauthorized, err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return c, fmt.Errorf("%w: invalid signature", errUnauthorized)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return c, fmt.Errorf("%w: bad payload", errUnauthorized)
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return c, fmt.Errorf("%w: bad claims", errUnauthorized)
	}
	if c.Issuer != v.cfg.issuer || !audienceMatches(c.Audience, v.cfg.audience) {
		return c, fmt.Errorf("%w: issuer/audience mismatch", errUnauthorized)
	}
	// Bounded replay window and small clock-skew tolerance.
	if c.IssuedAt <= 0 || c.Expires <= c.IssuedAt ||
		c.Expires-c.IssuedAt > int64(maxTokenAge.Seconds()) ||
		now.Unix()-c.IssuedAt > int64(maxTokenAge.Seconds()) ||
		c.IssuedAt > now.Unix()+30 || c.Expires+30 <= now.Unix() ||
		(c.NotBefore != 0 && c.NotBefore > now.Unix()+30) {
		return c, fmt.Errorf("%w: invalid token lifetime", errUnauthorized)
	}
	if c.Repository != v.cfg.repo || c.RepositoryOwner != v.cfg.owner {
		return c, fmt.Errorf("%w: repository mismatch", errUnauthorized)
	}
	if c.Ref != "refs/heads/main" || c.EventName != "push" {
		return c, fmt.Errorf("%w: only main-branch push events allowed", errUnauthorized)
	}
	wantRef := v.cfg.repo + "/.github/workflows/" + workflowFile + "@refs/heads/main"
	if c.JobWorkflowRef != wantRef || (c.WorkflowRef != "" && c.WorkflowRef != wantRef) {
		return c, fmt.Errorf("%w: workflow mismatch", errUnauthorized)
	}
	return c, nil
}

func audienceMatches(v any, want string) bool {
	switch a := v.(type) {
	case string:
		return a == want
	case []any:
		for _, item := range a {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

type k8sClient struct {
	base      string
	caFile    string
	tokenFile string
	client    *http.Client
}

func newK8sClient(cfg config) (*k8sClient, error) {
	caBytes, err := os.ReadFile(cfg.caFile)
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, errors.New("invalid serviceaccount CA bundle")
	}
	return &k8sClient{
		base:      cfg.k8sAPI,
		caFile:    cfg.caFile,
		tokenFile: cfg.tokenFile,
		client: &http.Client{
			Timeout: 20 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			},
		},
	}, nil
}

// do reads the projected ServiceAccount token on every request: Kubernetes
// rotates these tokens on disk, so caching the initial token breaks after ~1h.
func (k *k8sClient) do(ctx context.Context, method, path string, body []byte) ([]byte, int, error) {
	tokenBytes, err := os.ReadFile(k.tokenFile)
	if err != nil {
		return nil, 0, fmt.Errorf("read serviceaccount token: %w", err)
	}
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, k.base+path, r)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tokenBytes)))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(out) > maxBodyBytes {
		return nil, resp.StatusCode, errors.New("Kubernetes API response too large")
	}
	return out, resp.StatusCode, nil
}

func getMap(obj map[string]any, keys ...string) (map[string]any, bool) {
	cur := obj
	for _, key := range keys {
		next, ok := cur[key].(map[string]any)
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func getSlice(obj map[string]any, keys ...string) ([]any, bool) {
	parent, ok := getMap(obj, keys[:len(keys)-1]...)
	if !ok {
		return nil, false
	}
	items, ok := parent[keys[len(keys)-1]].([]any)
	return items, ok
}

// validateZone enforces strict membership in be-a.dev.; compiler.VerifyZone only
// checks syntax and does not reject embedded $ORIGIN directives or out-of-zone RRs.
func validateZone(zone []byte) error {
	if len(zone) == 0 || len(zone) > maxZoneBytes {
		return errors.New("zone file empty or too large")
	}
	firstLine, rest, _ := bytes.Cut(zone, []byte("\n"))
	if strings.TrimSpace(string(firstLine)) != "$ORIGIN "+zoneOrigin {
		return fmt.Errorf("first line must be \"$ORIGIN %s\"", zoneOrigin)
	}
	for _, line := range strings.Split(string(rest), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "$ORIGIN") || strings.HasPrefix(trimmed, "$INCLUDE") {
			return errors.New("nested $ORIGIN/$INCLUDE directives are not permitted")
		}
	}
	if err := (&compiler.Compiler{}).VerifyZone(strings.TrimSuffix(zoneOrigin, "."), string(zone)); err != nil {
		return err
	}
	zp := dns.NewZoneParser(bytes.NewReader(zone), zoneOrigin, "")
	var soa, ns int
	rrCount := 0
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		rrCount++
		owner := strings.ToLower(rr.Header().Name)
		if owner != zoneOrigin && !strings.HasSuffix(owner, "."+zoneOrigin) {
			return fmt.Errorf("record owner %q outside zone", owner)
		}
		switch rr.Header().Rrtype {
		case dns.TypeSOA:
			soa++
			if owner != zoneOrigin {
				return errors.New("SOA owner must be zone apex")
			}
		case dns.TypeNS:
			if owner == zoneOrigin {
				ns++
			}
		}
	}
	if err := zp.Err(); err != nil {
		return err
	}
	if soa != 1 || ns < 1 || rrCount < 4 {
		return fmt.Errorf("zone requires 1 SOA, >=1 origin NS and >=4 RRs (got soa=%d ns=%d rr=%d)", soa, ns, rrCount)
	}
	return nil
}

func (k *k8sClient) syncZone(ctx context.Context, zone []byte) error {
	if err := validateZone(zone); err != nil {
		return fmt.Errorf("%w: %v", errInvalidZone, err)
	}
	path := fmt.Sprintf("/api/v1/namespaces/%s/configmaps/%s", platformNS, zoneConfigMap)
	for attempt := 0; attempt < 2; attempt++ {
		raw, status, err := k.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("get configmap: HTTP %d: %s", status, string(raw))
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return err
		}
		meta, _ := getMap(obj, "metadata")
		if meta == nil {
			return errors.New("configmap missing metadata")
		}
		data, ok := getMap(obj, "data")
		if !ok {
			data = make(map[string]any)
			obj["data"] = data
		}
		if existing, ok := data[zoneKey].(string); ok && existing == string(zone) {
			return nil // idempotent
		}
		data[zoneKey] = string(zone)
		payload, err := json.Marshal(obj)
		if err != nil {
			return err
		}
		raw, status, err = k.do(ctx, http.MethodPut, path, payload)
		if err != nil {
			return err
		}
		if status == http.StatusConflict && attempt == 0 {
			continue // retry with fresh resourceVersion
		}
		if status != http.StatusOK {
			return fmt.Errorf("update configmap: HTTP %d: %s", status, string(raw))
		}
		return nil
	}
	return errConflictRetry
}

// rolloutDeployment mutates only the target container image and pod-template
// annotation while preserving the full live object (selector, probes, resources,
// imagePullSecrets, labels, etc.).
func (k *k8sClient) rolloutDeployment(ctx context.Context, ns, name, container, image, sha string, wait time.Duration) error {
	path := fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s", ns, name)
	desired := func(obj map[string]any) bool {
		items, ok := getSlice(obj, "spec", "template", "spec", "containers")
		if !ok {
			return false
		}
		for _, item := range items {
			c, ok := item.(map[string]any)
			if ok && c["name"] == container && c["image"] == image {
				return true
			}
		}
		return false
	}
	pinned := func(obj map[string]any) bool {
		annotations, ok := getMap(obj, "spec", "template", "metadata", "annotations")
		if !ok {
			return false
		}
		v, _ := annotations[shaAnnotation].(string)
		return v == sha
	}

	for attempt := 0; attempt < 2; attempt++ {
		raw, status, err := k.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("get deployment: HTTP %d: %s", status, string(raw))
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return err
		}
		meta, _ := getMap(obj, "metadata")
		if meta == nil {
			return errors.New("deployment missing metadata")
		}
		genNumber, ok := meta["generation"].(float64)
		if !ok || genNumber < 1 || genNumber >= float64(uint64(1)<<63) ||
			genNumber != float64(int64(genNumber)) {
			return errors.New("deployment GET response missing valid generation")
		}
		generation := int64(genNumber)
		if desired(obj) && pinned(obj) {
			// The requested image and SHA are already in the pod template.
			// Avoid a no-op PUT, but still verify that rollout completed.
			return waitForRollout(ctx, k, path+"/status", desired, pinned, generation, wait)
		}
		tmplMeta, ok := getMap(obj, "spec", "template", "metadata")
		if !ok {
			return errors.New("deployment missing pod template metadata")
		}
		annotations, ok := tmplMeta["annotations"].(map[string]any)
		if !ok {
			annotations = make(map[string]any)
			tmplMeta["annotations"] = annotations
		}
		annotations[shaAnnotation] = sha

		items, ok := getSlice(obj, "spec", "template", "spec", "containers")
		if !ok {
			return errors.New("deployment missing containers")
		}
		found := false
		for _, item := range items {
			c, ok := item.(map[string]any)
			if ok && c["name"] == container {
				c["image"] = image
				found = true
			}
		}
		if !found {
			return fmt.Errorf("container %q not found in deployment", container)
		}
		payload, err := json.Marshal(obj)
		if err != nil {
			return err
		}
		raw, status, err = k.do(ctx, http.MethodPut, path, payload)
		if err != nil {
			return err
		}
		if status == http.StatusConflict && attempt == 0 {
			continue // retry with fresh resourceVersion
		}
		if status != http.StatusOK {
			return fmt.Errorf("update deployment: HTTP %d: %s", status, string(raw))
		}
		// A successful PUT response contains the generation created by this
		// update. Waiting on the previous GET generation can return early while
		// the Deployment controller has not yet observed the new image.
		var updatedObj map[string]any
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&updatedObj); err != nil {
			return fmt.Errorf("decode updated deployment: %w", err)
		}
		updatedMeta, _ := getMap(updatedObj, "metadata")
		updatedGenNumber, ok := updatedMeta["generation"].(json.Number)
		if !ok {
			return errors.New("updated deployment response missing generation")
		}
		updatedGen, err := strconv.ParseInt(updatedGenNumber.String(), 10, 64)
		if err != nil || updatedGen < 1 {
			return errors.New("updated deployment response has invalid generation")
		}
		return waitForRollout(ctx, k, path+"/status", desired, pinned, updatedGen, wait)
	}
	return errConflictRetry
}

func waitForRollout(ctx context.Context, k *k8sClient, statusPath string, desired, pinned func(map[string]any) bool, generation int64, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	consecutiveErrors := 0
	for time.Now().Before(deadline) {
		raw, status, err := k.do(ctx, http.MethodGet, statusPath, nil)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			consecutiveErrors++
			if consecutiveErrors >= 3 {
				return fmt.Errorf("deployment status: HTTP %d: %s", status, string(raw))
			}
		} else {
			consecutiveErrors = 0
			var cur map[string]any
			if err := json.Unmarshal(raw, &cur); err != nil {
				return err
			}
			meta, _ := getMap(cur, "metadata")
			st, _ := getMap(cur, "status")
			spec, _ := getMap(cur, "spec")
			if meta != nil && st != nil && spec != nil && desired(cur) && pinned(cur) {
				gen, _ := meta["generation"].(float64)
				observed, _ := st["observedGeneration"].(float64)
				updated, _ := st["updatedReplicas"].(float64)
				available, _ := st["availableReplicas"].(float64)
				unavailable, _ := st["unavailableReplicas"].(float64)
				replicas := 1.0
				if r, ok := spec["replicas"].(float64); ok {
					replicas = r
				}
				if gen > 0 && generation > 0 && observed >= float64(generation) &&
					updated >= replicas && available >= replicas && unavailable == 0 {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return errors.New("rollout did not complete before timeout")
}

type broker struct {
	cfg    config
	oidc   *oidcVerifier
	k8s    *k8sClient
	syncMu sync.Mutex // serialize cluster mutations from concurrent workflow runs
}

func (b *broker) authenticate(r *http.Request, workflowFile string) (claims, error) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return claims{}, fmt.Errorf("%w: missing bearer token", errUnauthorized)
	}
	return b.oidc.verify(strings.TrimPrefix(auth, "Bearer "), workflowFile, time.Now())
}

func (b *broker) handleZones(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	c, err := b.authenticate(r, "sync-zones.yml")
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	sha := r.Header.Get("X-GitHub-SHA")
	if !shaPattern.MatchString(sha) || sha != c.SHA {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	zone, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxZoneBytes+1))
	if err != nil || len(zone) > maxZoneBytes {
		writeError(w, http.StatusBadRequest, "zone file too large")
		return
	}
	b.syncMu.Lock()
	err = b.k8s.syncZone(r.Context(), zone)
	b.syncMu.Unlock()
	if err != nil {
		log.Printf("syncZone failed: %v", err)
		status := http.StatusBadGateway
		if errors.Is(err, errInvalidZone) {
			status = http.StatusBadRequest
		}
		writeError(w, status, "failed to sync zones")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "action": "zones", "sha": sha,
		"configmap": platformNS + "/" + zoneConfigMap,
	})
}

func (b *broker) handlePortalRollout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	c, err := b.authenticate(r, "deploy.yml")
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		SHA string `json:"sha"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !shaPattern.MatchString(req.SHA) || req.SHA != c.SHA {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	b.syncMu.Lock()
	err = b.k8s.rolloutDeployment(r.Context(), portalNS, portalDeploy, portalContainer,
		portalImage+":"+req.SHA, req.SHA, b.cfg.rolloutWait)
	b.syncMu.Unlock()
	if err != nil {
		log.Printf("rolloutDeployment failed: %v", err)
		writeError(w, http.StatusBadGateway, "failed to roll out portal")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "action": "portal-rollout", "sha": req.SHA,
		"image": portalImage + ":" + req.SHA,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func newHandler(b *broker) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /zones", b.handleZones)
	mux.HandleFunc("POST /portal/rollout", b.handlePortalRollout)
	return mux
}

func main() {
	cfg := loadConfig()
	k8s, err := newK8sClient(cfg)
	if err != nil {
		log.Fatalf("init k8s client: %v", err)
	}
	b := &broker{cfg: cfg, oidc: newOIDCVerifier(cfg), k8s: k8s}
	srv := &http.Server{
		Addr:              cfg.addr,
		Handler:           newHandler(b),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       45 * time.Second,
		WriteTimeout:      180 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	log.Printf("deploy-broker listening on %s", cfg.addr)
	log.Fatal(srv.ListenAndServe())
}
