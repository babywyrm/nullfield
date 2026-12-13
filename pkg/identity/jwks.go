package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// JWKSVerifier validates JWTs against a JWKS endpoint for a single identity provider.
type JWKSVerifier struct {
	providerName string
	issuer       string
	jwksURI      string
	audiences    []string
	clockSkew    time.Duration
	allowedAlgs  map[string]bool
	header       string
	requireExpiry bool
	maxLifetime   time.Duration
	bare          bool
	typ           string
	now           func() time.Time

	mu       sync.RWMutex
	keys     map[string]any // kid -> *rsa.PublicKey or *ecdsa.PublicKey
	fetchedAt time.Time
	cacheTTL  time.Duration
}

type JWKSVerifierConfig struct {
	ProviderName string
	Issuer       string
	JWKSURI      string
	Audiences    []string
	ClockSkew    time.Duration
	AllowedAlgs  []string
	Header       string
	CacheTTL     time.Duration
	// RequireExpiry refuses a token with no exp claim.
	RequireExpiry bool
	// MaxLifetime, when set, refuses a token valid for longer than this:
	// exp minus iat, or exp minus now when iat is absent.
	MaxLifetime time.Duration
	// Bare reads the header value as the token itself, with no Bearer prefix.
	Bare bool
	// Type, when set, is the typ header the token must carry (RFC 8725 §3.11),
	// so a token minted for one purpose cannot be presented for another.
	Type string
	// Now overrides time.Now() for deterministic tests.
	Now func() time.Time
}

func NewJWKSVerifier(cfg JWKSVerifierConfig) *JWKSVerifier {
	algs := make(map[string]bool)
	if len(cfg.AllowedAlgs) == 0 {
		algs["RS256"] = true
		algs["ES256"] = true
		algs["EDDSA"] = true
	} else {
		for _, a := range cfg.AllowedAlgs {
			algs[strings.ToUpper(a)] = true
		}
	}
	if cfg.Header == "" {
		cfg.Header = "Authorization"
	}
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = 5 * time.Minute
	}
	return &JWKSVerifier{
		providerName: cfg.ProviderName,
		issuer:       cfg.Issuer,
		jwksURI:      cfg.JWKSURI,
		audiences:    cfg.Audiences,
		clockSkew:    cfg.ClockSkew,
		allowedAlgs:  algs,
		header:        cfg.Header,
		requireExpiry: cfg.RequireExpiry,
		maxLifetime:   cfg.MaxLifetime,
		bare:          cfg.Bare,
		typ:           cfg.Type,
		now:           cfg.Now,
		keys:          make(map[string]any),
		cacheTTL:     cfg.CacheTTL,
	}
}

func (v *JWKSVerifier) currentTime() time.Time {
	if v.now != nil {
		return v.now()
	}
	return time.Now()
}

func (v *JWKSVerifier) Verify(r *http.Request) (*Identity, error) {
	raw := r.Header.Get(v.header)
	if raw == "" {
		return nil, fmt.Errorf("missing header: %s", v.header)
	}
	tokenStr := strings.TrimPrefix(raw, "Bearer ")
	if v.bare {
		tokenStr = strings.TrimSpace(raw)
	} else if tokenStr == raw {
		return nil, fmt.Errorf("malformed Bearer token")
	}

	opts := []jwt.ParserOption{jwt.WithLeeway(v.clockSkew)}
	if v.issuer != "" {
		opts = append(opts, jwt.WithIssuer(v.issuer))
	}
	if v.now != nil {
		opts = append(opts, jwt.WithTimeFunc(v.now))
	}
	// The library checks exp only when present. A lifetime bound needs one.
	if v.requireExpiry || v.maxLifetime > 0 {
		opts = append(opts, jwt.WithExpirationRequired())
	}
	token, err := jwt.Parse(tokenStr, v.keyFunc, opts...)
	if err != nil {
		return nil, fmt.Errorf("token validation failed: %w", err)
	}
	if !token.Valid {
		return nil, fmt.Errorf("invalid token")
	}

	alg := token.Method.Alg()
	if !v.allowedAlgs[strings.ToUpper(alg)] {
		return nil, fmt.Errorf("disallowed signing algorithm: %s", alg)
	}
	if typ, _ := token.Header["typ"].(string); v.typ != "" && !strings.EqualFold(typ, v.typ) {
		return nil, fmt.Errorf("token typ %q, want %q", typ, v.typ)
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("unexpected claims type")
	}

	if len(v.audiences) > 0 {
		if err := v.checkAudience(claims); err != nil {
			return nil, err
		}
	}
	if v.maxLifetime > 0 {
		if err := v.checkLifetime(claims); err != nil {
			return nil, err
		}
	}

	id := &Identity{
		Subject:   claimString(claims, "sub"),
		Issuer:    claimString(claims, "iss"),
		SessionID: r.Header.Get("Mcp-Session-Id"),
		Provider:  v.providerName,
		Raw:       tokenStr,
		Type:      inferIdentityType(claims),
		Groups:    claimStringSlice(claims, "groups"),
		Scopes:    strings.Fields(claimString(claims, "scope")),
		Claims:    map[string]any(claims),
		JTI:       claimString(claims, "jti"),
	}
	if exp, ok := claims["exp"].(float64); ok {
		id.ExpiresAt = int64(exp)
	}

	return id, nil
}

func (v *JWKSVerifier) MatchesIssuer(iss string) bool {
	return v.issuer == iss
}

func (v *JWKSVerifier) keyFunc(token *jwt.Token) (any, error) {
	kid, _ := token.Header["kid"].(string)
	if kid == "" {
		return nil, fmt.Errorf("token missing kid header")
	}
	return v.LookupPublicKey(kid)
}

// LookupPublicKey resolves kid from the cached or freshly fetched JWKS.
func (v *JWKSVerifier) LookupPublicKey(kid string) (crypto.PublicKey, error) {
	if kid == "" {
		return nil, fmt.Errorf("empty key id")
	}
	if key := v.getCachedKey(kid); key != nil {
		return key, nil
	}
	if err := v.fetchKeys(); err != nil {
		return nil, fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	if key := v.getCachedKey(kid); key != nil {
		return key, nil
	}
	return nil, fmt.Errorf("key %s not found in JWKS", kid)
}

var jwksHTTPClient = &http.Client{Timeout: 10 * time.Second}

func (v *JWKSVerifier) getCachedKey(kid string) any {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if time.Since(v.fetchedAt) > v.cacheTTL {
		return nil
	}
	return v.keys[kid]
}

func (v *JWKSVerifier) fetchKeys() error {
	resp, err := jwksHTTPClient.Get(v.jwksURI)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}

	var jwks struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &jwks); err != nil {
		return fmt.Errorf("invalid JWKS response: %w", err)
	}

	newKeys := make(map[string]any, len(jwks.Keys))
	for _, raw := range jwks.Keys {
		var header struct {
			KID string `json:"kid"`
			KTY string `json:"kty"`
			Alg string `json:"alg"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			continue
		}

		switch header.KTY {
		case "RSA":
			key, err := parseRSAKey(raw)
			if err == nil {
				newKeys[header.KID] = key
			}
		case "EC":
			key, err := parseECKey(raw)
			if err == nil {
				newKeys[header.KID] = key
			}
		case "OKP":
			key, err := parseOKPKey(raw)
			if err == nil {
				newKeys[header.KID] = key
			}
		}
	}

	v.mu.Lock()
	v.keys = newKeys
	v.fetchedAt = time.Now()
	v.mu.Unlock()
	return nil
}

func (v *JWKSVerifier) checkLifetime(claims jwt.MapClaims) error {
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return fmt.Errorf("token has no expiry to bound")
	}
	start := v.currentTime()
	if iat, err := claims.GetIssuedAt(); err == nil && iat != nil {
		start = iat.Time
	}
	if life := exp.Sub(start); life > v.maxLifetime+v.clockSkew {
		return fmt.Errorf("token lifetime %s exceeds maxLifetime %s", life.Round(time.Second), v.maxLifetime)
	}
	return nil
}

func (v *JWKSVerifier) checkAudience(claims jwt.MapClaims) error {
	aud, err := claims.GetAudience()
	if err != nil || len(aud) == 0 {
		return fmt.Errorf("token missing audience claim")
	}
	for _, expected := range v.audiences {
		for _, got := range aud {
			if expected == got {
				return nil
			}
		}
	}
	return fmt.Errorf("audience mismatch: got %v, want one of %v", aud, v.audiences)
}

func inferIdentityType(claims jwt.MapClaims) IdentityType {
	if typ, ok := claims["identity_type"].(string); ok {
		switch typ {
		case "human":
			return IdentityHuman
		case "agent":
			return IdentityAgent
		case "autonomous":
			return IdentityAutonomous
		}
	}
	if _, ok := claims["sub"].(string); ok {
		if scope := claimString(claims, "scope"); strings.Contains(scope, "openid") {
			return IdentityHuman
		}
	}
	return IdentityUnknown
}

func claimString(claims jwt.MapClaims, key string) string {
	if v, ok := claims[key].(string); ok {
		return v
	}
	return ""
}

func claimStringSlice(claims jwt.MapClaims, key string) []string {
	switch v := claims[key].(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return v
	}
	return nil
}

func parseRSAKey(raw json.RawMessage) (*rsa.PublicKey, error) {
	var k struct {
		N string `json:"n"`
		E string `json:"e"`
	}
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, err
	}
	nb, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, err
	}
	eb, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, err
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nb),
		E: int(new(big.Int).SetBytes(eb).Int64()),
	}, nil
}

func parseECKey(raw json.RawMessage) (*ecdsa.PublicKey, error) {
	var k struct {
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, err
	}
	var curve elliptic.Curve
	switch k.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("unsupported curve: %s", k.Crv)
	}
	xb, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, err
	}
	yb, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil {
		return nil, err
	}
	return &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(xb),
		Y:     new(big.Int).SetBytes(yb),
	}, nil
}

func parseOKPKey(raw json.RawMessage) (ed25519.PublicKey, error) {
	var k struct {
		Crv string `json:"crv"`
		X   string `json:"x"`
	}
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, err
	}
	if k.Crv != "Ed25519" {
		return nil, fmt.Errorf("unsupported OKP curve: %s", k.Crv)
	}
	xb, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, err
	}
	if len(xb) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length %d", len(xb))
	}
	return ed25519.PublicKey(xb), nil
}

// JWKThumbprint computes the RFC 7638 SHA-256 JWK thumbprint (base64url without
// padding) for Ed25519, ECDSA (P-256/P-384/P-521), and RSA public keys.
func JWKThumbprint(pub crypto.PublicKey) (string, error) {
	var canonical string
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", fmt.Errorf("invalid Ed25519 key size %d", len(k))
		}
		x := base64.RawURLEncoding.EncodeToString(k)
		canonical = fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":%q}`, x)
	case *ecdsa.PublicKey:
		crv, byteLen, err := curveParams(k.Curve)
		if err != nil {
			return "", err
		}
		x := base64.RawURLEncoding.EncodeToString(padFixed(k.X, byteLen))
		y := base64.RawURLEncoding.EncodeToString(padFixed(k.Y, byteLen))
		canonical = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, crv, x, y)
	case *rsa.PublicKey:
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())
		n := base64.RawURLEncoding.EncodeToString(k.N.Bytes())
		canonical = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, e, n)
	default:
		return "", fmt.Errorf("unsupported public key type %T for JWK thumbprint", pub)
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func curveParams(c elliptic.Curve) (string, int, error) {
	switch c {
	case elliptic.P256():
		return "P-256", 32, nil
	case elliptic.P384():
		return "P-384", 48, nil
	case elliptic.P521():
		return "P-521", 66, nil
	default:
		return "", 0, fmt.Errorf("unsupported elliptic curve")
	}
}

func padFixed(v *big.Int, size int) []byte {
	out := make([]byte, size)
	v.FillBytes(out)
	return out
}
