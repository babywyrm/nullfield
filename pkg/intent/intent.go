package intent

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/babywyrm/nullfield/pkg/gates"
	"github.com/babywyrm/nullfield/pkg/identity"
)

const (
	HeaderIntent = "Txn-Intent"
	TokenType    = "txnintent+jwt"
	SSEEventName = "nullfield.intent"

	GateIntent = "intent"

	ReasonIntentMissing  = "intent_missing"
	ReasonIntentInvalid  = "intent_invalid"
	ReasonIntentReplayed = "intent_replayed"
	ReasonIntentUnbound  = "intent_unbound"
	ReasonIntentMismatch = "intent_mismatch"

	DefaultTTL         = 60 * time.Second
	DefaultMaxLifetime = 60 * time.Second
	DefaultClockSkew   = 5 * time.Second
	maxSpentSlots      = 16384
)

// ProposedTool is one model-proposed tool invocation inside a Txn-Intent JWS.
type ProposedTool struct {
	Tool       string `json:"tool"`
	ArgsSHA256 string `json:"args_sha256"`
}

// Intent is the verified intent receipt exposed to CEL (`request.intent`) and
// audit trails.
type Intent struct {
	ID        string
	Issuer    string
	Model     string
	RunID     string
	Workload  string
	Presenter string
	Intents   []ProposedTool
}

// SignerConfig configures a Txn-Intent JWS signer and JWKS publisher.
type SignerConfig struct {
	KeyID      string
	Issuer     string
	PrivateKey crypto.Signer // ed25519.PrivateKey or *ecdsa.PrivateKey; auto-generated Ed25519 if nil
	TTL        time.Duration
}

// Signer mints compact Txn-Intent JWS receipts and serves the matching JWKS.
type Signer struct {
	kid    string
	issuer string
	priv   crypto.Signer
	method jwt.SigningMethod
	ttl    time.Duration
	jwks   []byte
}

// NewSigner initializes a Txn-Intent signer. When PrivateKey is nil, a fresh
// ephemeral Ed25519 keypair is generated in memory.
func NewSigner(cfg SignerConfig) (*Signer, error) {
	priv := cfg.PrivateKey
	if priv == nil {
		_, gen, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ed25519 key: %w", err)
		}
		priv = gen
	}
	kid := cfg.KeyID
	if kid == "" {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		kid = fmt.Sprintf("intent-%x", b)
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}

	var method jwt.SigningMethod
	var jwkEntry map[string]any
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		method = jwt.SigningMethodEdDSA
		pub := k.Public().(ed25519.PublicKey)
		jwkEntry = map[string]any{
			"kty": "OKP",
			"crv": "Ed25519",
			"kid": kid,
			"alg": "EdDSA",
			"use": "sig",
			"x":   base64.RawURLEncoding.EncodeToString(pub),
		}
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("intent signer: unsupported ECDSA curve %s (want P-256)", k.Curve.Params().Name)
		}
		method = jwt.SigningMethodES256
		byteLen := (k.Curve.Params().BitSize + 7) / 8
		xBytes := k.PublicKey.X.FillBytes(make([]byte, byteLen))
		yBytes := k.PublicKey.Y.FillBytes(make([]byte, byteLen))
		jwkEntry = map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"kid": kid,
			"alg": "ES256",
			"use": "sig",
			"x":   base64.RawURLEncoding.EncodeToString(xBytes),
			"y":   base64.RawURLEncoding.EncodeToString(yBytes),
		}
	default:
		return nil, fmt.Errorf("intent signer: unsupported key type %T", priv)
	}

	jwksBytes, err := json.Marshal(map[string]any{"keys": []map[string]any{jwkEntry}})
	if err != nil {
		return nil, err
	}
	return &Signer{
		kid:    kid,
		issuer: cfg.Issuer,
		priv:   priv,
		method: method,
		ttl:    ttl,
		jwks:   jwksBytes,
	}, nil
}

// ParseSignerKeyPEM parses an Ed25519 or ECDSA P-256 private key from PEM
// (PKCS#8 or SEC1 EC PRIVATE KEY).
func ParseSignerKeyPEM(pemBytes []byte) (crypto.Signer, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, fmt.Errorf("intent key: no PEM block found")
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		switch pk := k.(type) {
		case ed25519.PrivateKey:
			return pk, nil
		case *ecdsa.PrivateKey:
			if pk.Curve != elliptic.P256() {
				return nil, fmt.Errorf("intent key: unsupported ECDSA curve %s (want P-256)", pk.Curve.Params().Name)
			}
			return pk, nil
		default:
			return nil, fmt.Errorf("intent key: unsupported PKCS#8 key type %T", k)
		}
	}
	if ec, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
		if ec.Curve != elliptic.P256() {
			return nil, fmt.Errorf("intent key: unsupported ECDSA curve %s (want P-256)", ec.Curve.Params().Name)
		}
		return ec, nil
	}
	return nil, fmt.Errorf("intent key: failed to parse Ed25519 or P-256 private key")
}

// ProposalsFromToolCalls converts extracted LLM tool calls into ProposedTool
// entries with RFC 8785 JCS SHA-256 argument digests.
func ProposalsFromToolCalls(names []string, rawArgs [][]byte) ([]ProposedTool, error) {
	if len(names) != len(rawArgs) {
		return nil, fmt.Errorf("intent proposals: names/args length mismatch")
	}
	out := make([]ProposedTool, 0, len(names))
	for i, name := range names {
		h, err := ArgsHashJSON(rawArgs[i])
		if err != nil {
			return nil, fmt.Errorf("intent proposals tool %q: %w", name, err)
		}
		out = append(out, ProposedTool{Tool: name, ArgsSHA256: h})
	}
	return out, nil
}

// JWKSJSON returns the public JWKS document for this signer.
func (s *Signer) JWKSJSON() ([]byte, error) {
	return append([]byte(nil), s.jwks...), nil
}

// JWKSHandler serves `/.well-known/jwks.json`.
func (s *Signer) JWKSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(s.jwks)
	})
}

// MintParams holds per-response parameters for minting a Txn-Intent JWS.
type MintParams struct {
	Audience string
	RunID    string
	Workload string
	Model    string
	Intents  []ProposedTool
	Now      time.Time
}

// Mint signs a compact `txnintent+jwt` JWS covering Intents.
func (s *Signer) Mint(p MintParams) (string, error) {
	if len(p.Intents) == 0 {
		return "", fmt.Errorf("intent mint: empty intents")
	}
	now := p.Now
	if now.IsZero() {
		now = time.Now()
	}
	jti, err := newUUIDv4()
	if err != nil {
		return "", err
	}
	claims := jwt.MapClaims{
		"jti":     jti,
		"iat":     now.Unix(),
		"exp":     now.Add(s.ttl).Unix(),
		"model":   p.Model,
		"intents": p.Intents,
	}
	if s.issuer != "" {
		claims["iss"] = s.issuer
	}
	if p.Audience != "" {
		claims["aud"] = p.Audience
	}
	if p.RunID != "" {
		claims["txn"] = p.RunID
	}
	if p.Workload != "" {
		claims["req_wl"] = p.Workload
	}

	tok := jwt.NewWithClaims(s.method, claims)
	tok.Header["typ"] = TokenType
	tok.Header["kid"] = s.kid
	return tok.SignedString(s.priv)
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// VerifierConfig configures Txn-Intent JWS verification.
type VerifierConfig struct {
	JWKSURI     string
	Audience    string
	Issuer      string
	MaxLifetime time.Duration
	ClockSkew   time.Duration
	Delegates   []identity.RunTokenDelegate
	Now         func() time.Time
}

// CheckParams describes one MCP tools/call being checked against a Txn-Intent.
type CheckParams struct {
	Token           string
	CallerPrincipal string
	RunID           string
	Tool            string
	Arguments       any
}

// Verifier validates `Txn-Intent` JWS receipts and tracks spent `(jti, slot)`
// entries until token expiry so each proposed tool call executes at most once.
type Verifier struct {
	jwks      *identity.JWKSVerifier
	delegates []identity.RunTokenDelegate
	clockSkew time.Duration
	now       func() time.Time

	mu    sync.Mutex
	spent map[string]time.Time // "<jti>#<slot>" -> expiresAt
}

// NewVerifier creates a Txn-Intent verifier backed by JWKS.
func NewVerifier(cfg VerifierConfig) *Verifier {
	maxLife := cfg.MaxLifetime
	if maxLife <= 0 {
		maxLife = DefaultMaxLifetime
	}
	skew := cfg.ClockSkew
	if skew <= 0 {
		skew = DefaultClockSkew
	}
	var auds []string
	if cfg.Audience != "" {
		auds = []string{cfg.Audience}
	}
	return &Verifier{
		jwks: identity.NewJWKSVerifier(identity.JWKSVerifierConfig{
			ProviderName:  "intent-token",
			Issuer:        cfg.Issuer,
			JWKSURI:       cfg.JWKSURI,
			Audiences:     auds,
			ClockSkew:     skew,
			Header:        HeaderIntent,
			RequireExpiry: true,
			MaxLifetime:   maxLife,
			Bare:          true,
			Type:          TokenType,
			Now:           cfg.Now,
		}),
		delegates: cfg.Delegates,
		clockSkew: skew,
		now:       cfg.Now,
		spent:     make(map[string]time.Time),
	}
}

func (v *Verifier) currentTime() time.Time {
	if v.now != nil {
		return v.now()
	}
	return time.Now()
}

// Verify checks p.Token against p.CallerPrincipal, p.RunID, p.Tool, and the
// RFC 8785 JCS SHA-256 of p.Arguments, spending one matching slot on success.
func (v *Verifier) Verify(p CheckParams) (*Intent, *gates.Refusal) {
	if p.Token == "" {
		return nil, &gates.Refusal{
			Gate:        GateIntent,
			ReasonClass: ReasonIntentMissing,
			Reason:      "Txn-Intent header missing",
		}
	}

	id, err := v.jwks.Verify(&http.Request{Header: http.Header{HeaderIntent: {p.Token}}})
	if err != nil {
		return nil, &gates.Refusal{
			Gate:        GateIntent,
			ReasonClass: ReasonIntentInvalid,
			Reason:      "invalid Txn-Intent: " + err.Error(),
		}
	}

	if id.JTI == "" {
		return nil, &gates.Refusal{
			Gate:        GateIntent,
			ReasonClass: ReasonIntentInvalid,
			Reason:      "invalid Txn-Intent: missing jti claim",
		}
	}
	if _, hasIAT := id.Claims["iat"]; !hasIAT {
		return nil, &gates.Refusal{
			Gate:        GateIntent,
			ReasonClass: ReasonIntentInvalid,
			Reason:      "invalid Txn-Intent: missing iat claim",
		}
	}

	reqWL, _ := id.Claims["req_wl"].(string)
	txn, _ := id.Claims["txn"].(string)
	model, _ := id.Claims["model"].(string)

	// Bind req_wl symmetrically whenever either the token stamps one or the
	// caller has an authenticated/attested identity.
	if reqWL != "" || p.CallerPrincipal != "" {
		if reqWL == "" || p.CallerPrincipal == "" || (p.CallerPrincipal != reqWL && !identity.MayPresent(v.delegates, p.CallerPrincipal, reqWL)) {
			return nil, &gates.Refusal{
				Gate:        GateIntent,
				ReasonClass: ReasonIntentUnbound,
				Reason:      fmt.Sprintf("Txn-Intent issued to %q, presented by %q", reqWL, p.CallerPrincipal),
			}
		}
	}
	if txn != p.RunID {
		return nil, &gates.Refusal{
			Gate:        GateIntent,
			ReasonClass: ReasonIntentUnbound,
			Reason:      fmt.Sprintf("Txn-Intent run %q does not match active run %q", txn, p.RunID),
		}
	}

	proposed, err := extractProposedTools(id.Claims["intents"])
	if err != nil || len(proposed) == 0 {
		return nil, &gates.Refusal{
			Gate:        GateIntent,
			ReasonClass: ReasonIntentInvalid,
			Reason:      "invalid Txn-Intent: missing or malformed intents claim",
		}
	}

	wantHash, err := ArgsHash(p.Arguments)
	if err != nil {
		return nil, &gates.Refusal{
			Gate:        GateIntent,
			ReasonClass: ReasonIntentInvalid,
			Reason:      "cannot canonicalize tool arguments: " + err.Error(),
		}
	}

	var matchingSlots []int
	for idx, entry := range proposed {
		if entry.Tool == p.Tool && entry.ArgsSHA256 == wantHash {
			matchingSlots = append(matchingSlots, idx)
		}
	}
	if len(matchingSlots) == 0 {
		return nil, &gates.Refusal{
			Gate:        GateIntent,
			ReasonClass: ReasonIntentMismatch,
			Reason:      fmt.Sprintf("Txn-Intent does not authorize tool %q with the presented arguments", p.Tool),
		}
	}

	expUntil := time.Unix(id.ExpiresAt, 0).Add(v.clockSkew)
	if !v.spendFirstAvailable(id.JTI, matchingSlots, expUntil) {
		return nil, &gates.Refusal{
			Gate:        GateIntent,
			ReasonClass: ReasonIntentReplayed,
			Reason:      fmt.Sprintf("Txn-Intent slot for tool %q already spent", p.Tool),
		}
	}

	presenter := p.CallerPrincipal
	if presenter == "" {
		presenter = reqWL
	}
	return &Intent{
		ID:        id.JTI,
		Issuer:    id.Issuer,
		Model:     model,
		RunID:     txn,
		Workload:  reqWL,
		Presenter: presenter,
		Intents:   proposed,
	}, nil
}

func (v *Verifier) spendFirstAvailable(jti string, slots []int, expUntil time.Time) bool {
	now := v.currentTime()
	v.mu.Lock()
	defer v.mu.Unlock()

	if len(v.spent) >= maxSpentSlots {
		for k, exp := range v.spent {
			if now.After(exp) {
				delete(v.spent, k)
			}
		}
	}
	for _, idx := range slots {
		key := fmt.Sprintf("%s#%d", jti, idx)
		if exp, exists := v.spent[key]; exists && now.Before(exp) {
			continue
		}
		if len(v.spent) >= maxSpentSlots {
			// Drop one arbitrary entry so the map stays strictly bounded.
			for k := range v.spent {
				delete(v.spent, k)
				break
			}
		}
		v.spent[key] = expUntil
		return true
	}
	return false
}

func extractProposedTools(raw any) ([]ProposedTool, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var out []ProposedTool
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	for _, p := range out {
		if p.Tool == "" || p.ArgsSHA256 == "" {
			return nil, fmt.Errorf("empty tool or args_sha256")
		}
	}
	return out, nil
}
