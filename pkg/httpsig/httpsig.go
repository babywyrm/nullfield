// Package httpsig implements RFC 9530 Content-Digest and RFC 9421 HTTP Message
// Signatures (`ed25519` and `ecdsa-p256-sha256`) with optional RFC 7800
// `cnf.jkt` proof-of-possession key binding.
package httpsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/babywyrm/nullfield/pkg/gates"
	"github.com/babywyrm/nullfield/pkg/identity"
)

const (
	GateHTTPSig = "http_signature"

	ReasonDigestMissing    = "digest_missing"
	ReasonDigestMismatch   = "digest_mismatch"
	ReasonSignatureMissing = "signature_missing"
	ReasonSignatureInvalid = "signature_invalid"
	ReasonSignatureExpired = "signature_expired"

	AlgEd25519         = "ed25519"
	AlgECDSAP256SHA256 = "ecdsa-p256-sha256"

	HeaderContentDigest  = "Content-Digest"
	HeaderSignatureInput = "Signature-Input"
	HeaderSignature      = "Signature"

	DefaultMaxAge    = 60 * time.Second
	DefaultClockSkew = 5 * time.Second
	maxReplayEntries = 16384
)

// KeyResolver resolves a keyid to a public key (satisfied by *identity.JWKSVerifier).
type KeyResolver interface {
	LookupPublicKey(kid string) (crypto.PublicKey, error)
}

// Config configures an HTTP Message Signature Verifier.
type Config struct {
	Keys              KeyResolver
	AllowedAlgorithms []string
	MaxAge            time.Duration
	ClockSkew         time.Duration
	Now               func() time.Time
}

// Request describes the inbound HTTP request to verify, usable from both
// Envoy ext_authz and standard net/http reverse proxies.
type Request struct {
	Method      string
	Authority   string
	Path        string
	Headers     http.Header
	Body        []byte
	ExpectedJKT string
}

// Verifier checks RFC 9530 Content-Digest and RFC 9421 Signature headers.
type Verifier struct {
	keys      KeyResolver
	allowed   map[string]bool
	maxAge    time.Duration
	clockSkew time.Duration
	now       func() time.Time

	mu     sync.Mutex
	nonces map[string]time.Time
}

func NewVerifier(cfg Config) *Verifier {
	allowed := map[string]bool{}
	if len(cfg.AllowedAlgorithms) == 0 {
		allowed[AlgEd25519] = true
		allowed[AlgECDSAP256SHA256] = true
	} else {
		for _, a := range cfg.AllowedAlgorithms {
			allowed[strings.ToLower(strings.TrimSpace(a))] = true
		}
	}
	maxAge := cfg.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}
	skew := cfg.ClockSkew
	if skew <= 0 {
		skew = DefaultClockSkew
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Verifier{
		keys:      cfg.Keys,
		allowed:   allowed,
		maxAge:    maxAge,
		clockSkew: skew,
		now:       nowFn,
		nonces:    map[string]time.Time{},
	}
}

// NewJWKSKeyResolver constructs a KeyResolver backed by a JWKS URI.
func NewJWKSKeyResolver(jwksURI string) KeyResolver {
	return identity.NewJWKSVerifier(identity.JWKSVerifierConfig{JWKSURI: jwksURI})
}

// ContentDigestSHA256 formats the RFC 9530 Content-Digest header for body.
func ContentDigestSHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// Verify validates Content-Digest and Signature on req, returning nil on success
// or a *gates.Refusal naming GateHTTPSig and the exact reason class on failure.
func (v *Verifier) Verify(req Request) *gates.Refusal {
	_, ref := v.VerifyWithThumbprint(req)
	return ref
}

// VerifyWithThumbprint validates Content-Digest and Signature on req and also
// returns the RFC 7638 JWK thumbprint of the verified signing key.
func (v *Verifier) VerifyWithThumbprint(req Request) (string, *gates.Refusal) {
	if r := verifyContentDigest(req.Headers.Get(HeaderContentDigest), req.Body); r != nil {
		return "", r
	}

	sigInputRaw := strings.TrimSpace(req.Headers.Get(HeaderSignatureInput))
	sigRaw := strings.TrimSpace(req.Headers.Get(HeaderSignature))
	if sigInputRaw == "" || sigRaw == "" {
		return "", &gates.Refusal{
			Gate:        GateHTTPSig,
			ReasonClass: ReasonSignatureMissing,
			Reason:      "missing Signature-Input or Signature header",
		}
	}

	label, rawParams, components, params, err := parseSignatureInput(sigInputRaw)
	if err != nil {
		return "", invalidSig(err.Error())
	}
	sigBytes, err := parseSignatureBytes(sigRaw, label)
	if err != nil {
		return "", invalidSig(err.Error())
	}

	// Verify required covered components.
	seen := make(map[string]bool, len(components))
	for _, c := range components {
		if seen[c] {
			return "", invalidSig(fmt.Sprintf("duplicate covered component %q", c))
		}
		seen[c] = true
	}
	for _, reqComp := range []string{"@method", "@path", "content-digest"} {
		if !seen[reqComp] {
			return "", invalidSig(fmt.Sprintf("Signature-Input must cover %q", reqComp))
		}
	}
	if strings.TrimSpace(req.Headers.Get(identity.RunTokenHeader)) != "" && !seen["txn-token"] {
		return "", invalidSig(`Signature-Input must cover "txn-token" when Txn-Token is present`)
	}

	createdUnix := params.created
	if !params.hasCreated {
		return "", invalidSig("Signature-Input missing created parameter")
	}
	now := v.now()
	createdAt := time.Unix(createdUnix, 0)
	if createdAt.After(now.Add(v.clockSkew)) {
		return "", &gates.Refusal{
			Gate:        GateHTTPSig,
			ReasonClass: ReasonSignatureExpired,
			Reason:      "http signature created timestamp is in the future",
		}
	}
	if now.Sub(createdAt) > v.maxAge+v.clockSkew {
		return "", &gates.Refusal{
			Gate:        GateHTTPSig,
			ReasonClass: ReasonSignatureExpired,
			Reason:      fmt.Sprintf("http signature age exceeds maxAge %s", v.maxAge),
		}
	}
	if params.hasExpires && now.After(time.Unix(params.expires, 0).Add(v.clockSkew)) {
		return "", &gates.Refusal{
			Gate:        GateHTTPSig,
			ReasonClass: ReasonSignatureExpired,
			Reason:      "http signature expires timestamp has passed",
		}
	}

	if params.keyID == "" {
		return "", invalidSig("Signature-Input missing keyid parameter")
	}
	if v.keys == nil {
		return "", invalidSig("no key resolver configured")
	}
	pub, err := v.keys.LookupPublicKey(params.keyID)
	if err != nil {
		return "", invalidSig(fmt.Sprintf("resolve keyid %q: %v", params.keyID, err))
	}

	keyAlg, err := algForPublicKey(pub)
	if err != nil {
		return "", invalidSig(err.Error())
	}
	if params.alg != "" && !strings.EqualFold(params.alg, keyAlg) {
		return "", invalidSig(fmt.Sprintf("alg parameter %q does not match key algorithm %q", params.alg, keyAlg))
	}
	if !v.allowed[keyAlg] {
		return "", invalidSig(fmt.Sprintf("algorithm %q is not allowed by policy", keyAlg))
	}

	gotJKT, err := identity.JWKThumbprint(pub)
	if err != nil {
		return "", invalidSig(err.Error())
	}
	if req.ExpectedJKT != "" {
		if subtle.ConstantTimeCompare([]byte(gotJKT), []byte(req.ExpectedJKT)) != 1 {
			return "", invalidSig("signing key thumbprint does not match Txn-Token cnf.jkt")
		}
	}

	base, err := buildSignatureBase(req, components, rawParams)
	if err != nil {
		return "", invalidSig(err.Error())
	}
	if err := verifyCryptographicSig(pub, keyAlg, base, sigBytes); err != nil {
		return "", invalidSig(err.Error())
	}

	// Record nonce only after signature verifies so unauthenticated callers
	// cannot exhaust or pre-poison the replay cache.
	if params.nonce != "" {
		if !v.recordNonce(params.keyID+":"+params.nonce, now) {
			return "", invalidSig("http signature nonce replayed")
		}
	}

	return gotJKT, nil
}

func (v *Verifier) recordNonce(key string, now time.Time) bool {
	ttl := v.maxAge + 2*v.clockSkew
	v.mu.Lock()
	defer v.mu.Unlock()

	if exp, exists := v.nonces[key]; exists && exp.After(now) {
		return false
	}
	if len(v.nonces) >= maxReplayEntries {
		for k, exp := range v.nonces {
			if !exp.After(now) {
				delete(v.nonces, k)
			}
		}
		if len(v.nonces) >= maxReplayEntries {
			// ponytail: simple bounded sweep; only clear oldest entries if
			// sustained >16k signed calls/min hit one replica.
			clear(v.nonces)
		}
	}
	v.nonces[key] = now.Add(ttl)
	return true
}

func verifyContentDigest(rawHeader string, body []byte) *gates.Refusal {
	rawHeader = strings.TrimSpace(rawHeader)
	if rawHeader == "" {
		return &gates.Refusal{
			Gate:        GateHTTPSig,
			ReasonClass: ReasonDigestMissing,
			Reason:      "missing Content-Digest header",
		}
	}
	var encoded string
	for _, part := range strings.Split(rawHeader, ",") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "sha-256") {
			val = strings.TrimSpace(val)
			if i := strings.IndexByte(val, ';'); i >= 0 {
				val = strings.TrimSpace(val[:i])
			}
			encoded = val
			break
		}
	}
	if encoded == "" {
		return &gates.Refusal{
			Gate:        GateHTTPSig,
			ReasonClass: ReasonDigestMissing,
			Reason:      "Content-Digest has no sha-256 member",
		}
	}
	if len(encoded) < 2 || encoded[0] != ':' || encoded[len(encoded)-1] != ':' {
		return &gates.Refusal{
			Gate:        GateHTTPSig,
			ReasonClass: ReasonDigestMismatch,
			Reason:      "malformed sha-256 byte sequence in Content-Digest",
		}
	}
	got, err := base64.StdEncoding.DecodeString(encoded[1 : len(encoded)-1])
	if err != nil {
		return &gates.Refusal{
			Gate:        GateHTTPSig,
			ReasonClass: ReasonDigestMismatch,
			Reason:      "invalid base64 in Content-Digest",
		}
	}
	want := sha256.Sum256(body)
	if subtle.ConstantTimeCompare(got, want[:]) != 1 {
		return &gates.Refusal{
			Gate:        GateHTTPSig,
			ReasonClass: ReasonDigestMismatch,
			Reason:      "Content-Digest sha-256 does not match request body",
		}
	}
	return nil
}

type parsedParams struct {
	created    int64
	hasCreated bool
	expires    int64
	hasExpires bool
	keyID      string
	alg        string
	nonce      string
}

func invalidSig(reason string) *gates.Refusal {
	return &gates.Refusal{
		Gate:        GateHTTPSig,
		ReasonClass: ReasonSignatureInvalid,
		Reason:      reason,
	}
}

func parseSignatureInput(raw string) (string, string, []string, parsedParams, error) {
	var zp parsedParams
	// Take first dictionary member outside (...) and quotes.
	member := firstDictMember(raw)
	label, rhs, ok := strings.Cut(member, "=")
	if !ok {
		return "", "", nil, zp, errors.New("malformed Signature-Input dictionary")
	}
	label = strings.TrimSpace(label)
	rhs = strings.TrimSpace(rhs)
	if label == "" || !strings.HasPrefix(rhs, "(") {
		return "", "", nil, zp, errors.New("Signature-Input value must start with component inner list '('")
	}
	closeIdx := findClosingParen(rhs)
	if closeIdx < 0 {
		return "", "", nil, zp, errors.New("unterminated component list in Signature-Input")
	}
	comps, err := parseInnerQuotedList(rhs[1:closeIdx])
	if err != nil {
		return "", "", nil, zp, err
	}
	params, err := parseParamList(rhs[closeIdx+1:])
	if err != nil {
		return "", "", nil, zp, err
	}
	return label, rhs, comps, params, nil
}

func parseSignatureBytes(raw, wantLabel string) ([]byte, error) {
	for _, m := range splitDictMembers(raw) {
		lbl, val, ok := strings.Cut(m, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(lbl) != wantLabel {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) < 2 || val[0] != ':' || val[len(val)-1] != ':' {
			return nil, errors.New("Signature value must be an RFC 8941 byte sequence (:base64:)")
		}
		b, err := base64.StdEncoding.DecodeString(val[1 : len(val)-1])
		if err != nil {
			return nil, fmt.Errorf("invalid base64 in Signature: %w", err)
		}
		return b, nil
	}
	return nil, fmt.Errorf("Signature header missing label %q", wantLabel)
}

func firstDictMember(s string) string {
	parts := splitDictMembers(s)
	if len(parts) == 0 {
		return ""
	}
	return parts[0]
}

func splitDictMembers(s string) []string {
	var out []string
	inQuote := false
	parenDepth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if inQuote {
				i++
			}
		case '"':
			inQuote = !inQuote
		case '(':
			if !inQuote {
				parenDepth++
			}
		case ')':
			if !inQuote && parenDepth > 0 {
				parenDepth--
			}
		case ',':
			if !inQuote && parenDepth == 0 {
				if seg := strings.TrimSpace(s[start:i]); seg != "" {
					out = append(out, seg)
				}
				start = i + 1
			}
		}
	}
	if seg := strings.TrimSpace(s[start:]); seg != "" {
		out = append(out, seg)
	}
	return out
}

func findClosingParen(s string) int {
	inQuote := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if inQuote {
				i++
			}
		case '"':
			inQuote = !inQuote
		case ')':
			if !inQuote {
				return i
			}
		}
	}
	return -1
}

func parseInnerQuotedList(inner string) ([]string, error) {
	s := strings.TrimSpace(inner)
	if s == "" {
		return nil, nil
	}
	var out []string
	for len(s) > 0 {
		if s[0] != '"' {
			return nil, errors.New("component identifiers in Signature-Input must be quoted strings")
		}
		val, rest, err := readQuotedString(s)
		if err != nil {
			return nil, err
		}
		if val == "" || val != strings.ToLower(val) {
			return nil, fmt.Errorf("invalid component identifier %q", val)
		}
		out = append(out, val)
		s = strings.TrimSpace(rest)
	}
	return out, nil
}

func parseParamList(tail string) (parsedParams, error) {
	var p parsedParams
	s := strings.TrimSpace(tail)
	for len(s) > 0 {
		if s[0] != ';' {
			return p, fmt.Errorf("expected ';' before signature parameter in %q", s)
		}
		s = strings.TrimSpace(s[1:])
		eq := strings.IndexAny(s, "=;")
		if eq < 0 || s[eq] == ';' {
			return p, fmt.Errorf("boolean parameter unsupported in Signature-Input: %q", s)
		}
		k := strings.TrimSpace(s[:eq])
		s = strings.TrimSpace(s[eq+1:])
		var val string
		if len(s) > 0 && s[0] == '"' {
			var err error
			val, s, err = readQuotedString(s)
			if err != nil {
				return p, err
			}
		} else {
			semi := strings.IndexByte(s, ';')
			if semi < 0 {
				val = strings.TrimSpace(s)
				s = ""
			} else {
				val = strings.TrimSpace(s[:semi])
				s = s[semi:]
			}
		}
		s = strings.TrimSpace(s)

		switch k {
		case "created":
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				return p, fmt.Errorf("invalid created timestamp %q", val)
			}
			p.created, p.hasCreated = n, true
		case "expires":
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				return p, fmt.Errorf("invalid expires timestamp %q", val)
			}
			p.expires, p.hasExpires = n, true
		case "keyid":
			p.keyID = val
		case "alg":
			p.alg = val
		case "nonce":
			p.nonce = val
		}
	}
	return p, nil
}

func readQuotedString(s string) (string, string, error) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
			if i >= len(s) {
				return "", "", errors.New("unterminated escape in quoted string")
			}
			b.WriteByte(s[i])
		case '"':
			return b.String(), s[i+1:], nil
		default:
			b.WriteByte(s[i])
		}
	}
	return "", "", errors.New("unterminated quoted string")
}

func buildSignatureBase(req Request, components []string, rawParams string) ([]byte, error) {
	var b strings.Builder
	for _, comp := range components {
		var val string
		switch comp {
		case "@method":
			if req.Method == "" {
				return nil, errors.New("empty @method")
			}
			val = strings.ToUpper(req.Method)
		case "@path":
			p := req.Path
			if p == "" {
				p = "/"
			}
			val = p
		case "@authority":
			if req.Authority == "" {
				return nil, errors.New("@authority covered by signature but empty on request")
			}
			val = strings.ToLower(req.Authority)
		default:
			if strings.HasPrefix(comp, "@") {
				return nil, fmt.Errorf("unsupported derived component %q", comp)
			}
			vals := req.Headers.Values(comp)
			if len(vals) == 0 {
				return nil, fmt.Errorf("covered header %q missing from request", comp)
			}
			trimmed := make([]string, len(vals))
			for i, v := range vals {
				trimmed[i] = strings.TrimSpace(v)
			}
			val = strings.Join(trimmed, ", ")
		}
		b.WriteByte('"')
		b.WriteString(comp)
		b.WriteString(`": `)
		b.WriteString(val)
		b.WriteByte('\n')
	}
	b.WriteString(`"@signature-params": `)
	b.WriteString(rawParams)
	return []byte(b.String()), nil
}

func algForPublicKey(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return AlgEd25519, nil
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() {
			return AlgECDSAP256SHA256, nil
		}
		return "", fmt.Errorf("unsupported ECDSA curve %s", k.Curve.Params().Name)
	default:
		return "", fmt.Errorf("unsupported public key type %T for HTTP signature", pub)
	}
}

func verifyCryptographicSig(pub crypto.PublicKey, alg string, base, sig []byte) error {
	switch alg {
	case AlgEd25519:
		edPub, _ := pub.(ed25519.PublicKey)
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(edPub, base, sig) {
			return errors.New("ed25519 signature verification failed")
		}
		return nil
	case AlgECDSAP256SHA256:
		ecPub, _ := pub.(*ecdsa.PublicKey)
		if len(sig) != 64 {
			return fmt.Errorf("ecdsa-p256-sha256 signature length %d, want 64", len(sig))
		}
		sum := sha256.Sum256(base)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(ecPub, sum[:], r, s) {
			return errors.New("ecdsa-p256-sha256 signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported signature algorithm %q", alg)
	}
}

// SignParams configures client-side RFC 9530 + RFC 9421 request signing.
type SignParams struct {
	Label     string
	Method    string
	Authority string
	Path      string
	Headers   http.Header
	Body      []byte
	KeyID     string
	Signer    crypto.Signer
	Created   time.Time
	Nonce     string
}

// Sign writes Content-Digest, Signature-Input, and Signature onto p.Headers.
func Sign(p SignParams) error {
	if p.Headers == nil {
		return errors.New("httpsig: nil Headers")
	}
	if p.Signer == nil || p.KeyID == "" {
		return errors.New("httpsig: Signer and KeyID are required")
	}
	alg, err := algForPublicKey(p.Signer.Public())
	if err != nil {
		return err
	}
	label := p.Label
	if label == "" {
		label = "sig1"
	}
	created := p.Created
	if created.IsZero() {
		created = time.Now()
	}

	p.Headers.Set(HeaderContentDigest, ContentDigestSHA256(p.Body))

	components := []string{"@method", "@path", "content-digest"}
	if p.Authority != "" {
		components = []string{"@method", "@authority", "@path", "content-digest"}
	}
	if strings.TrimSpace(p.Headers.Get(identity.RunTokenHeader)) != "" {
		components = append(components, "txn-token")
	}

	quoted := make([]string, len(components))
	for i, c := range components {
		quoted[i] = strconv.Quote(c)
	}
	var paramBuilder strings.Builder
	paramBuilder.WriteByte('(')
	paramBuilder.WriteString(strings.Join(quoted, " "))
	paramBuilder.WriteString(");created=")
	paramBuilder.WriteString(strconv.FormatInt(created.Unix(), 10))
	paramBuilder.WriteString(";keyid=")
	paramBuilder.WriteString(strconv.Quote(p.KeyID))
	paramBuilder.WriteString(";alg=")
	paramBuilder.WriteString(strconv.Quote(alg))
	if p.Nonce != "" {
		paramBuilder.WriteString(";nonce=")
		paramBuilder.WriteString(strconv.Quote(p.Nonce))
	}
	rawParams := paramBuilder.String()

	base, err := buildSignatureBase(Request{
		Method:    p.Method,
		Authority: p.Authority,
		Path:      p.Path,
		Headers:   p.Headers,
		Body:      p.Body,
	}, components, rawParams)
	if err != nil {
		return err
	}

	var sigBytes []byte
	switch s := p.Signer.(type) {
	case ed25519.PrivateKey:
		sigBytes = ed25519.Sign(s, base)
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256(base)
		r, sv, err := ecdsa.Sign(rand.Reader, s, sum[:])
		if err != nil {
			return err
		}
		sigBytes = make([]byte, 64)
		r.FillBytes(sigBytes[:32])
		sv.FillBytes(sigBytes[32:])
	default:
		return fmt.Errorf("httpsig: unsupported signer %T", p.Signer)
	}

	p.Headers.Set(HeaderSignatureInput, label+"="+rawParams)
	p.Headers.Set(HeaderSignature, label+"=:"+base64.StdEncoding.EncodeToString(sigBytes)+":")
	return nil
}
