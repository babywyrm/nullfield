// Package intent implements RFC 8785 JSON Canonicalization Scheme (JCS) and
// Txn-Intent JWS minting and verification over LLM-proposed tool calls.
package intent

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// ArgsHash returns the base64url-unpadded SHA-256 over the RFC 8785 JCS
// representation of v. A nil value or nil map is canonicalized as `{}` so
// omitted and empty tool-argument objects hash identically.
func ArgsHash(v any) (string, error) {
	if v == nil {
		return ArgsHashJSON([]byte(`{}`))
	}
	if m, ok := v.(map[string]any); ok && m == nil {
		return ArgsHashJSON([]byte(`{}`))
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", fmt.Errorf("jcs marshal: %w", err)
	}
	return ArgsHashJSON(bytes.TrimSpace(buf.Bytes()))
}

// ArgsHashJSON returns the base64url-unpadded SHA-256 over the RFC 8785 JCS
// canonicalization of raw JSON bytes (treating empty or `null` as `{}`).
func ArgsHashJSON(raw []byte) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	canon, err := CanonicalizeJSON(trimmed)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// CanonicalizeJSON transforms arbitrary valid JSON bytes into their RFC 8785
// JCS canonical UTF-8 form.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("jcs decode: %w", err)
	}
	var extra any
	if dec.Decode(&extra) == nil {
		return nil, fmt.Errorf("jcs decode: trailing JSON value")
	}
	var out bytes.Buffer
	if err := writeJCS(&out, v); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func writeJCS(out *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		if val {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case string:
		writeJCSString(out, val)
	case json.Number:
		s, err := formatJCSNumber(val)
		if err != nil {
			return err
		}
		out.WriteString(s)
	case []any:
		out.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeJCS(out, elem); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return lessUTF16(keys[i], keys[j])
		})
		out.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			writeJCSString(out, k)
			out.WriteByte(':')
			if err := writeJCS(out, val[k]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fmt.Errorf("jcs: unsupported type %T", v)
	}
	return nil
}

// lessUTF16 orders strings by UTF-16 code units as required by RFC 8785 §3.2.3.
func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func writeJCSString(out *bytes.Buffer, s string) {
	out.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(out, `\u%04x`, r)
			} else {
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')
}

// formatJCSNumber formats an IEEE-754 double per ECMAScript Number.toString()
// (RFC 8785 §3.2.2.3).
func formatJCSNumber(num json.Number) (string, error) {
	f, err := strconv.ParseFloat(num.String(), 64)
	if err != nil {
		return "", fmt.Errorf("jcs invalid number %q: %w", num, err)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("jcs non-finite number %v", f)
	}
	if f == 0 {
		return "0", nil
	}
	abs := math.Abs(f)
	if abs >= 1e-6 && abs < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64), nil
	}
	// strconv 'e' emits e+07 / e-07; ECMAScript / RFC 8785 strips leading zeros
	// in the exponent (e+7 / e-7).
	s := strconv.FormatFloat(f, 'e', -1, 64)
	if idx := strings.IndexByte(s, 'e'); idx >= 0 && idx+2 < len(s) {
		sign := s[idx+1]
		expDigits := strings.TrimLeft(s[idx+2:], "0")
		if expDigits == "" {
			expDigits = "0"
		}
		return s[:idx+1] + string(sign) + expDigits, nil
	}
	return s, nil
}
