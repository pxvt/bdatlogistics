// Package auth verifies login signatures and ES256 session tokens.
package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"strings"
	"time"
)

var (
	ErrInvalid = errors.New("token invalid")
	ErrExpired = errors.New("token expired")
)

// ParsePublicKey accepts an uncompressed P-256 point in hex (04 || X || Y).
func ParsePublicKey(h string) (*ecdsa.PublicKey, error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 65 || b[0] != 4 {
		return nil, errors.New("bad public key")
	}
	k := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(b[1:33]), Y: new(big.Int).SetBytes(b[33:])}
	if _, err := k.ECDH(); err != nil { // rejects points off the curve
		return nil, err
	}
	return k, nil
}

func verifyRaw(k *ecdsa.PublicKey, msg []byte, sig []byte) bool {
	if k == nil || len(sig) != 64 { // raw r||s only; DER is rejected
		return false
	}
	h := sha256.Sum256(msg)
	return ecdsa.Verify(k, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// VerifyHex checks a hex r||s signature. Upper-case hex is accepted.
func VerifyHex(k *ecdsa.PublicKey, message, sigHex string) bool {
	sig, err := hex.DecodeString(sigHex)
	return err == nil && verifyRaw(k, []byte(message), sig)
}

// Sign returns the raw 64-byte r||s signature.
func Sign(k *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

type Claims struct {
	Sub string `json:"sub"`
	Fp  string `json:"fp"`
	Jti string `json:"jti"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
}

var b64 = base64.RawURLEncoding

const header = `{"alg":"ES256","kid":"host-1-2026"}`

func Issue(k *ecdsa.PrivateKey, c Claims) (string, error) {
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	in := b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString(body)
	sig, err := Sign(k, []byte(in))
	if err != nil {
		return "", err
	}
	return in + "." + b64.EncodeToString(sig), nil
}

// Verify checks signature, algorithm and expiry without calling the Host.
func Verify(k *ecdsa.PublicKey, token string, now time.Time) (Claims, error) {
	var c Claims
	p := strings.Split(token, ".")
	if len(p) != 3 {
		return c, ErrInvalid
	}
	head, e1 := b64.DecodeString(p[0])
	body, e2 := b64.DecodeString(p[1])
	sig, e3 := b64.DecodeString(p[2])
	var h struct{ Alg string }
	if e1 != nil || e2 != nil || e3 != nil || json.Unmarshal(head, &h) != nil || h.Alg != "ES256" ||
		!verifyRaw(k, []byte(p[0]+"."+p[1]), sig) || json.Unmarshal(body, &c) != nil || c.Sub == "" {
		return c, ErrInvalid
	}
	if now.Unix() >= c.Exp {
		return c, ErrExpired
	}
	return c, nil
}

// LoadPublicKeyPEM reads the Host's token verification key.
func LoadPublicKeyPEM(path string) (*ecdsa.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() {
		return nil, errors.New("not a P-256 key")
	}
	return k, nil
}
