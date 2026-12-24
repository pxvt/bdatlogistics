package api

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"bdatlogistics/internal/auth"
)

type Evidence struct {
	ID            string `json:"evidence_id"`
	Timestamp     string `json:"timestamp"`
	HostID        string `json:"host_id"`
	Subject       string `json:"subject"`
	Device        string `json:"device"`
	Resource      string `json:"resource"`
	Action        string `json:"action"`
	Decision      string `json:"decision"`
	PolicyVersion int    `json:"policy_version"`
	RequestHash   string `json:"request_hash"`
	PrevHash      string `json:"prev_hash"`
	Hash          string `json:"hash"`
	Signature     string `json:"signature"`
	Status        string `json:"status"`
}

// evidenceLog is a signed hash chain. Anchoring on a blockchain belongs to the Host repo.
type evidenceLog struct {
	mu      sync.Mutex
	key     *ecdsa.PrivateKey
	records []Evidence
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func (e Evidence) digest() string {
	e.Hash, e.Signature, e.Status = "", "", ""
	b, _ := json.Marshal(e)
	return sum(b)
}

func uuid() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func (l *evidenceLog) add(e Evidence) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.ID, e.HostID, e.Status = uuid(), "host-1", "queued"
	e.Timestamp = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	if n := len(l.records); n > 0 {
		e.PrevHash = l.records[n-1].Hash
	}
	e.Hash = e.digest()
	sig, err := auth.Sign(l.key, []byte(e.Hash))
	if err != nil {
		return "", err
	}
	e.Signature = hex.EncodeToString(sig)
	l.records = append(l.records, e)
	return e.ID, nil
}

func (l *evidenceLog) list() []Evidence {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := append([]Evidence{}, l.records...)
	slices.Reverse(out)
	return out
}

func (l *evidenceLog) verify() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	issues, prev := []string{}, ""
	for _, e := range l.records {
		if e.PrevHash != prev || e.digest() != e.Hash || !auth.VerifyHex(&l.key.PublicKey, e.Hash, e.Signature) {
			issues = append(issues, e.ID)
		}
		prev = e.Hash
	}
	return map[string]any{"ok": len(issues) == 0, "checked": len(l.records), "issues": issues}
}
