// Package store holds business data and identities.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync"
)

type Record = map[string]any

var (
	ErrNotFound = errors.New("not found")

	// Prefixes lists the resource types and their id prefixes.
	Prefixes = map[string]string{"shipment": "SHP", "order": "PO", "inventory": "SKU", "vehicle": "VH", "supplier": "SUP"}
)

type ctxKey struct{}

// WithSubject attaches the caller so that PostgreSQL row-level security can see it.
func WithSubject(ctx context.Context, s Record) context.Context {
	return context.WithValue(ctx, ctxKey{}, s)
}

type Store interface {
	List(ctx context.Context, typ string) ([]Record, error)
	Get(ctx context.Context, typ, id string) (Record, error)
	Create(ctx context.Context, typ string, r Record) (Record, error)
	// Mutate runs fn atomically on a row. A nil result deletes the row.
	Mutate(ctx context.Context, typ, id string, fn func(Record) (Record, error)) (Record, error)
	Subject(ctx context.Context, id string) (Record, error)
	Subjects(ctx context.Context) ([]Record, error)
	SetRevoked(ctx context.Context, id string, revoked bool) error
}

// Memory is the lab store. Data is lost on restart.
type Memory struct {
	mu       sync.RWMutex
	rows     map[string]map[string]Record
	subjects []Record
	seq      int
}

// NewMemory loads the seed file.
func NewMemory(path string) (*Memory, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var seed struct {
		Subjects  []Record            `json:"subjects"`
		Resources map[string][]Record `json:"resources"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return nil, err
	}
	m := &Memory{rows: map[string]map[string]Record{}, subjects: seed.Subjects, seq: 9000}
	for typ := range Prefixes {
		m.rows[typ] = map[string]Record{}
		for _, r := range seed.Resources[typ] {
			id, _ := r["id"].(string)
			m.rows[typ][id] = r
		}
	}
	return m, nil
}

// Rows are copied on the way in and out. Nested values are never edited in place.
func (m *Memory) List(_ context.Context, typ string) ([]Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []Record{}
	for _, id := range slices.Sorted(maps.Keys(m.rows[typ])) {
		out = append(out, maps.Clone(m.rows[typ][id]))
	}
	return out, nil
}

func (m *Memory) Get(_ context.Context, typ, id string) (Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.rows[typ][id]
	if !ok {
		return nil, ErrNotFound
	}
	return maps.Clone(r), nil
}

func (m *Memory) Create(_ context.Context, typ string, r Record) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	r = maps.Clone(r)
	id := fmt.Sprintf("%s-%d", Prefixes[typ], m.seq)
	r["id"] = id
	m.rows[typ][id] = r
	return maps.Clone(r), nil
}

func (m *Memory) Mutate(_ context.Context, typ, id string, fn func(Record) (Record, error)) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.rows[typ][id]
	if !ok {
		return nil, ErrNotFound
	}
	next, err := fn(maps.Clone(old))
	if err != nil {
		return nil, err
	}
	if next == nil {
		delete(m.rows[typ], id)
		return nil, nil
	}
	m.rows[typ][id] = next
	return maps.Clone(next), nil
}

func (m *Memory) Subject(_ context.Context, id string) (Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, s := range m.subjects {
		if s["id"] == id {
			return maps.Clone(s), nil
		}
	}
	return nil, ErrNotFound
}

func (m *Memory) Subjects(_ context.Context) ([]Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []Record{}
	for _, s := range m.subjects {
		c := maps.Clone(s)
		c["revoked"] = s["revoked"] == true
		out = append(out, c)
	}
	return out, nil
}

func (m *Memory) SetRevoked(_ context.Context, id string, revoked bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.subjects {
		if s["id"] == id {
			s["revoked"] = revoked
			return nil
		}
	}
	return ErrNotFound
}
