//go:build postgres

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// Postgres keeps rows as JSONB and sets the caller for row-level security.
type Postgres struct{ db *sql.DB }

func NewPostgres(url string) (Store, error) {
	db, err := sql.Open("pgx", url)
	if err != nil {
		return nil, err
	}
	return &Postgres{db}, db.Ping()
}

func (p *Postgres) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	s, _ := ctx.Value(ctxKey{}).(Record)
	var wh []string
	list, _ := s["warehouseIds"].([]any)
	for _, w := range list {
		wh = append(wh, fmt.Sprint(w))
	}
	str := func(k string) string { v, _ := s[k].(string); return v }
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.role',$1,true), set_config('app.org_type',$2,true),
		set_config('app.org',$3,true), set_config('app.scope',$4,true), set_config('app.warehouses',$5,true)`,
		str("role"), str("orgType"), str("org"), str("scope"), strings.Join(wh, ",")); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type scanner interface{ Scan(...any) error }

func scan(row scanner) (Record, error) {
	var raw []byte
	if err := row.Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var r Record
	return r, json.Unmarshal(raw, &r)
}

func (p *Postgres) query(ctx context.Context, q string, args ...any) ([]Record, error) {
	out := []Record{}
	err := p.tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scan(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (p *Postgres) List(ctx context.Context, typ string) ([]Record, error) {
	return p.query(ctx, `SELECT data FROM resources WHERE type=$1 ORDER BY id`, typ)
}

func (p *Postgres) Get(ctx context.Context, typ, id string) (r Record, err error) {
	err = p.tx(ctx, func(tx *sql.Tx) error {
		r, err = scan(tx.QueryRowContext(ctx, `SELECT data FROM resources WHERE type=$1 AND id=$2`, typ, id))
		return err
	})
	return r, err
}

func (p *Postgres) Create(ctx context.Context, typ string, r Record) (out Record, err error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	err = p.tx(ctx, func(tx *sql.Tx) error {
		out, err = scan(tx.QueryRowContext(ctx, `WITH n AS (SELECT $2::text || '-' || nextval('resource_seq') AS id)
			INSERT INTO resources(type,id,data) SELECT $1, n.id, $3::jsonb || jsonb_build_object('id', n.id) FROM n RETURNING data`,
			typ, Prefixes[typ], string(raw)))
		return err
	})
	return out, err
}

func (p *Postgres) Mutate(ctx context.Context, typ, id string, fn func(Record) (Record, error)) (next Record, err error) {
	err = p.tx(ctx, func(tx *sql.Tx) error {
		old, err := scan(tx.QueryRowContext(ctx, `SELECT data FROM resources WHERE type=$1 AND id=$2 FOR UPDATE`, typ, id))
		if err != nil {
			return err
		}
		if next, err = fn(old); err != nil {
			return err
		}
		if next == nil {
			_, err = tx.ExecContext(ctx, `DELETE FROM resources WHERE type=$1 AND id=$2`, typ, id)
			return err
		}
		raw, err := json.Marshal(next)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE resources SET data=$3::jsonb WHERE type=$1 AND id=$2`, typ, id, string(raw))
		return err
	})
	return next, err
}

func (p *Postgres) Subjects(ctx context.Context) ([]Record, error) {
	return p.query(ctx, `SELECT data || jsonb_build_object('revoked', revoked) FROM users ORDER BY id`)
}

func (p *Postgres) Subject(ctx context.Context, id string) (r Record, err error) {
	err = p.tx(ctx, func(tx *sql.Tx) error {
		r, err = scan(tx.QueryRowContext(ctx, `SELECT data || jsonb_build_object('revoked', revoked) FROM users WHERE id=$1`, id))
		return err
	})
	return r, err
}

func (p *Postgres) SetRevoked(ctx context.Context, id string, revoked bool) error {
	return p.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET revoked=$2 WHERE id=$1`, id, revoked)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}
