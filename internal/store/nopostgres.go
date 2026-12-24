//go:build !postgres

package store

import "errors"

func NewPostgres(string) (Store, error) {
	return nil, errors.New("built without PostgreSQL support: rebuild with -tags postgres")
}
