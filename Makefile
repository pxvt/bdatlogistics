.PHONY: deps vet test build run docker
deps:    ; go get github.com/jackc/pgx/v5@v5.7.2 && go mod tidy
vet:     ; go vet ./...
test:    ; go test ./... -race
build:   ; go build -tags postgres -o bin/backend ./cmd/backend && go build -o bin/devhost ./cmd/devhost
run:     ; go run ./cmd/devhost
docker:  ; docker build -t trustchain/backend:v0.1.0 .
