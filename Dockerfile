FROM golang:1.23 AS build
WORKDIR /src
COPY . .
RUN go get github.com/jackc/pgx/v5@v5.7.2 && go mod tidy && CGO_ENABLED=0 go build -tags postgres -o /backend ./cmd/backend

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /backend /backend
ENTRYPOINT ["/backend"]
