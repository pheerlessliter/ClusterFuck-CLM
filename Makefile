.PHONY: all generate web build test
all: generate web build

generate: ## Rebuild the server and UI code that comes from api/openapi.yaml
	go tool oapi-codegen -config api/codegen.yaml api/openapi.yaml
	cd web && npm run generate

web:
	rm -rf web/dist/assets
	cd web && npm ci && npm run build

build:
	go build -o bin/clm ./cmd/clm
	go build -o bin/scanner ./cmd/scanner

test: ## Needs TEST_DATABASE_URL, a PostgreSQL server where databases can be created
	go vet ./... && go test -race ./...
