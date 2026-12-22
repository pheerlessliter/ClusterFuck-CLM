FROM --platform=$BUILDPLATFORM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS source
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

FROM source AS build-scanner
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /scanner ./cmd/scanner

# An image of its own, to run inside other networks: docker build --target scanner .
FROM gcr.io/distroless/static-debian12:nonroot AS scanner
COPY --from=build-scanner /scanner /scanner
ENTRYPOINT ["/scanner"]

FROM source AS build
COPY --from=web /src/web/dist ./web/dist
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /clm ./cmd/clm && mkdir /data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /clm /clm
# Holds the master key. The nonroot user must own it for a new volume to be writable.
COPY --from=build --chown=65532:65532 /data /data
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s CMD ["/clm", "health"]
ENTRYPOINT ["/clm"]
