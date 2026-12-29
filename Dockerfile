FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -ldflags="-s -w -X main.version=${VERSION}" -o /nullfield ./cmd/nullfield

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /nullfield /nullfield
USER nonroot:nonroot
EXPOSE 9090 9091
ENTRYPOINT ["/nullfield"]
