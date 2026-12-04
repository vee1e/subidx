# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download
COPY main.go ./
COPY internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o subidx .

FROM alpine:3.21
RUN adduser -D subidx \
 && mkdir -p /var/data \
 && chown subidx:subidx /var/data
COPY --from=build /src/subidx /usr/local/bin/subidx
COPY scripts/start.sh /usr/local/bin/start.sh
RUN chmod +x /usr/local/bin/start.sh
USER subidx
VOLUME /var/data
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/start.sh"]
