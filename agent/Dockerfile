FROM golang:1.26-trixie@sha256:d4ca7b1da911392371dfaa6475e733b7a6426da36ab8d28ccc7b0899c8191cf9 AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends clang make libbpf-dev libelf-dev zlib1g-dev
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN make && go test ./...
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get --error-on=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends upgrade \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libbpf1 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/agent
COPY --from=build /src/build/ .
USER 65532:65532
EXPOSE 19100
ENTRYPOINT ["/opt/agent/agent"]
