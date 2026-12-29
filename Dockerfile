# Base images can be pointed at a private mirror, e.g.
#   --build-arg GO_IMAGE=harbor.example.org/library/golang:1.27-alpine
ARG GO_IMAGE=golang:1.27-alpine
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot

FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/kartal-server ./cmd/kartal-server \
 && go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/kartal-agent ./cmd/kartal-agent \
 && go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/kartal-registry ./cmd/kartal-registry \
 && go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/kartal-logs ./cmd/kartal-logs \
 && go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/kartal-logship ./cmd/kartal-logship

FROM ${RUNTIME_IMAGE}
COPY --from=build /out/ /usr/local/bin/
# Kartal Gözü's license, and those of what the programs hold: Go's standard
# library asks that every copy of a program comes with its own.
COPY LICENSE internal/ui/static/licenses.txt /licenses/
USER 65532:65532
EXPOSE 8080 8081 5000 5001 8088 8089
ENTRYPOINT ["/usr/local/bin/kartal-server"]
