# messenger-relay container image: the relay alone, one static binary, non-root.
#
# Build from the repository root:
#   docker build -f deploy/messenger-relay/Dockerfile -t messenger-relay .

# The builder is go.mod's Go, to the patch (the same rule as the server's
# image: CI fails when this tag and go.mod's go line differ).
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/blaktron/agentry/internal/version.Version=${VERSION}" \
      -o /out/messenger-relay ./cmd/messenger-relay

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# ca-certificates: outbound TLS to Microsoft, Google, Twilio and the account service.
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install --no-install-recommends -y ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 65532 nonroot \
 && useradd --uid 65532 --gid 65532 --no-create-home nonroot

COPY --from=build /out/messenger-relay /usr/bin/messenger-relay
COPY THIRD_PARTY_NOTICES /usr/share/licenses/messenger-relay/THIRD_PARTY_NOTICES

# The relay writes nothing: run it with a read-only root file system.
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/bin/messenger-relay"]
CMD ["serve", "--config", "/etc/messenger-relay/relay.yaml"]
