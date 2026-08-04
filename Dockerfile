# Containerized cred-butler - reproduces the host systemd instance so the whole
# stack is docker-deployable.
#
# Stage 1 builds the binary from vendored source (src/, copied from
# seco-triage-dev/cred-butler-src) so the image is self-contained - no
# pre-built artifact committed to git. Stage 2 is a slim runtime with the shell
# + coreutils (base64/tr/cat) the inject value_commands rely on.
FROM golang:1.22-bookworm AS build
WORKDIR /src
COPY src/go.mod src/go.sum ./
RUN go mod download
COPY src/*.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cred-butler .

FROM debian:stable-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/cred-butler
COPY --from=build /out/cred-butler /opt/cred-butler/cred-butler
COPY load-secrets.sh config.json /opt/cred-butler/
RUN mkdir -p /run/cred-butler
EXPOSE 8847
# Unix socket lands in /run/cred-butler (bind-mounted to the host so existing
# /tmp/cred-butler.sock consumers keep working). TCP on 8847 for the relay.
CMD ["/opt/cred-butler/cred-butler", "/opt/cred-butler/config.json"]
