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
COPY src/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cred-butler .

FROM debian:stable-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl iproute2 gosu \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/cred-butler
COPY --from=build /out/cred-butler /opt/cred-butler/cred-butler
COPY load-secrets.sh config.json entrypoint.sh /opt/cred-butler/
RUN mkdir -p /run/cred-butler && chmod +x /opt/cred-butler/entrypoint.sh
EXPOSE 8847
# Entrypoint adds VPN/Tailscale routes (requires NET_ADMIN cap in compose),
# then execs the proxy. Unix socket lands in /run/cred-butler (bind-mounted).
ENTRYPOINT ["/opt/cred-butler/entrypoint.sh"]
CMD ["/opt/cred-butler/cred-butler", "/opt/cred-butler/config.json"]
