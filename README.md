# cred-butler (containerized)

A standalone **credential-injection proxy**, run as a global service. It holds
the only copy of your secrets and injects auth on behalf of many consumers, so
no client (CLI, docker stack, script) needs a token of its own.

## How it works

A client makes a request to the proxy with the *real target URL* in the path:

```
http://cred-butler:8847/https://api.github.com/user      # from another container
--unix-socket ~/.cred-butler/sock/cred-butler.sock ...    # from the host
```

The proxy matches the target host against the rules in `config.json`, runs that
rule's `value_command` to mint an `Authorization` header, and forwards the
request. Secrets never leave this container.

## Secrets

Mounted read-only at `/secrets` as a **directory of files** (filename = env var
name, contents = value). `load-secrets.sh` exports them before each
`value_command` runs. On the host these live in `~/.secrets/` (chmod 600).

## Consumers

- **Host processes / CLIs** - connect to the unix socket at
  `~/.cred-butler/sock/cred-butler.sock` (a systemd relay also symlinks the
  well-known `/tmp/cred-butler.sock` to it and bridges TCP :19001 for sandboxes).
- **Other docker stacks** - join the shared `cred-butler-net` network and reach
  the proxy by DNS at `http://cred-butler:8847`. Reference the network as
  external:

  ```yaml
  services:
    my-service:
      networks: [my-net, cbnet]
      environment:
        CRED_BUTLER_URL: http://cred-butler:8847
  networks:
    cbnet:
      name: cred-butler-net
      external: true
  ```

## Run

```bash
docker compose up -d --build
```

This builds the binary from vendored source in `src/` (multi-stage, no artifact
committed), creates the `cred-butler-net` network, and mounts `~/.secrets`
(ro) + `~/.cred-butler/sock`.

## Layout

| path              | role                                                |
|-------------------|-----------------------------------------------------|
| `Dockerfile`      | multi-stage: build Go binary, slim runtime          |
| `docker-compose.yml` | the standalone global service + shared network   |
| `config.json`     | host-match rules + `value_command` per credential   |
| `load-secrets.sh` | exports `/secrets/*` files as env vars              |
| `src/`            | vendored proxy source (from engineering-efficiency) |
