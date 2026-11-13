# cred-butler (containerized)

A standalone **credential-injection proxy**, run as a global service. It holds
the only copy of your secrets and injects auth on behalf of many consumers, so
no client (CLI, docker stack, script, AI agent) ever needs a token of its own.

## Why

Credential-scattering is the usual failure mode: every tool that talks to
GitHub/Jira/whatever ends up with its own copy of a token, in its own env var
or config file, on its own refresh schedule. cred-butler flips that: **one
process holds the secrets, every consumer forwards requests through it and
gets an `Authorization` header injected based on the target host.** Nothing
downstream ever sees the raw token.

This is also why it's handed to AI coding agents specifically: an agent that
needs to call the GitHub API can be pointed at `http://cred-butler:8847/...`
and will never have a `GITHUB_TOKEN` to accidentally log, paste, or commit.

## How it works

A client makes a request to the proxy with the **real target URL prefixed
onto the path**:

```bash
# from the host, via unix socket
curl --unix-socket ~/.cred-butler/sock/cred-butler.sock \
  http://localhost/https://api.github.com/user

# from another container on the shared network
curl http://cred-butler:8847/https://api.github.com/user
```

The proxy matches the target host (`api.github.com`) against the `pattern`s
in `config.json`, runs that rule's `value_command` to mint an `Authorization`
header, attaches it, and forwards the request to the real URL. The response
comes back untouched. Secrets never leave this container.

## Secrets

Mounted read-only at `/secrets` inside the container as a **directory of
plain files** — filename is the variable name, file contents is the value,
one secret per file:

```
~/.secrets/
├── GITHUB_TOKEN
├── JIRA_USERNAME
├── JIRA_API_TOKEN
├── DOGFOOD_USERNAME
├── DOGFOOD_TOKEN
├── GAUNTLET3_USERNAME
├── GAUNTLET3_TOKEN
├── JENKINS_JIRA_USERNAME
└── JENKINS_JIRA_PASSWORD
```

Create one like this — no trailing newline, `chmod 600`:

```bash
mkdir -p ~/.secrets
printf '%s' 'ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' > ~/.secrets/GITHUB_TOKEN
chmod 600 ~/.secrets/GITHUB_TOKEN
```

`load-secrets.sh` exports every file in that directory as an env var before
each `value_command` runs — that's what lets a rule reference `$GITHUB_TOKEN`.
It skips anything whose filename isn't a clean variable name (no dots,
dashes, etc.), so stray files (`.gitkeep`, backups) are ignored rather than
exported as garbage.

**Never commit `~/.secrets/` or its contents anywhere.** The container only
ever sees it via a read-only bind mount — it's not part of the image and
never touches this git history (see `.gitignore`).

## Rules — how injection is configured

Each entry in `config.json` is one credential rule:

```json
{
  "name": "GitHub API",
  "pattern": "api.github.com",
  "inject": {
    "header": "Authorization",
    "value_command": ". /opt/cred-butler/load-secrets.sh && echo -n \"Bearer $GITHUB_TOKEN\"",
    "cache_ttl": 0
  }
}
```

- **`pattern`** — a plain substring match against the **entire target URL,
  including its path** (`strings.Contains`, not a host-only match). Rules are
  checked top-to-bottom in `config.json` order and the **first match wins** —
  see [Multiple credentials on the same host](#multiple-credentials-on-the-same-host-url-subpaths)
  below.
- **`inject.header`** — which header gets set on the outbound request.
- **`inject.value_command`** — a shell command, run fresh per request (when
  `cache_ttl: 0`), whose stdout becomes the header value. Always sources
  `load-secrets.sh` first so the secret files are available as env vars.
- **`cache_ttl`** — seconds to cache the computed value. `0` means "run the
  command every time" (safest default — no stale tokens).

Basic-auth rules base64-encode `user:pass` and strip the newline `base64`
sometimes inserts (`| tr -d '\n'`) — required, since a newline mid-header
breaks the HTTP request:

```json
{
  "name": "Jira API",
  "pattern": "cloudbees.atlassian.net",
  "inject": {
    "header": "Authorization",
    "value_command": ". /opt/cred-butler/load-secrets.sh && echo -n 'Basic '; echo -n \"$JIRA_USERNAME:$JIRA_API_TOKEN\" | base64 | tr -d '\\n'",
    "cache_ttl": 0
  }
}
```

### Multiple credentials on the same host (URL subpaths)

Because `pattern` matches against the full URL — not just the hostname — one
host can carry **different credentials for different paths**. Put the more
specific (longer/subpath) pattern *first*, since the first match wins:

```json
{
  "name": "Internal API - admin routes",
  "pattern": "internal.example.com/admin/",
  "inject": {
    "header": "Authorization",
    "value_command": ". /opt/cred-butler/load-secrets.sh && echo -n \"Bearer $INTERNAL_ADMIN_TOKEN\"",
    "cache_ttl": 0
  }
},
{
  "name": "Internal API - everything else",
  "pattern": "internal.example.com",
  "inject": {
    "header": "Authorization",
    "value_command": ". /opt/cred-butler/load-secrets.sh && echo -n \"Bearer $INTERNAL_READONLY_TOKEN\"",
    "cache_ttl": 0
  }
}
```

A request to `internal.example.com/admin/users` matches the first rule
(admin token); a request to `internal.example.com/reports` skips it (no
match on `/admin/`) and falls through to the second rule (read-only token).

**Order matters — get it backwards and the broad rule always wins.** If the
generic `internal.example.com` rule were listed first, every request
(including `/admin/...` ones) would match it before the loop ever reaches the
admin-specific rule, silently injecting the wrong token. Always list
subpath-scoped rules *before* the host-wide fallback for that same host.

This is also how you'd split credentials for **the same API with multiple
accounts/orgs by path** (e.g. a SaaS product that namespaces API routes per
org: `api.example.com/org-a/` vs. `api.example.com/org-b/`) — just add one
rule per path prefix.

### Adding your own rule

1. Drop the secret file(s) it needs into `~/.secrets/`.
2. Add a rule object to `config.json` with a `pattern` matching the target
   host and a `value_command` that emits the header value.
3. `docker compose up -d --build` (config.json is baked into the image, not
   volume-mounted, so a rebuild is required after edits — see Layout).
4. Verify:
   ```bash
   curl --unix-socket ~/.cred-butler/sock/cred-butler.sock \
     http://localhost/https://your-new-host.example/some/endpoint
   ```
   A 401/403 from the *target* means injection ran but the credential is
   wrong; a 400 from cred-butler itself means no rule matched the URL.

## Consumers

- **Host processes / CLIs** — connect to the unix socket at
  `~/.cred-butler/sock/cred-butler.sock` (a systemd relay also symlinks the
  well-known `/tmp/cred-butler.sock` to it and bridges TCP `:19001` for
  sandboxes that can't reach a host socket directly).
- **Other docker stacks** — join the shared `cred-butler-net` network and
  reach the proxy by DNS at `http://cred-butler:8847`. Reference the network
  as external:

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

  Then in application code, prefix requests with `$CRED_BUTLER_URL/`:
  `http://cred-butler:8847/https://api.github.com/user`.

## Run

```bash
docker compose up -d --build
```

This builds the binary from vendored source in `src/` (multi-stage, no
artifact committed), creates the `cred-butler-net` network, and mounts
`~/.secrets` (ro) + `~/.cred-butler/sock`.

### Health check

```bash
curl --unix-socket ~/.cred-butler/sock/cred-butler.sock http://localhost/health
docker compose ps   # should show "healthy"
```

### Debugging a rule

```bash
docker compose logs -f cred-butler
```

The proxy logs which rule (if any) matched each request — the fastest way to
tell "no rule matched" apart from "rule matched, credential is wrong."

## Layout

| path                 | role                                                  |
|----------------------|--------------------------------------------------------|
| `Dockerfile`         | multi-stage: build Go binary, slim runtime             |
| `docker-compose.yml` | the standalone global service + shared network         |
| `config.json`        | host-match rules + `value_command` per credential      |
| `load-secrets.sh`    | exports `/secrets/*` files as env vars                 |
| `src/`               | vendored proxy source (from engineering-efficiency)    |

## Credential Vault, Multi-Account Pools & Admin GUI

Cred-Butler now includes an **in-memory Credential Vault**, **Multi-Account LLM Pooling Engine**, and an embedded **Admin GUI**.

### 1. In-Memory Vault & Auto-Discovery
- Discovers all plain secret files mounted in `/secrets` (`~/.secrets`).
- Automatically extracts provider/account metadata from filenames (e.g. `GROQ_API_KEY`, `GROQ_API_KEY_2`, `DEEPSEEK_API_KEY`).
- Periodically scans for new or updated files on disk without container restarts.
- Exposes masked secrets over REST (`/api/vault/secrets`), with selective unmasking (`/api/vault/secrets/reveal`).

### 2. Multi-Account LLM Pooling
Distribute load and survive rate limits across free/cheap tiers:
- **Supported Providers**: `groq`, `deepseek`, `gemini`, `cerebras`, `mistral`, `openrouter`, `github_models`.
- **Load Balancing Strategies**:
  - `round_robin`: Cycles through available accounts to spread request/token quotas.
  - `priority`: Prefers primary account, falling back to secondary accounts on rate limits.

### 3. Transparent HTTP 429 Rate-Limit Failover
When an upstream provider returns `HTTP 429 (Too Many Requests)`:
- Cred-Butler traps the 429 and marks the key **Cooling Down** for 30–60s.
- Automatically retries the request using the next available key in the provider pool.
- Increments `rate_limit_429_count` and logs upstream latency and status in a 100-request ring buffer.

### 4. Zero-Dependency Admin GUI
Browse to:
```
http://localhost:8847/admin
```
Features:
- Live Vault Status (total secrets, configured pools, cooling accounts, 429 hits, success count).
- Provider Pools Matrix: Inspect account cooldown remaining, reset cooldowns, adjust pool strategy.
- Discovered Secrets: Masked view of all discovered files in `~/.secrets`.
- Live Request Activity Stream: Real-time latency, provider, upstream URL, and key resolution log.
- API Key Connectivity Test: In-browser test runner to validate key health against upstream endpoints.

### 5. Bosco v2 CLI & Orchestration
Bosco v2 natively queries Cred-Butler over REST:
```bash
# Check vault health & metrics
b2 vault status

# List provider pools, active/cooling accounts, and 429 counts
b2 vault pools

# High-level provider account summaries
b2 vault providers

# Open Cred-Butler Admin GUI in default browser
b2 vault open
```

---

## Security notes

- Secrets live only on the host (`~/.secrets/`, `chmod 600` per file) and are
  bind-mounted **read-only** — the container can't write back to them.
- The container itself never has a name/label indicating what it holds;
  reading the image or its config leaks no live credential (files aren't
  baked in, only referenced by env var name).
- `cache_ttl: 0` on every shipped rule means no credential is cached
  in-process beyond the single request that needed it.
- Runs as a non-root user (`1000:1000`) matching the host owner of
  `~/.secrets`, so file permissions apply exactly as they would outside the
  container.
