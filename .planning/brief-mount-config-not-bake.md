# Brief: Mount config.json instead of baking it into the image

**Status:** proposed
**Created:** 2026-08-10

## Problem

`config.json` (the rules file) is baked into the Docker image at build time.
Adding or modifying a rule requires `docker compose up --build` — a full image
rebuild + container recreation. This means:
- Rule changes don't take effect until you remember to rebuild
- A `docker restart` alone doesn't pick up config changes (confusing)
- CI/automation can't hot-update rules without rebuilding

## Fix

Bind-mount `config.json` into the container at runtime, same way `~/.secrets`
is already mounted. The image ships with a default config; the mount overrides it.

### docker-compose.yml change

```yaml
volumes:
  - ${HOME}/.secrets:/secrets:ro
  - ${HOME}/.cred-butler/sock:/run/cred-butler
  - ./config.json:/opt/cred-butler/config.json:ro  # ADD THIS
```

### Benefits
- Edit `config.json`, `docker restart cred-butler` — new rules active immediately
- No rebuild needed for rule changes
- Image stays generic (default rules baked in as fallback)
- Git commit of config.json is still the source of truth

### Optional: hot-reload via SIGHUP

Add a signal handler in `proxy.go` that re-reads `config.json` on `SIGHUP`:
```go
signal.Notify(sigs, syscall.SIGHUP)
go func() {
    for range sigs {
        log.Println("SIGHUP received, reloading config...")
        // re-read and apply
    }
}()
```

Then rule changes are: edit file → `docker kill -s HUP cred-butler` — no restart,
no connection drop. But the mount alone (without SIGHUP) is the 80% fix.

## Acceptance criteria

- `config.json` is bind-mounted (not baked)
- `docker restart cred-butler` picks up rule changes without rebuild
- Existing secrets mount and socket mount unaffected
