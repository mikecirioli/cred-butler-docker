# Spec: Mount config.json instead of baking — implementation details

**Brief:** `brief-mount-config-not-bake.md`
**Implementer:** Marley
**Estimated effort:** 30 minutes
**Repo:** `mikecirioli/cred-butler-docker` (personal repo, push directly to `main`)

## Context

The cred-butler proxy reads its rule config (`config.json`) from inside the
container image — baked at build time. Editing a rule requires a full
`docker compose up --build`. The fix is to bind-mount the config file at runtime
so `docker restart cred-butler` picks up changes immediately.

## Files to modify

```
cred-butler-docker/
├── Dockerfile              # MODIFY: keep COPY as default fallback
├── docker-compose.yml      # MODIFY: add config.json volume mount
└── README.md               # MODIFY: update "how to add a rule" section
```

## Step-by-step

### Step 1: Read the current Dockerfile

```bash
gh repo clone mikecirioli/cred-butler-docker
cd cred-butler-docker
cat Dockerfile
```

Find the line that copies `config.json` into the image (likely something like
`COPY config.json /opt/cred-butler/config.json`). Note the destination path —
that's where the mount needs to point.

### Step 2: Add the bind mount to docker-compose.yml

In the `volumes:` section of the `cred-butler` service, add:

```yaml
volumes:
  - ${HOME}/.secrets:/secrets:ro
  - ${HOME}/.cred-butler/sock:/run/cred-butler
  - ./config.json:/opt/cred-butler/config.json:ro   # NEW
```

**Important:** Use the EXACT destination path from the Dockerfile's COPY
instruction. If the Dockerfile puts it at a different path, match that.

The `:ro` (read-only) mount is correct — the proxy reads this file, never writes it.

### Step 3: Keep the COPY in Dockerfile as a fallback

Do NOT remove the `COPY config.json ...` line from the Dockerfile. It serves as
a default if someone runs the container without the mount (e.g. in a different
environment). The bind-mount at runtime overrides the baked-in copy.

### Step 4: Update README.md

Find the section about adding/modifying rules. Update it to say:

```markdown
## Adding or modifying rules

1. Edit `config.json` in this repo
2. Restart the container: `docker restart cred-butler`
3. Verify: `curl http://localhost:8847/https://<new-host>/test` should inject auth
   (or return `No credential rule matches` if the pattern is wrong)

Note: The config is bind-mounted at runtime. A restart is sufficient — no rebuild
needed unless you've changed the Go source, Dockerfile, or dependencies.
```

Also add a note about the potential SIGHUP enhancement:

```markdown
## Future: hot-reload without restart

A SIGHUP handler could re-read config.json without restarting. Not implemented
yet — restart is sufficient for now (sub-second, no connection drop since
healthcheck re-probes quickly).
```

### Step 5: Test locally

```bash
# Rebuild once to get the mount in place:
docker compose up -d --build

# Verify it works:
curl http://<cred-butler-ip>:8847/health

# Now test that a restart (not rebuild) picks up changes:
# 1. Add a dummy rule to config.json
# 2. docker restart cred-butler
# 3. curl http://<cred-butler-ip>:8847/https://dummy-host.example.com/test
#    Should show "No credential rule matches" NOT a connection error
#    (proves the config was re-read)
# 4. Remove the dummy rule, restart again
```

### Step 6: Commit and push

```bash
git add Dockerfile docker-compose.yml README.md
git commit -m "feat: bind-mount config.json for restart-only rule updates

Config was baked into the image, requiring a full rebuild for any rule
change. Now bind-mounted at runtime so docker restart is sufficient.
COPY kept in Dockerfile as a fallback for environments without the mount."
git push origin main
```

### Step 7: Rebuild on Mike's host

After pushing, Mike needs to run on the host:
```bash
cd ~/path/to/cred-butler-docker
docker compose up -d --build
```

This is a one-time step. After that, future rule changes only need `docker restart`.

## Verification checklist

- [ ] `docker-compose.yml` has the config.json bind-mount
- [ ] Dockerfile still has the COPY line (fallback)
- [ ] `docker restart cred-butler` picks up a config change without `--build`
- [ ] README documents the new "edit + restart" workflow
- [ ] Existing rules (GitHub, Jira, Gauntlet-3) still work after the change

## Notes for Marley

- This is a personal repo (`mikecirioli/cred-butler-docker`) — push directly to
  `main`, no fork/PR needed, no signature enforcement
- The container runs on Mike's host machine. You can edit/commit/push, but you
  can't restart the container yourself. After pushing, tell Mike (or callie) to
  run `docker compose up -d` on the host.
- The Go source (`src/proxy.go`) reads config at startup from a path. Verify what
  path it uses — if it's not `/opt/cred-butler/config.json`, adjust the mount
  accordingly. Check with: `grep -r "config" src/proxy.go | grep -i "path\|file\|open\|read"`
