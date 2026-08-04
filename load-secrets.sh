# load-secrets.sh (container edition) - export credentials for inject commands.
#
# Secrets are mounted read-only at $SECRETS_DIR (default /secrets) as a directory
# of files (filename = var name, contents = value). This mirrors the host helper
# but points at the mount instead of $HOME/.secrets.
SECRETS_DIR="${SECRETS_DIR:-/secrets}"
if [ -d "$SECRETS_DIR" ]; then
  for _f in "$SECRETS_DIR"/*; do
    [ -f "$_f" ] || continue
    _k=$(basename "$_f")
    case "$_k" in
      *[!A-Za-z0-9_]*) continue ;;   # skip anything not a clean var name
    esac
    export "$_k=$(cat "$_f")"
  done
fi
