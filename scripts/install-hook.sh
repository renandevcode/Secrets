#!/usr/bin/env bash
# Installs portia as a git pre-commit hook in the current repository.
#
# The hook scans only staged changes and blocks the commit when secrets are
# found. Usage:
#   scripts/install-hook.sh          install (refuses to overwrite a foreign hook)
#   scripts/install-hook.sh --force  overwrite an existing non-portia hook

set -euo pipefail

MARKER="# portia pre-commit hook"
FORCE=false

if [[ "${1:-}" == "--force" ]]; then
    FORCE=true
fi

if ! git rev-parse --git-dir >/dev/null 2>&1; then
    echo "error: not inside a git repository" >&2
    exit 1
fi

if ! command -v portia >/dev/null 2>&1; then
    echo "error: 'portia' not found in PATH." >&2
    echo "  build it with:  just build && export PATH=\"\$PWD/bin:\$PATH\"" >&2
    echo "  or install it:  just install" >&2
    exit 1
fi

HOOK="$(git rev-parse --git-path hooks/pre-commit)"
mkdir -p "$(dirname "$HOOK")"

if [[ -e "$HOOK" ]] && ! grep -qF "$MARKER" "$HOOK" && [[ "$FORCE" != "true" ]]; then
    echo "error: $HOOK already exists and was not installed by portia." >&2
    echo "  re-run with --force to replace it (the old hook is saved as $HOOK.bak)." >&2
    exit 1
fi

if [[ -e "$HOOK" ]] && ! grep -qF "$MARKER" "$HOOK"; then
    cp "$HOOK" "$HOOK.bak"
    echo "saved existing hook to $HOOK.bak"
fi

cat > "$HOOK" <<'EOF'
#!/usr/bin/env bash
# portia pre-commit hook (installed by scripts/install-hook.sh)
# Blocks the commit when staged changes contain secrets.

if ! command -v portia >/dev/null 2>&1; then
    echo "portia: command not found; commit blocked." >&2
    echo "remove the hook with: rm .git/hooks/pre-commit" >&2
    exit 1
fi

exec portia git --staged --exit-code --quiet --format terminal
EOF

chmod +x "$HOOK"
echo "installed pre-commit hook: $HOOK"
