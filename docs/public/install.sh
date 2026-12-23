#!/bin/sh
#
# Phantom installer for Linux, macOS and WSL.
#
#   curl -fsSL https://kuduxaaa.github.io/phantom-framework/install.sh | sh
#
# Puts Phantom in ~/.local/share/phantom with its own Python environment
# and a `phantom` command in ~/.local/bin. Nothing runs as root, and no
# system package is installed: what is missing is named and left to you.
# Running it again updates Phantom and keeps your data.
#
# PHANTOM_DIR, PHANTOM_BIN and PHANTOM_REPO change where it goes and where
# it comes from.

set -eu

main() {
    repo="${PHANTOM_REPO:-https://github.com/Kuduxaaa/phantom-framework.git}"
    dir="${PHANTOM_DIR:-$HOME/.local/share/phantom}"
    bin="${PHANTOM_BIN:-$HOME/.local/bin}"

    if [ "$(id -u)" = 0 ] && [ -z "${PHANTOM_DIR:-}" ]; then
        fail 'Run this as your own user, not as root.'
    fi

    find_tools

    if [ -d "$dir/.git" ]; then
        say 'Updating Phantom'
        git -C "$dir" pull --ff-only --quiet || fail "The copy in $dir has changes of its own. Commit or undo them, then try again."
    elif [ -e "$dir" ] && [ -n "$(ls -A "$dir")" ]; then
        fail "$dir already holds something else. Set PHANTOM_DIR to another folder."
    else
        say 'Downloading Phantom'
        git clone --depth 1 --quiet "$repo" "$dir"
    fi

    say 'Installing the backend'
    [ -x "$dir/.venv/bin/python" ] || "$python" -m venv "$dir/.venv" || {
        rm -rf "${dir:?}/.venv"
        fail 'Python could not make its environment. On Debian and Ubuntu, install python3-venv and try again.'
    }
    "$dir/.venv/bin/python" -m pip install --quiet --disable-pip-version-check -r "$dir/backend/requirements.txt"

    say 'Installing the interface'
    (cd "$dir/frontend" && npm ci --silent --no-audit --no-fund)

    write_command

    printf '\nPhantom is ready. Start it with:\n\n  phantom\n\n'

    case ":$PATH:" in
        *":$bin:"*) ;;
        *) printf '%s is not on your PATH yet. Until it is, use %s/phantom\n\n' "$bin" "$bin" ;;
    esac
}

say() {
    printf '%s…\n' "$1"
}

fail() {
    printf '\n%s\n' "$1" >&2
    exit 1
}

# The tools Phantom needs, all missing ones named at once.
find_tools() {
    missing=''
    python=''

    for name in python3 python3.14 python3.13 python3.12 python; do
        if command -v "$name" >/dev/null 2>&1 && "$name" -c 'import sys; sys.exit(sys.version_info < (3, 12))' >/dev/null 2>&1; then
            python="$name"
            break
        fi
    done

    command -v git >/dev/null 2>&1 || missing="$missing
  git"
    [ -n "$python" ] || missing="$missing
  Python 3.12 or newer   https://www.python.org/downloads/"
    { command -v npm >/dev/null 2>&1 && node -e 'const [a, b] = process.versions.node.split(".").map(Number); process.exit(a > 22 || (a === 22 && b >= 12) || (a === 20 && b >= 19) ? 0 : 1)' >/dev/null 2>&1; } || missing="$missing
  Node.js 22.12 or newer https://nodejs.org/"

    [ -z "$missing" ] || fail "Phantom needs these first:
$missing

Install them, then run the same line again."
}

# The `phantom` command: start, or `phantom update`.
write_command() {
    mkdir -p "$bin"

    cat > "$bin/phantom" <<COMMAND
#!/bin/sh
# Starts Phantom. "phantom update" gets the newest version.
if [ "\${1:-}" = update ]; then
    export PHANTOM_DIR="$dir" PHANTOM_BIN="$bin"
    exec sh "$dir/docs/public/install.sh"
fi
exec "$dir/.venv/bin/python" "$dir/run.py" --no-reload "\$@"
COMMAND

    chmod +x "$bin/phantom"
}

main "$@"
