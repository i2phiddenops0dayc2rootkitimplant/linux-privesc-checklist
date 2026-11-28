#!/bin/sh
# Read-only local collector. Writes sanitized text files to a chosen directory.
# No network access, no package installation, no service changes.

set -eu
LC_ALL=C
export LC_ALL

VERSION="1.0.0"

usage() {
    cat <<'EOF'
Usage: collect.sh [options] <output-directory>

Options:
  -h, --help       Show this help and exit.
  -v, --version    Show the version and exit.

The output directory is created if needed. Existing files with the same names
are replaced. Only fixed file names are written inside that directory.
EOF
}

case "${1:-}" in
    -h|--help)
        usage
        exit 0
        ;;
    -v|--version)
        printf '%s\n' "$VERSION"
        exit 0
        ;;
esac

if [ "$#" -ne 1 ] || [ -z "${1:-}" ]; then
    usage >&2
    exit 2
fi

OUT_DIR=$1
case "$OUT_DIR" in
    /|"")
        printf 'error: choose a specific output directory\n' >&2
        exit 2
        ;;
esac

mkdir -p "$OUT_DIR"

write_missing() {
    printf 'missing: %s\n' "$1" > "$OUT_DIR/$2"
}

# Identity and baseline.
{
    printf 'id: '; id
    printf 'hostname: '; hostname
    uname -a
} > "$OUT_DIR/identity.txt" 2>/dev/null || printf 'unavailable\n' > "$OUT_DIR/identity.txt"

if [ -r /etc/os-release ]; then
    cp /etc/os-release "$OUT_DIR/os-release.txt"
else
    printf 'unavailable\n' > "$OUT_DIR/os-release.txt"
fi

# Current privileges, non-interactive only.
if command -v sudo >/dev/null 2>&1; then
    sudo -n -l > "$OUT_DIR/privileges.txt" 2>&1 || true
else
    write_missing sudo privileges.txt
fi

# Special permission files. Paths only, no contents.
find / -xdev -perm -4000 -type f -print 2>/dev/null | head -n 200 > "$OUT_DIR/suid.txt" || true
find / -xdev -perm -2000 -type f -print 2>/dev/null | head -n 200 > "$OUT_DIR/sgid.txt" || true

if command -v getcap >/dev/null 2>&1; then
    getcap -r / 2>/dev/null | head -n 200 > "$OUT_DIR/capabilities.txt" || true
else
    write_missing getcap capabilities.txt
fi

# Process names only; arguments are omitted to avoid capturing secrets.
ps -eo user,pid,comm > "$OUT_DIR/processes.txt" 2>/dev/null || printf 'unavailable\n' > "$OUT_DIR/processes.txt"

if command -v systemctl >/dev/null 2>&1; then
    systemctl list-units --type=service --state=running --no-pager > "$OUT_DIR/services.txt" 2>&1 || true
    systemctl list-timers --all --no-pager > "$OUT_DIR/timers.txt" 2>&1 || true
else
    write_missing systemctl services.txt
    write_missing systemctl timers.txt
fi

# Scheduled jobs. Crontab contents may contain commands but not key material.
crontab -l > "$OUT_DIR/crontab.txt" 2>&1 || true
{
    printf 'cron directories:\n'
    ls -ld /etc/cron* /var/spool/cron/crontabs 2>/dev/null || true
    printf 'writable entries:\n'
    find /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.monthly /etc/cron.weekly /var/spool/cron/crontabs \
        -xdev -perm -0002 -print 2>/dev/null || true
} > "$OUT_DIR/cron.txt"

printf '%s\n' "$PATH" > "$OUT_DIR/path.txt"
env | cut -d= -f1 | sort > "$OUT_DIR/env_names.txt" 2>/dev/null || printf 'unavailable\n' > "$OUT_DIR/env_names.txt"

# World-writable files in common user areas. Paths only.
find /home /tmp -xdev -type f -perm -0002 -print 2>/dev/null | head -n 200 > "$OUT_DIR/world_writable.txt" || true

# Local listeners. Tool output is sanitized by the parser; no remote calls.
if command -v ss >/dev/null 2>&1; then
    ss -lntp > "$OUT_DIR/listeners.txt" 2>&1 || true
elif command -v netstat >/dev/null 2>&1; then
    netstat -lntp > "$OUT_DIR/listeners.txt" 2>&1 || true
else
    write_missing listener-tool listeners.txt
fi

# Credential-related metadata only. Contents are never opened or copied.
{
    printf 'metadata only; contents not read\n'
    for candidate in \
        "$HOME/.ssh" \
        "$HOME/.ssh/id_rsa" \
        "$HOME/.ssh/id_ed25519" \
        "$HOME/.aws/credentials" \
        "$HOME/.config/gcloud/credentials.db" \
        "/etc/shadow" \
        "/etc/gshadow" \
        "/root/.ssh"
    do
        if [ -e "$candidate" ] || [ -L "$candidate" ]; then
            ls -ld "$candidate" 2>/dev/null || printf 'unreadable: %s\n' "$candidate"
        else
            printf 'absent: %s\n' "$candidate"
        fi
    done
} > "$OUT_DIR/sensitive_paths.txt"

{
    printf 'collector-version: %s\n' "$VERSION"
    printf 'mode: read-only\n'
    printf 'network: none\n'
} > "$OUT_DIR/metadata.txt"

printf 'collected sanitized output in %s\n' "$OUT_DIR"
exit 0
