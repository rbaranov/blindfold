#!/bin/sh
# Replaces or adds NAME=value lines in an env file. The new lines come on standard input, so the
# values never appear in the command line or in the shell history.
#
#   env-upsert.sh /path/to/app.env < lines
#
# Lines of the file with other names stay as they are. The previous version of the file is kept
# next to it as <file>.bak with the same owner and mode; each run replaces that copy.
set -eu
[ $# -eq 1 ] || { echo "usage: env-upsert.sh FILE < lines" >&2; exit 2; }
f="$1"
[ -f "$f" ] || { echo "no such file: $f" >&2; exit 1; }
new=$(mktemp)
keys=$(mktemp)
trap 'rm -f "$new" "$keys" "$f.tmp"' EXIT
cat > "$new"
grep -q . "$new" || { echo "nothing on standard input" >&2; exit 1; }
if grep -v -E '^[A-Za-z_][A-Za-z0-9_]*=' "$new" | grep -q .; then
    echo "standard input must be NAME=value lines" >&2
    exit 1
fi
sed -E 's/=.*//; s/^/^/; s/$/=/' "$new" > "$keys"
cp -p "$f" "$f.bak"
{ grep -v -E -f "$keys" "$f.bak" || true; cat "$new"; } > "$f.tmp"
cat "$f.tmp" > "$f"
echo "updated $(grep -c . "$new") lines in $f; the previous version is $f.bak"
