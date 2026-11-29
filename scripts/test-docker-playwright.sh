#!/bin/sh
# Exercise the shipped RUN instruction with local stubs for both installers.
set -eu
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir -p "$dir/@playwright/mcp/node_modules/.bin"
cat > "$dir/playwright" <<'STUB'
#!/bin/sh
name=${0##*/}
echo "$name" >> "$calls"
[ "$name" != "$failing" ] || [ "$(grep -cx "$name" "$calls")" -gt "$failures" ]
STUB
cp "$dir/playwright" "$dir/@playwright/mcp/node_modules/.bin/playwright-core"
chmod +x "$dir/playwright" "$dir/@playwright/mcp/node_modules/.bin/playwright-core"
run=$(awk '/^RUN / { block = substr($0, 5) } !/^RUN / { block = block "\n" $0 }
    !/\\$/ && /./ { if (block ~ /retry_install[(][)]/) { print block; exit }; block = "" }' Dockerfile)
[ -n "$run" ]
export dir calls="$dir/calls"
for failing in playwright playwright-core; do
    export failing
    for failures in 0 2 3; do
        export failures
        : > "$calls"
        rc=0
        PATH="$dir:$PATH" sh -c 'npm() { echo "$dir"; }; sleep() { :; }; rm() { :; }
'"$run" >/dev/null 2>&1 || rc=$?
        if [ "$failures" -eq 3 ]; then
            [ "$rc" -ne 0 ]
            [ "$(grep -cx "$failing" "$calls")" -eq 3 ]
        else
            [ "$rc" -eq 0 ]
            [ "$(grep -cx "$failing" "$calls")" -eq "$((failures + 1))" ]
        fi
    done
done
grep -Fxq secret.key .dockerignore
