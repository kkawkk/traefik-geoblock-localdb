#!/bin/sh
# Fails if the plugin gains a third-party dependency or imports a package
# Traefik's Yaegi interpreter cannot (or should not) run.
set -eu

if grep -q '^require' go.mod; then
  echo "go.mod must not require third-party modules" >&2
  exit 1
fi

bad=$(go list -f '{{join .Imports "\n"}}' . | grep -E '^(unsafe|syscall|C|plugin|os/exec)$|\.' || true)
if [ -n "$bad" ]; then
  echo "forbidden imports:" >&2
  echo "$bad" >&2
  exit 1
fi
echo "ok: standard library only, no unsafe/cgo/syscall/os/exec"
