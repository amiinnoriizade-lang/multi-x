#!/usr/bin/env bash
set -euo pipefail
engine=systemd/multi-x-engine.service
accounting=systemd/multi-x-accounting.service
grep -Eq '^RuntimeDirectory=multi-x l2tp-online$' "$engine"
grep -Eq '^RuntimeDirectoryMode=0750$' "$engine"
grep -Eq '^ReadWritePaths=.* /run/multi-x /run/l2tp-online$' "$engine"
grep -Eq '^After=.*multi-x-engine.service$' "$accounting"
grep -Eq '^Requires=multi-x-engine.service$' "$accounting"
grep -Eq '^ReadWritePaths=.* /run/l2tp-online$' "$accounting"
if grep -Eq '^ReadWritePaths=.*(^|[[:space:]])/run([[:space:]]|$)' "$engine" "$accounting"; then
  echo "A service has unrestricted /run write access" >&2
  exit 1
fi
echo "MULTI-X runtime directory and service ordering checks passed"
