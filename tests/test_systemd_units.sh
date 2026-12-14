#!/usr/bin/env bash
set -euo pipefail
engine=systemd/multi-x-engine.service
accounting=systemd/multi-x-accounting.service
grep -Eq '^RuntimeDirectory=multi-x
grep -Eq '^RuntimeDirectoryMode=0750
grep -Eq '^ReadWritePaths=.* /run/multi-x /run/l2tp-online$' "$engine"
grep -Eq '^After=.*multi-x-engine.service$' "$accounting"
grep -Eq '^Requires=multi-x-engine.service$' "$accounting"
grep -Eq '^ReadWritePaths=.* /run/l2tp-online$' "$accounting"
if grep -Eq '^ReadWritePaths=.*(^|[[:space:]])/run([[:space:]]|$)' "$engine" "$accounting"; then
  echo "A service has unrestricted /run write access" >&2
  exit 1
fi
echo "MULTI-X runtime directory and service ordering checks passed"
 "$engine"
grep -Eq '^d /run/l2tp-online 0750 root multix - -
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
 systemd/multi-x.conf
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
 "$engine"
grep -Eq '^ReadWritePaths=.* /run/multi-x /run/l2tp-online$' "$engine"
grep -Eq '^After=.*multi-x-engine.service$' "$accounting"
grep -Eq '^Requires=multi-x-engine.service$' "$accounting"
grep -Eq '^ReadWritePaths=.* /run/l2tp-online$' "$accounting"
if grep -Eq '^ReadWritePaths=.*(^|[[:space:]])/run([[:space:]]|$)' "$engine" "$accounting"; then
  echo "A service has unrestricted /run write access" >&2
  exit 1
fi
echo "MULTI-X runtime directory and service ordering checks passed"
 "$engine"
grep -Eq '^d /run/l2tp-online 0750 root multix - -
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
 multi-x.conf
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
