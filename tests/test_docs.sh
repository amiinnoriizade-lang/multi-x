#!/usr/bin/env bash
set -euo pipefail
test -s README.md
test -s README.fa.md
test -s docs/WIREGUARD-SITE-TO-SITE.md
test -s docs/WIREGUARD-SITE-TO-SITE.fa.md
grep -Fq '[فارسی](README.fa.md)' README.md
grep -Fq '[فارسی](docs/WIREGUARD-SITE-TO-SITE.fa.md)' README.md
grep -Fq '[فارسی](WIREGUARD-SITE-TO-SITE.fa.md)' docs/WIREGUARD-SITE-TO-SITE.md
grep -Fq '[English](WIREGUARD-SITE-TO-SITE.md)' docs/WIREGUARD-SITE-TO-SITE.fa.md
grep -Fq 'وضعیت پروژه' README.fa.md
grep -Fq 'آزمون پذیرش واقعی دو سرور' docs/WIREGUARD-SITE-TO-SITE.fa.md
echo 'Persian and English documentation links verified.'
