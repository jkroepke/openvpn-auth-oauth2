#!/bin/sh

set -e

case $1 in
1 | upgrade | failed-upgrade)
  # RPM: If the first argument is 1, it means the package is being upgraded. https://docs.fedoraproject.org/en-US/packaging-guidelines/Scriptlets/#_syntax
  # DEB: If the first argument is upgrade or failed-upgrade, it means the package is being upgraded. https://www.debian.org/doc/debian-policy/ch-maintainerscripts.html#summary-of-ways-maintainer-scripts-are-called
  ;;

*)
  # The group stays, because config.yaml can stay too. A new group with the same
  # ID could read the secrets in it.

  if ! command -v systemctl >/dev/null 2>&1; then
    exit 0
  fi

  systemctl daemon-reload || true
  systemctl reset-failed || true
  ;;
esac
