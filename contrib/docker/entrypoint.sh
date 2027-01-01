#!/bin/sh
# Run firod as the owner of the data directory. Docker creates a missing bind
# mount directory as root; hand that one to the firod user first.
set -e

if [ "$(id -u)" = 0 ]; then
    datadir=/home/firod/.firo
    if [ "$(stat -c %u "$datadir")" = 0 ]; then
        chown firod:firod "$datadir"
    fi
    exec setpriv --reuid="$(stat -c %u "$datadir")" --regid="$(stat -c %g "$datadir")" \
        --clear-groups /usr/bin/firod "$@"
fi

exec /usr/bin/firod "$@"
