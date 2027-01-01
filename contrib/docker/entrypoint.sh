#!/bin/sh
# Run firod as the user who owns the data.
set -e

if [ "$(id -u)" = 0 ]; then
    datadir=/home/firod/.firo
    # Docker creates a missing bind mount directory as root; hand it to firod. Never do
    # that with existing data, or in a rootless container, where root is the host user.
    read -r _ host_uid _ < /proc/self/uid_map
    if [ "$(stat -c %u "$datadir")" = 0 ] && [ "$host_uid" = 0 ] && [ -z "$(ls -A "$datadir")" ]; then
        chown firod:firod "$datadir"
    fi
    # Files of an earlier run can belong to another user than the directory
    owner=$datadir
    if [ -e "$datadir/.lock" ]; then
        owner=$datadir/.lock
    fi
    exec setpriv --reuid="$(stat -c %u "$owner")" --regid="$(stat -c %g "$owner")" \
        --clear-groups /usr/bin/firod "$@"
fi

exec /usr/bin/firod "$@"
