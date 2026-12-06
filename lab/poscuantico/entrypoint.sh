#!/bin/sh
set -e
ssh-keygen -A >/dev/null
mkdir -p /run/sshd
/usr/sbin/sshd -t
/usr/sbin/sshd -e
exec nginx -g 'daemon off;'
