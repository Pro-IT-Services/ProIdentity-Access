#!/bin/sh
# In the image of the scanner (docker-compose.scanner.yml):
#
#   waits.sh scanner   waits until it is set up, runs it, and begins again when it was set up anew
#   waits.sh line      sets it up with the line that the server on the same machine writes (internal/remote/scannerhere.go)
since=/opt/proidentity-scanner/since
case "$1" in
scanner)
  until [ -x /opt/proidentity-scanner/bin/agent ]; do sleep 2; done
  now="$(cat $since 2>/dev/null)"
  # $$ is the program itself, from the last line on.
  (while [ "$(cat $since 2>/dev/null)" = "$now" ]; do sleep 5; done; kill $$) &
  exec /opt/proidentity-scanner/bin/agent starter
  ;;
line)
  while :; do
    until [ -s /line/new ]; do sleep 2; done
    read -r address code < /line/new
    rm -f /line/new
    # An admin has asked for it because there is none, or none that works. So nothing of an earlier one counts.
    # Below which version it never goes, and which release keys are withdrawn, stays (lowest and keys of the starter).
    rm -rf /opt/proidentity-scanner/bin /opt/proidentity-scanner/versions /opt/proidentity-scanner/update /var/lib/proidentity-scanner/agent
    rm -f /opt/proidentity-scanner/starter.json /opt/proidentity-scanner/order.json
    date +%s > $since
    printf '%s\n' "$code" | /usr/lib/proidentity-scanner/agent setup "$address" -
  done
  ;;
esac
