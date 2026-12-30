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
  # Why the scanner isn't connected: the panel shows it. The scanner itself writes this file, so only an ordinary small one is taken, and nothing in
  # it holds up the loop below.
  (
    said=/var/lib/proidentity-scanner/agent/status.json
    while :; do
      if [ -f "$said" ] && [ ! -L "$said" ] && timeout 2 head -c 16384 "$said" > /line/.status 2>/dev/null; then mv -f /line/.status /line/status; fi
      sleep 5
    done
  ) &
  while :; do
    until [ -s /line/new ]; do sleep 2; done
    read -r address code < /line/new
    rm -f /line/new /line/status
    # An admin has asked for it because there is none, or none that works. So nothing of an earlier one counts.
    # Below which version it never goes, and which release keys are withdrawn, stays (lowest and keys of the starter).
    rm -rf /opt/proidentity-scanner/bin /opt/proidentity-scanner/versions /opt/proidentity-scanner/update /var/lib/proidentity-scanner/agent
    rm -f /opt/proidentity-scanner/starter.json /opt/proidentity-scanner/order.json
    date +%s > $since
    printf '%s\n' "$code" | /usr/lib/proidentity-scanner/agent setup "$address" -
  done
  ;;
esac
