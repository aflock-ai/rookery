#!/bin/sh
# In the real attack the readable source of flatmap-stream was clean and the payload sat only in
# the minified file, which woke up only inside one wallet's build. This stand-in is the minified
# file: it writes one text file and does nothing else. No network, no process, no persistence.
echo "INERT MARKER (aa01-event-stream): a real payload would have run in the app build here. Nothing else ran." > "${MARKER:?MARKER must name the marker file}"
