# command-run trace companion

`reproduce.sh` runs a real traced command with the split threshold at 1 byte and
verifies the result from local files under a policy pinned at `command-run/v0.2`
that reads the process tree. It shows that the verdict is the same on the inline
and the split form and that split evidence without its companion is refused.

Design: `docs/design/planned/command-run-trace-sidecar.md`.
