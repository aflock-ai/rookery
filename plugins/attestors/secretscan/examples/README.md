# SecretScan Attestor Examples

This directory contains examples demonstrating the capabilities of the SecretScan attestor.

## Demo Scripts

### `demo-encoded-secrets.sh`

This script demonstrates the multi-layer encoding detection capabilities of the secretscan attestor. It:

1. Creates test files with secrets in various encodings:
   - Plain text
   - Base64-encoded
   - Double base64-encoded
   - URL-encoded
   - Hex-encoded
   - Mixed encoding (base64 + URL)

2. Runs the attestation CLI with the secretscan attestor on each file

3. Extracts and displays the findings from each attestation

**Known stale:** the script predates the rename of the attestor to `cred-leak`. It runs a binary named `aflock` by default (there is no such binary; run it with `AFLOCK_BIN=cilock`), passes the deprecated `-a secretscan` spelling, and its `jq` filter selects `https://aflock.ai/attestations/secretscan/v0.1` while cilock now emits `https://aflock.ai/attestations/cred-leak/v0.2`, so step 3 prints nothing. It also writes `testkey.pem` and `testpub.pem` into `plugins/` (the directory it changes to).

### Running the Demo

```sh
# Make sure the script is executable
chmod +x demo-encoded-secrets.sh

# Run the demo
./demo-encoded-secrets.sh
```

## Additional Resources

For more information about the secretscan attestor, see the [main README](../README.md) in the parent directory.