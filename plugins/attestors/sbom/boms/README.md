# Generating Test SBOM

## Commands Used

These are the commands used to generate the SBOMs comitted:

`syft scan alpine:latest -o spdx > spdx-2.3/alpine.spdx-2-3.json`

`syft scan alpine:latest -o spdx-json@2.2 > spdx-2.2/alpine.spdx-2-2.json`

`syft scan alpine:latest -o cyclonedx-json > cyclonedx-json/alpine.cyclonedx.json`

`syft scan alpine:latest -o cyclonedx > cyclonedx-xml/alpine.cyclonedx.xml`

For `bad-json/bad.json`, modified any of the above json SBOMs to be malformed (just remove a few characters from the end). The modification needs to be after the first 512 bytes of the file due to the method used for mime-type detection.

## syft-json and zarf

Recorded 2026-10-18 on a Linux worker (not alpine; a directory source keeps them small):

`syft scan dir:src -o syft-json=demo.syft.json` (syft 1.18.1; src holds a go.mod requiring github.com/pkg/errors v0.9.1; the worker home path was replaced with /home/user)

`zarf package create . --confirm --sbom-out ../zarf-sbom` (zarf v0.88.0; one file component carrying that go.mod), the file kept is `zarf-sbom/demo/zarf-component-c.json`, committed here as `zarf-syft-json/zarf-component-c.json`

zarf's descriptor.name is "zarf", but its schema.url is syft's, which is the marker the attestor keys on.
