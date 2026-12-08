//go:build !windows

package cli

const (
	defaultNodeStateDir = "/var/lib/cilockd/node"
	defaultTPMDevice    = "/dev/tpmrm0"
)
