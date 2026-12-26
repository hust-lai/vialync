//go:build !windows

package agent

import (
	"fmt"
	"io"
)

func dialTrayLinkPipe(path string) (io.ReadWriteCloser, error) {
	return nil, fmt.Errorf("named pipe transport is Windows-only (%s)", path)
}
