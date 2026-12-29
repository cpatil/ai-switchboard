//go:build !darwin && !linux

package sbmcp

import (
	"errors"
	"net"
)

func VerifyPeerUID(_ *net.UnixConn, _ uint32) error {
	return errors.New("unix peer credential verification unsupported on this OS")
}
