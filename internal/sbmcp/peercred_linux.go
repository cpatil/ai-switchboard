//go:build linux

package sbmcp

import (
	"fmt"
	"net"
	"syscall"
)

func VerifyPeerUID(conn *net.UnixConn, wantUID uint32) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var peerUID uint32
	var callErr error
	err = raw.Control(func(fd uintptr) {
		ucred, gErr := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if gErr != nil {
			callErr = gErr
			return
		}
		peerUID = ucred.Uid
	})
	if err != nil {
		return err
	}
	if callErr != nil {
		return fmt.Errorf("SO_PEERCRED failed: %w", callErr)
	}
	if peerUID != wantUID {
		return fmt.Errorf("peer UID mismatch: got %d, want %d", peerUID, wantUID)
	}
	return nil
}
