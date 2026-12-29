//go:build darwin

package sbmcp

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

const (
	darwinSOLLocal      = 0
	darwinLocalPeerCred = 0x001
)

func VerifyPeerUID(conn *net.UnixConn, wantUID uint32) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var peerUID uint32
	var callErr error
	err = raw.Control(func(fd uintptr) {
		var buf [128]byte
		vallen := uint32(len(buf))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(darwinSOLLocal),
			uintptr(darwinLocalPeerCred),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&vallen)),
			0,
		)
		if errno != 0 {
			callErr = errno
			return
		}
		if vallen < 8 {
			callErr = fmt.Errorf("short xucred (%d bytes)", vallen)
			return
		}
		peerUID = binary.LittleEndian.Uint32(buf[4:8])
	})
	if err != nil {
		return err
	}
	if callErr != nil {
		return fmt.Errorf("LOCAL_PEERCRED failed: %w", callErr)
	}
	if peerUID != wantUID {
		return fmt.Errorf("peer UID mismatch: got %d, want %d", peerUID, wantUID)
	}
	return nil
}
