// Package vsock listens on Tart's host-initiated guest control port.
package vsock

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

// Linux sockaddr_vm, from linux/vm_sockets.h. Tart 2.40.1 forwards its
// private host control socket to guest port 8080.
type vmAddress struct {
	family uint16
	_      uint16
	port   uint32
	cid    uint32
	_      [4]byte
}

const afVsock = 40

func Listen() (*os.File, error) {
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	addr := vmAddress{family: afVsock, port: 8080, cid: ^uint32(0)}
	if _, _, err := syscall.Syscall(syscall.SYS_BIND, uintptr(fd), uintptr(unsafe.Pointer(&addr)), unsafe.Sizeof(addr)); err != 0 {
		syscall.Close(fd)
		return nil, err
	}
	if err := syscall.Listen(fd, 4); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "guest vsock listener"), nil
}

func AcceptHost(listener *os.File) (*os.File, error) {
	raw, err := listener.SyscallConn()
	if err != nil {
		return nil, err
	}
	var fd uintptr
	var peer vmAddress
	var callErr syscall.Errno
	err = raw.Read(func(listenerFD uintptr) bool {
		size := uint32(unsafe.Sizeof(peer))
		fd, _, callErr = syscall.Syscall6(syscall.SYS_ACCEPT4, listenerFD, uintptr(unsafe.Pointer(&peer)),
			uintptr(unsafe.Pointer(&size)), syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0, 0)
		return callErr != syscall.EAGAIN && callErr != syscall.EINTR
	})
	if err != nil {
		return nil, err
	}
	if callErr != 0 {
		return nil, callErr
	}
	if peer.family != afVsock || peer.cid != 2 {
		syscall.Close(int(fd))
		return nil, ErrNonHost
	}
	return os.NewFile(fd, "host vsock connection"), nil
}

var ErrNonHost = errors.New("vsock peer is outside the host boundary")
