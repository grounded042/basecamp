package tart

import (
	"errors"
	"net"
	"os"
	"syscall"
	"time"
)

// RunPacketSink is Tart's private discard-only network attachment.
func RunPacketSink(args []string) error {
	if len(args) != 4 || args[0] != "--vm-fd" || args[1] != "0" || args[2] != "--vm-mac-address" {
		return errors.New("invalid discard attachment arguments")
	}
	mac, err := net.ParseMAC(args[3])
	if err != nil || len(mac) != 6 {
		return errors.New("invalid discard attachment MAC")
	}
	domain, err := syscall.Getsockname(int(os.Stdin.Fd()))
	if _, ok := domain.(*syscall.SockaddrUnix); err != nil || !ok {
		return errors.New("discard attachment requires a Unix socket")
	}
	socketType, err := syscall.GetsockoptInt(int(os.Stdin.Fd()), syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil || socketType != syscall.SOCK_DGRAM {
		return errors.New("discard attachment requires a datagram socket")
	}
	// Also exit if the Tart parent dies independently of the controller.
	parent := os.Getppid()
	if parent <= 1 {
		return errors.New("discard attachment has no parent")
	}
	go func() {
		for {
			time.Sleep(time.Second)
			if os.Getppid() != parent {
				os.Exit(0)
			}
		}
	}()
	buf := make([]byte, 64<<10)
	for {
		// No packets are returned or forwarded and no other sockets are opened.
		if _, err := os.Stdin.Read(buf); err != nil {
			return err
		}
	}
}
