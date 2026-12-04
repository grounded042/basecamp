// Command fixture runs a fixed, bounded terminal workload on the disposable Rex server.
package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	fd := os.Stdin.Fd()
	var original syscall.Termios
	if err := ioctl(fd, syscall.TIOCGETA, unsafe.Pointer(&original)); err != nil {
		return fmt.Errorf("read PTY settings: %w", err)
	}
	raw := original
	raw.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP |
		syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	raw.Oflag &^= syscall.OPOST
	raw.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Cflag = (raw.Cflag &^ (syscall.CSIZE | syscall.PARENB)) | syscall.CS8
	raw.Cc[syscall.VMIN], raw.Cc[syscall.VTIME] = 1, 0
	if err := ioctl(fd, syscall.TIOCSETA, unsafe.Pointer(&raw)); err != nil {
		return fmt.Errorf("set raw PTY: %w", err)
	}
	defer ioctl(fd, syscall.TIOCSETA, unsafe.Pointer(&original))
	// The session may have no viewers. Bound its lifetime independently of them.
	timeout := time.AfterFunc(5*time.Minute, func() { os.Exit(0) })
	defer timeout.Stop()

	fmt.Printf("FIXTURE pid=%d\r\n", os.Getpid())
	for line := 1; line <= 40; line++ {
		fmt.Printf("HISTORY %02d \x1b[32mgreen\x1b[0m e\u0301 界\r\n", line)
	}
	fmt.Print("READY\r\n")

	var input [1]byte
	for event := 1; ; event++ {
		if _, err := os.Stdin.Read(input[:]); err != nil {
			return err
		}
		switch input[0] {
		case 'a':
			fmt.Print("\x1b[?1049h\x1b[48;2;255;0;0m\x1b[2J\x1b[0m\x1b[H\x1b[?1h\x1b[?2004h\x1b[?25lALT SCREEN\r\n")
		case 'b':
			// Fixed 4 MiB burst with no added screen or scrollback cells.
			chunk := strings.Repeat("\x1b[0m", 8192)
			for range 128 {
				if _, err := os.Stdout.WriteString(chunk); err != nil {
					return err
				}
			}
			fmt.Print("BURST DONE\r\n")
		case 'q':
			fmt.Print("\x1b[?1049l\x1b[?1l\x1b[?2004l\x1b[?25h")
		case 'p':
			fmt.Printf("EVENT %03d pid=%d input=70\r\n", event, os.Getpid())
			// Leave CUP unfinished until the probe disconnects and reattaches.
			fmt.Print("\x1b[6;")
			continue
		case 'f':
			fmt.Print("11HSPLIT-CURSOR\r\n")
		case '?':
			fmt.Print("\x1b[6n")
		case 's':
			var size [4]uint16 // ws_row, ws_col, ws_xpixel, ws_ypixel
			if err := ioctl(fd, syscall.TIOCGWINSZ, unsafe.Pointer(&size)); err != nil {
				return fmt.Errorf("read PTY size: %w", err)
			}
			fmt.Printf("SIZE %dx%d\r\n", size[1], size[0])
		}
		fmt.Printf("EVENT %03d pid=%d input=%02x\r\n", event, os.Getpid(), input[0])
	}
}

func ioctl(fd uintptr, request uintptr, data unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(data))
	if errno != 0 {
		return errno
	}
	return nil
}
