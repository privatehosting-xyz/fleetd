package main

import (
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// noEcho turns off echo on the terminal f, so a typed enrollment code is not shown, and returns a
// function that puts the terminal back. Until that function runs, an interrupt or termination
// also puts it back before the process exits, so the shell is never left without echo. If f is
// not a terminal (a character device such as /dev/null), restore is nil and err is nil.
func noEcho(f *os.File) (restore func(), err error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return nil, nil
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ICANON | unix.ECHONL
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &quiet); err != nil {
		return nil, err
	}
	sig := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		select {
		case <-sig:
			_ = unix.IoctlSetTermios(fd, ioctlSetTermios, old)
			os.Exit(130)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(sig)
		close(done)
		_ = unix.IoctlSetTermios(fd, ioctlSetTermios, old)
	}, nil
}
