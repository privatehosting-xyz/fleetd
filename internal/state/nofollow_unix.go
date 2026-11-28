//go:build unix

package state

import "syscall"

const oNoFollow = syscall.O_NOFOLLOW
