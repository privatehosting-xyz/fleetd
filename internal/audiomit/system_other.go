//go:build !darwin

package audiomit

import (
	"context"
	"syscall"
	"time"
)

// NewSystem returns a System that does nothing: the mitigation is macOS only.
func NewSystem() System { return otherSystem{} }

type otherSystem struct{}

func (otherSystem) Headless() (bool, error)                             { return false, ErrUnsupported }
func (otherSystem) Find() ([]Proc, error)                               { return nil, ErrUnsupported }
func (otherSystem) Lookup(int) (Proc, error)                            { return Proc{}, ErrUnsupported }
func (otherSystem) CPUTime(context.Context, int) (time.Duration, error) { return 0, ErrUnsupported }
func (otherSystem) Signal(int, syscall.Signal) error                    { return ErrUnsupported }
