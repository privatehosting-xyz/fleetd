package facts

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/privatehosting-xyz/fleetd/proto"
)

const (
	swVersPath        = "/usr/bin/sw_vers"
	vmStatPath        = "/usr/bin/vm_stat"
	systemProfilerPth = "/usr/sbin/system_profiler"
	launchctlPath     = "/bin/launchctl"
)

func (c *Collector) collectOS(ctx context.Context, f *proto.Facts, fail func(string)) {
	f.OS.Name, f.OS.ID, f.OS.Init = "macOS", "macos", "launchd"
	f.OS.Packages = c.packageManager()
	if out, err := c.Run(ctx, swVersPath, "-productVersion"); err == nil {
		f.OS.Version = clean(string(out), 64)
	} else {
		fail(ErrOS)
	}
	if rel, err := unix.Sysctl("kern.osrelease"); err == nil {
		f.OS.Kernel = clean(rel, 128)
	} else {
		fail(ErrKernel)
	}
	if model, err := unix.Sysctl("machdep.cpu.brand_string"); err == nil {
		f.CPU.Model = clean(model, 128)
	} else {
		fail(ErrCPU)
	}
	f.CPU.Cores = int64(runtime.NumCPU())
	if total, err := unix.SysctlUint64("hw.memsize"); err == nil {
		f.Memory.Total = int64(total)
		var pages *VMPages
		if out, err := c.Run(ctx, vmStatPath); err == nil {
			if a, err := ParseVMStat(out); err == nil {
				f.Memory.Available = a
			} else {
				fail(ErrMemory)
			}
			if p, err := ParseVMStatPages(out); err == nil {
				pages = &p
			}
		} else {
			fail(ErrMemory)
		}
		c.macMemory(f, pages)
	} else {
		fail(ErrMemory)
	}
	if tv, err := unix.SysctlTimeval("kern.boottime"); err == nil {
		if up := c.Now().Unix() - tv.Sec; up >= 0 {
			f.UptimeS = up
		}
	} else {
		fail(ErrUptime)
	}
	if v, err := unix.SysctlUint32("kern.hv_vmm_present"); err == nil {
		if v == 1 {
			f.Virt = proto.VirtFacts{Kind: proto.VirtVM, Source: "sysctl"}
		} else {
			f.Virt = proto.VirtFacts{Kind: proto.VirtNone, Source: "sysctl"}
		}
	} else {
		f.Virt = proto.VirtFacts{Kind: proto.VirtUnknown}
		fail(ErrVirt)
	}
	gctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if out, err := c.Run(gctx, systemProfilerPth, "-json", "-detailLevel", "mini", "SPDisplaysDataType"); err == nil {
		f.GPUs = append(f.GPUs, ParseSystemProfilerDisplays(out)...)
	} else if !errors.Is(err, ErrNotFound) {
		fail(ErrGPU)
	}
	// Apple silicon has one GPU, sharing the machine's memory up to the wired limit. An Intel
	// Mac's GPU has its own memory, reported by system_profiler as its VRAM.
	if runtime.GOARCH == "arm64" && len(f.GPUs) > 0 {
		if limit, err := unix.SysctlUint32("iogpu.wired_limit_mb"); err == nil {
			if mb := AppleUsableMB(limit, f.Memory.Total); mb > 0 {
				for i := range f.GPUs {
					f.GPUs[i].UsableMB = mb
				}
			}
		}
	} else {
		for i := range f.GPUs {
			f.GPUs[i].UsableMB = f.GPUs[i].MemoryMB
		}
	}
}

// macMemory adds the Mac memory facts: page counts from vm_stat (already read, a fixed program),
// the rest from sysctl. A value that cannot be read is left unknown.
func (c *Collector) macMemory(f *proto.Facts, pages *VMPages) {
	swapTotal, swapUsed := int64(-1), int64(-1)
	if raw, err := unix.SysctlRaw("vm.swapusage"); err == nil {
		if t, u, err := ParseSwapUsage(raw); err == nil {
			swapTotal, swapUsed = t, u
		}
	}
	pressure := proto.PressureUnknown
	if lv, err := unix.SysctlUint32("kern.memorystatus_vm_pressure_level"); err == nil {
		pressure = PressureWord(lv)
	}
	apple := runtime.GOARCH == "arm64"
	limit := int64(-1)
	if apple {
		if v, err := unix.SysctlUint32("iogpu.wired_limit_mb"); err == nil {
			limit = int64(v)
		}
	}
	f.MacMemory = MacMemoryFrom(pages, f.Memory.Total, swapTotal, swapUsed, limit, pressure, apple)
}

func (c *Collector) disk(mount string) proto.Disk {
	d := proto.Disk{Mount: mount}
	var st unix.Statfs_t
	if err := unix.Statfs(mount, &st); err != nil {
		d.Error = ErrDisk
		return d
	}
	bs := int64(st.Bsize)
	d.Total = int64(st.Blocks) * bs
	d.Free = int64(st.Bavail) * bs
	return d
}

// services asks launchd about each label in the system domain. launchctl exits non-zero for a
// label it does not know.
func (c *Collector) services(ctx context.Context, names []string) ([]proto.Service, error) {
	out := make([]proto.Service, 0, len(names))
	var firstErr error
	for _, n := range names {
		s := proto.Service{Name: n}
		data, err := c.Run(ctx, launchctlPath, "print", "system/"+n)
		var ee *exec.ExitError
		switch {
		case err == nil:
			s.Active = ParseLaunchctlPrint(data)
		case errors.As(err, &ee):
			s.Active = "not_found"
		default:
			s.Active = "unknown"
			if firstErr == nil {
				firstErr = err
			}
		}
		s.Active = strings.ReplaceAll(s.Active, " ", "_")
		out = append(out, s)
	}
	return out, firstErr
}
