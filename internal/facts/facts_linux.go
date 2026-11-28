package facts

import (
	"context"
	"errors"
	"runtime"

	"golang.org/x/sys/unix"

	"github.com/privatehosting-xyz/fleetd/proto"
)

const nvidiaSMIPath = "/usr/bin/nvidia-smi"

// Programs are looked for in /usr/bin first, then /bin, for distributions without a merged /usr.
func (c *Collector) systemctl() string {
	return c.first("/usr/bin/systemctl", "/bin/systemctl")
}

func (c *Collector) collectOS(ctx context.Context, f *proto.Facts, fail func(string)) {
	data, err := c.ReadFile("/etc/os-release")
	if err != nil {
		data, err = c.ReadFile("/usr/lib/os-release")
	}
	if err == nil {
		r := ParseOSRelease(data)
		f.OS.Name, f.OS.ID, f.OS.IDLike, f.OS.Version = r.Name, r.ID, r.IDLike, r.Version
	} else {
		fail(ErrOS)
	}
	f.OS.Packages = c.packageManager()
	// The test systemd itself uses (sd_booted): this directory exists only when systemd is PID 1.
	if c.first("/run/systemd/system") != "" {
		f.OS.Init = "systemd"
	} else {
		f.OS.Init = "other"
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err == nil {
		f.OS.Kernel = clean(unix.ByteSliceToString(u.Release[:]), 128)
	} else {
		fail(ErrKernel)
	}
	cpuinfo, cpuErr := c.ReadFile("/proc/cpuinfo")
	if cpuErr == nil {
		f.CPU.Model = ParseCPUInfo(cpuinfo)
	} else {
		fail(ErrCPU)
	}
	f.CPU.Cores = int64(runtime.NumCPU())
	if data, err := c.ReadFile("/proc/meminfo"); err == nil {
		if t, a, err := ParseMeminfo(data); err == nil {
			f.Memory = proto.MemFacts{Total: t, Available: a}
		} else {
			fail(ErrMemory)
		}
	} else {
		fail(ErrMemory)
	}
	if data, err := c.ReadFile("/proc/uptime"); err == nil {
		if n, err := ParseUptime(data); err == nil {
			f.UptimeS = n
		} else {
			fail(ErrUptime)
		}
	} else {
		fail(ErrUptime)
	}
	f.Virt = c.linuxVirt(ctx, cpuinfo)
	if f.Virt.Kind == proto.VirtUnknown {
		fail(ErrVirt)
	}
	out, err := c.Run(ctx, nvidiaSMIPath, "--query-gpu=name,memory.total,memory.used,driver_version", "--format=csv,noheader,nounits")
	switch {
	case err == nil:
		f.GPUs = append(f.GPUs, ParseNvidiaSMI(out)...)
	case errors.Is(err, ErrNotFound):
	default:
		fail(ErrGPU)
	}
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

func (c *Collector) services(ctx context.Context, names []string) ([]proto.Service, error) {
	args := []string{"show", "--property=Id,LoadState,ActiveState,SubState,ActiveEnterTimestamp", "--timestamp=unix", "--"}
	args = append(args, names...)
	path := c.systemctl()
	var out []byte
	err := ErrNotFound
	if path != "" {
		out, err = c.Run(ctx, path, args...)
	}
	if err != nil {
		svcs := make([]proto.Service, 0, len(names))
		for _, n := range names {
			svcs = append(svcs, proto.Service{Name: n, Active: "unknown"})
		}
		return svcs, err
	}
	return ParseSystemctlShow(out, names), nil
}
