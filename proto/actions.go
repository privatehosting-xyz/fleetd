package proto

// Actions in protocol version 1. Both are read-only and take no arguments (absent, null or {}).
const (
	ActionPing  = "daemon.ping"
	ActionFacts = "facts.report"
)

// PingResult is the data of a daemon.ping@1 result.
type PingResult struct {
	Daemon   string `json:"daemon"`   // daemon version
	Time     int64  `json:"time"`     // the machine's clock, Unix seconds
	UptimeS  int64  `json:"uptime_s"` // how long the daemon has run, in seconds
	Platform string `json:"platform"` // GOOS/GOARCH
	Started  int64  `json:"started"`  // when the daemon started, Unix seconds
	Sessions int64  `json:"sessions"` // sessions established since the daemon started
}

// Facts is the data of a facts.report@1 result and the facts sent with an enrollment. Every number
// is an integer. A part that could not be read is left empty and named in Errors with a fixed word,
// never with command output.
type Facts struct {
	Collected int64     `json:"collected"` // Unix seconds
	Hostname  string    `json:"hostname"`
	OS        OSFacts   `json:"os"`
	Virt      string    `json:"virt,omitempty"` // "none", "kvm", "lxc", ... when known
	CPU       CPUFacts  `json:"cpu"`
	Memory    MemFacts  `json:"memory"`
	UptimeS   int64     `json:"uptime_s"`
	Disks     []Disk    `json:"disks"`
	GPUs      []GPU     `json:"gpus"`
	Services  []Service `json:"services"`
	Errors    []string  `json:"errors,omitempty"`
}

// OSFacts names the operating system.
type OSFacts struct {
	Family  string `json:"family"` // GOOS
	Name    string `json:"name"`   // "Arch Linux", "macOS"
	Version string `json:"version,omitempty"`
	Kernel  string `json:"kernel"`
	Arch    string `json:"arch"` // GOARCH
}

// CPUFacts describes the processor.
type CPUFacts struct {
	Model string `json:"model"`
	Cores int64  `json:"cores"`
}

// MemFacts gives memory in bytes.
type MemFacts struct {
	Total     int64 `json:"total"`
	Available int64 `json:"available"`
}

// Disk is one mount point named in the policy.
type Disk struct {
	Mount string `json:"mount"`
	Total int64  `json:"total"` // bytes
	Free  int64  `json:"free"`  // bytes available to unprivileged users
	Error string `json:"error,omitempty"`
}

// GPU is one graphics processor.
type GPU struct {
	Name     string `json:"name"`
	MemoryMB int64  `json:"memory_mb,omitempty"`
	UsedMB   int64  `json:"used_mb,omitempty"`
	Driver   string `json:"driver,omitempty"`
}

// Service is one service named in the policy.
type Service struct {
	Name   string `json:"name"`
	Active string `json:"active"` // "active", "inactive", "failed", "running", "not_found", ...
	Sub    string `json:"sub,omitempty"`
	Since  int64  `json:"since,omitempty"` // Unix seconds, when known
}
