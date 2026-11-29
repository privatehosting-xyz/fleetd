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
	Virt      VirtFacts `json:"virt"`
	CPU       CPUFacts  `json:"cpu"`
	Memory    MemFacts  `json:"memory"`
	UptimeS   int64     `json:"uptime_s"`
	Disks     []Disk    `json:"disks"`
	GPUs      []GPU     `json:"gpus"`
	Services  []Service `json:"services"`
	// ModelServer says whether a local Ollama model server answered on this machine's loopback
	// and which models it holds. Absent from an older daemon.
	ModelServer *ModelServer `json:"model_server,omitempty"`
	// Privileged is true when the daemon runs as root, which applying recipes needs: the systemd
	// service on Linux and the launchd job on macOS. A macOS daemon from before it ran as root
	// reports false.
	Privileged bool `json:"privileged,omitempty"`
	// Sandbox is the sandbox the daemon runs under. On Linux it is the systemd one: SandboxFull,
	// or SandboxMinimal when the installer fell back because the host could not set up
	// namespaces, reported only after checking, from /proc, that the restrictions are in force.
	// On macOS it is SandboxSeatbelt, reported only after checking that the daemon cannot list
	// the home folders and volumes. Empty otherwise.
	Sandbox string `json:"sandbox,omitempty"`
	// Class is the machine class this daemon stored when it enrolled. It is for display only:
	// Fleet keeps its own record of the class and may show where the two differ, but never takes
	// the class from here. Empty in the facts sent with an enrollment, before Fleet has given one.
	Class string `json:"class,omitempty"`
	// DevelopmentMode is true while root's development mode file is in place and passes its
	// checks: the daemon then takes recipes and model lists without a valid owner signature.
	// Absent (false) otherwise, and from an older daemon.
	DevelopmentMode bool `json:"development_mode,omitempty"`
	// MacMemory is the detailed memory reading of a Mac, in addition to Memory. Absent on Linux
	// and from an older daemon.
	MacMemory *MacMemory `json:"mac_memory,omitempty"`
	// AudioMitigation is the state of the macOS daemon's audio daemon mitigation (see
	// docs/audio.md). Absent on Linux and from an older daemon.
	AudioMitigation *AudioMitigation `json:"audio_mitigation,omitempty"`
	Errors          []string         `json:"errors,omitempty"`
}

// AudioMitigation is the state of the audio daemon mitigation. State and the reasons are fixed
// words, never error text.
type AudioMitigation struct {
	// Enabled is false while the switch file is there.
	Enabled bool `json:"enabled"`
	// Headless says whether no one is signed in at the screen; absent when it could not be read.
	Headless *bool `json:"headless,omitempty"`
	// State is "idle", "watching" or "stopped".
	State string `json:"state"`
	// Reason says why the mitigation is in State, when there is more to say.
	Reason string `json:"reason,omitempty"`
	// LastAction is the last "stop", "resume" or "forget", LastActionMS when it was taken (Unix
	// milliseconds) and LastReason why. Absent before the first.
	LastAction   string `json:"last_action,omitempty"`
	LastActionMS int64  `json:"last_action_ms,omitempty"`
	LastReason   string `json:"last_reason,omitempty"`
}

// Sandbox levels.
const (
	SandboxFull    = "full"
	SandboxMinimal = "minimal"
	// SandboxSeatbelt is the macOS sandbox profile (internal/seatbelt): far weaker than
	// SandboxFull. It keeps the daemon out of the home folders and volumes only.
	SandboxSeatbelt = "seatbelt"
)

// OSFacts names the operating system.
type OSFacts struct {
	Family  string `json:"family"`            // GOOS
	Name    string `json:"name"`              // "Arch Linux", "macOS"
	ID      string `json:"id,omitempty"`      // os-release ID: "arch", "debian", "ubuntu"; "macos"
	IDLike  string `json:"id_like,omitempty"` // os-release ID_LIKE, as written: "debian"
	Version string `json:"version,omitempty"`
	Kernel  string `json:"kernel"`
	Arch    string `json:"arch"` // GOARCH
	// Packages is the package manager found at its usual path: "apt", "pacman", "dnf", "yum",
	// "zypper", "apk", "brew" or "none". It is reported only; the daemon never runs it.
	Packages string `json:"packages"`
	// Init is the service manager: "systemd", "launchd" or "other".
	Init string `json:"init"`
}

// Virtualization kinds.
const (
	VirtNone    = "none"    // bare metal
	VirtVM      = "vm"      // a virtual machine
	VirtLXC     = "lxc"     // an LXC container
	VirtOther   = "other"   // another container: docker, podman, systemd-nspawn, ...
	VirtUnknown = "unknown" // could not tell
)

// VirtFacts says whether the machine is virtual.
type VirtFacts struct {
	Kind   string `json:"kind"`             // one of the Virt* kinds
	Detail string `json:"detail,omitempty"` // what was detected: "kvm", "lxc", "docker", "apple", ...
	// Unprivileged is true in a container whose root is not the host's root (a user namespace),
	// as in an unprivileged LXC container.
	Unprivileged bool `json:"unprivileged,omitempty"`
	// Source says how it was detected: "systemd", "detect-virt", "cpuinfo" or "sysctl".
	Source string `json:"source,omitempty"`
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

// MacMemory is what a Mac reports about its memory, in bytes unless a name says otherwise. A
// number that could not be read is absent (unknown), never 0. The total is in Facts.Memory.
type MacMemory struct {
	PageSize   *int64 `json:"page_size,omitempty"`
	Free       *int64 `json:"free,omitempty"`
	Active     *int64 `json:"active,omitempty"`
	Inactive   *int64 `json:"inactive,omitempty"`
	Wired      *int64 `json:"wired,omitempty"`
	Compressed *int64 `json:"compressed,omitempty"` // pages the compressor occupies
	Purgeable  *int64 `json:"purgeable,omitempty"`
	SwapUsed   *int64 `json:"swap_used,omitempty"`
	SwapTotal  *int64 `json:"swap_total,omitempty"`
	// Pressure is the kernel's memory-pressure level: one of the Pressure words.
	Pressure string `json:"pressure"`
	// GPUWiredLimitMB is the iogpu.wired_limit_mb setting. 0 is a real value: no limit set, the
	// system default applies.
	GPUWiredLimitMB *int64 `json:"gpu_wired_limit_mb,omitempty"`
	// UsableForModels is a conservative estimate of the memory a model could take now (see
	// docs/memory.md).
	UsableForModels *int64 `json:"usable_for_models,omitempty"`
}

// Memory pressure words.
const (
	PressureNormal   = "normal"
	PressureWarn     = "warn"
	PressureCritical = "critical"
	PressureUnknown  = "unknown"
)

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
	// UsableMB is how much memory the GPU may use for its work, which is what placement goes by.
	// For a GPU with its own memory it equals MemoryMB. On a Mac with Apple silicon, whose GPU
	// shares the machine's memory, it is the limit set in the iogpu.wired_limit_mb sysctl; it is
	// left out when that is not set, since the default macOS then applies cannot be read.
	UsableMB int64  `json:"usable_mb,omitempty"`
	Driver   string `json:"driver,omitempty"`
}

// Service is one service named in the policy.
type Service struct {
	Name   string `json:"name"`
	Active string `json:"active"` // "active", "inactive", "failed", "running", "not_found", ...
	Sub    string `json:"sub,omitempty"`
	Since  int64  `json:"since,omitempty"` // Unix seconds, when known
}

// Limits of ModelServer. The daemon drops what exceeds them and sets Truncated, so the facts stay
// inside MaxMessageBytes.
const (
	MaxModels         = 64
	MaxModelNameBytes = 128
	MaxModelTextBytes = 64 // digest, parameter size, quantization level, family
	MaxModelVersion   = 64
)

// Reasons a model server is not reported as up. Fixed words, never error text.
const (
	ModelServerDown     = "unreachable"
	ModelServerTimeout  = "timeout"
	ModelServerStatus   = "bad_status"
	ModelServerOversize = "oversize"
	ModelServerBad      = "bad_answer"
)

// ModelServer is the state of the local Ollama server, read with two GETs to 127.0.0.1:11434.
type ModelServer struct {
	Kind      string  `json:"kind"` // "ollama"
	Up        bool    `json:"up"`
	Reason    string  `json:"reason,omitempty"` // one of the ModelServer* words, when not up
	Version   string  `json:"version,omitempty"`
	Models    []Model `json:"models,omitempty"`
	Truncated bool    `json:"truncated,omitempty"` // models were dropped for the limits
	// CheckedMS is when the check finished, Unix milliseconds.
	CheckedMS int64 `json:"checked_ms"`
}

// Model is one model the server holds.
type Model struct {
	Name          string `json:"name"`
	Digest        string `json:"digest,omitempty"`
	Size          int64  `json:"size"` // bytes
	ParameterSize string `json:"parameter_size,omitempty"`
	Quantization  string `json:"quantization,omitempty"`
	Family        string `json:"family,omitempty"`
}
