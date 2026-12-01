package boxdd

// niko: what the daemon is called on the system, a program's own (Options.Names), so that its daemon and upstream's
// live side by side on one machine. cmd/boxdd names nothing and keeps upstream's names.

import (
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

// Names are the daemon's names on the system. An empty field keeps upstream's.
type Names struct {
	// Service names the Windows service and its event log source, the systemd unit (<Service>.service) and the
	// command; on Linux and macOS the socket in the working directory is <Service>.sock unless Socket says otherwise.
	Service string
	// DisplayName and Description are the Windows service's.
	DisplayName string
	Description string
	// WorkingDirectory is the service's by default: service install on Windows, set-insecure-mode.
	WorkingDirectory string
	// Socket is where the daemon listens on Linux and macOS when run has no --socket (an absolute path). Its
	// directory is made if missing (0755); a daemon as root takes it only as one only root writes in, as it takes its
	// working directory. Empty is <working directory>/<Service>.sock.
	Socket string
	// Pipe is the daemon's named pipe on Windows, under \\.\pipe\ProtectedPrefix\Administrators\: a process without
	// an administrator's rights cannot take the name before the daemon does.
	Pipe string
	// WorkerPipePrefix begins the worker's private pipes on Windows.
	WorkerPipePrefix string
	// ApplicationExecutable and DaemonExecutable are the installed layout on Windows:
	// <installation>\<ApplicationExecutable> and <installation>\resources\daemon\<DaemonExecutable>.
	ApplicationExecutable string
	DaemonExecutable      string
	// PolicyKitPrefix begins the polkit actions on Linux: <prefix>.take-over-service, <prefix>.set-insecure-mode.
	PolicyKitPrefix string
	// UpdateProduct is the product name an update's installer must carry on Windows.
	UpdateProduct string
}

const protectedPipePrefix = `\\.\pipe\ProtectedPrefix\Administrators\`

// upstreamNames are sing-box for desktop's.
var upstreamNames = Names{
	Service:               "sing-box-daemon",
	DisplayName:           "sing-box Service",
	Description:           "Privileged service for sing-box",
	WorkingDirectory:      upstreamWorkingDirectory,
	Pipe:                  protectedPipePrefix + "sing-box",
	WorkerPipePrefix:      `\\.\pipe\sing-box-worker.`,
	ApplicationExecutable: "sing-box.exe",
	DaemonExecutable:      "sing-box-daemon.exe",
	PolicyKitPrefix:       "io.nekohasekai.sfl",
	UpdateProduct:         "sing-box",
}

// The names in use: upstream's until Main applies a program's.
var (
	serviceName                    = upstreamNames.Service
	serviceDisplayName             = upstreamNames.DisplayName
	serviceDescriptionText         = upstreamNames.Description
	defaultServiceWorkingDirectory = upstreamNames.WorkingDirectory
	defaultSocketPath              = upstreamNames.Socket
	daemonPipePath                 = upstreamNames.Pipe
	workerPipePrefix               = upstreamNames.WorkerPipePrefix
	applicationExecutableName      = upstreamNames.ApplicationExecutable
	daemonExecutableName           = upstreamNames.DaemonExecutable
	policyKitTakeOverAction        = upstreamNames.PolicyKitPrefix + ".take-over-service"
	policyKitSetInsecureModeAction = upstreamNames.PolicyKitPrefix + ".set-insecure-mode"
	updateProductName              = upstreamNames.UpdateProduct
	serviceUnitName                = upstreamNames.Service + ".service"
)

// withDefaults fills what n leaves empty with upstream's and checks what it gives.
func (n Names) withDefaults() (Names, error) {
	fill := func(field *string, value string) {
		if *field == "" {
			*field = value
		}
	}
	fill(&n.Service, upstreamNames.Service)
	fill(&n.DisplayName, upstreamNames.DisplayName)
	fill(&n.Description, upstreamNames.Description)
	fill(&n.WorkingDirectory, upstreamNames.WorkingDirectory)
	fill(&n.Pipe, upstreamNames.Pipe)
	fill(&n.WorkerPipePrefix, upstreamNames.WorkerPipePrefix)
	fill(&n.ApplicationExecutable, upstreamNames.ApplicationExecutable)
	fill(&n.DaemonExecutable, upstreamNames.DaemonExecutable)
	fill(&n.PolicyKitPrefix, upstreamNames.PolicyKitPrefix)
	fill(&n.UpdateProduct, upstreamNames.UpdateProduct)
	for _, name := range []string{n.Service, n.ApplicationExecutable, n.DaemonExecutable} {
		if strings.ContainsAny(name, `/\:*?"<>| `) {
			return Names{}, E.New("invalid name: ", name)
		}
	}
	if strings.EqualFold(n.ApplicationExecutable, n.DaemonExecutable) {
		return Names{}, E.New("the application and the daemon are the same file: ", n.DaemonExecutable)
	}
	// the pipe's protection is the daemon's: the name a program gives stays under the protected prefix
	pipeName := n.Pipe[min(len(n.Pipe), len(protectedPipePrefix)):]
	if !strings.HasPrefix(strings.ToLower(n.Pipe), strings.ToLower(protectedPipePrefix)) || !isPlainPipeName(pipeName) {
		return Names{}, E.New("the daemon's pipe must be ", protectedPipePrefix, "<name>: ", n.Pipe)
	}
	if !strings.HasPrefix(strings.ToLower(n.WorkerPipePrefix), `\\.\pipe\`) ||
		strings.HasPrefix(strings.ToLower(n.WorkerPipePrefix), strings.ToLower(protectedPipePrefix)) {
		return Names{}, E.New("invalid worker pipe prefix: ", n.WorkerPipePrefix)
	}
	if n.Socket != "" && !isAbsoluteSocketPath(n.Socket) {
		return Names{}, E.New("the daemon's socket must be an absolute path: ", n.Socket)
	}
	return n, nil
}

// isPlainPipeName: letters, digits, '.', '_' and '-', not beginning or ending with a dot. Win32 makes `..` of a
// \\.\ path the parent and drops a trailing dot or space, so such a name would leave the protected prefix.
func isPlainPipeName(name string) bool {
	if name == "" || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// isAbsoluteSocketPath: a socket of Linux and macOS, whatever the system the daemon is built for checks it on.
func isAbsoluteSocketPath(path string) bool {
	return strings.HasPrefix(path, "/") && !strings.Contains(path, "/../") && !strings.HasSuffix(path, "/..") &&
		!strings.HasSuffix(path, "/")
}

// applyNames puts n in use. Main calls it before the command line is parsed.
func applyNames(n Names) error {
	n, err := n.withDefaults()
	if err != nil {
		return err
	}
	serviceName = n.Service
	serviceDisplayName = n.DisplayName
	serviceDescriptionText = n.Description
	defaultServiceWorkingDirectory = n.WorkingDirectory
	defaultSocketPath = n.Socket
	daemonPipePath = n.Pipe
	workerPipePrefix = n.WorkerPipePrefix
	applicationExecutableName = n.ApplicationExecutable
	daemonExecutableName = n.DaemonExecutable
	policyKitTakeOverAction = n.PolicyKitPrefix + ".take-over-service"
	policyKitSetInsecureModeAction = n.PolicyKitPrefix + ".set-insecure-mode"
	updateProductName = n.UpdateProduct
	serviceUnitName = n.Service + ".service"
	mainCommand.Use = serviceName
	// the service's working directory is the flag's default: the value, and the help's
	commandServiceFlagWorkingDirectory = defaultServiceWorkingDirectory
	if flag := commandService.PersistentFlags().Lookup("working-directory"); flag != nil {
		flag.DefValue = defaultServiceWorkingDirectory
	}
	return nil
}
