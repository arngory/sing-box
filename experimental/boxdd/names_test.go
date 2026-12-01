package boxdd

import "testing"

func TestNamesDefaults(t *testing.T) {
	names, err := Names{}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if names != upstreamNames {
		t.Fatalf("the zero names are %+v, not upstream's", names)
	}
	names, err = Names{Service: "niko-daemon", Pipe: `\\.\pipe\ProtectedPrefix\Administrators\niko`}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	if names.Service != "niko-daemon" || names.DisplayName != upstreamNames.DisplayName {
		t.Fatalf("given and default names mixed wrong: %+v", names)
	}
}

func TestNamesRefused(t *testing.T) {
	for _, names := range []Names{
		{Pipe: `\\.\pipe\niko`},
		{Pipe: `\\.\pipe\ProtectedPrefix\Administrators\`},
		{Pipe: `\\.\pipe\ProtectedPrefix\Administrators\a\b`},
		{Pipe: `\\.\pipe\ProtectedPrefix\Users\niko`},
		{Pipe: `\\.\pipe\ProtectedPrefix\Administrators\..`},
		{Pipe: `\\.\pipe\ProtectedPrefix\Administrators\.`},
		{Pipe: `\\.\pipe\ProtectedPrefix\Administrators\niko.`},
		{Pipe: `\\.\pipe\ProtectedPrefix\Administrators\niko `},
		{Pipe: `\\.\pipe\ProtectedPrefix\Administrators\ni ko`},
		{WorkerPipePrefix: `\\.\pipe\ProtectedPrefix\Administrators\niko-worker.`},
		{WorkerPipePrefix: `C:\niko-worker.`},
		{Service: "niko daemon"},
		{Service: `..\niko`},
		{DaemonExecutable: `daemon\niko-daemon.exe`},
		{ApplicationExecutable: "niko.exe", DaemonExecutable: "NIKO.exe"},
		{Socket: "run/niko.sock"},
		{Socket: "/run/../tmp/niko.sock"},
		{Socket: "/run/niko/"},
	} {
		if _, err := names.withDefaults(); err == nil {
			t.Errorf("%+v taken", names)
		}
	}
}

func TestApplyNames(t *testing.T) {
	defer func() {
		if err := applyNames(Names{}); err != nil {
			t.Fatal(err)
		}
	}()
	err := applyNames(Names{
		Service:          "niko-daemon",
		WorkingDirectory: "/var/lib/niko",
		Socket:           "/run/niko/niko.sock",
		PolicyKitPrefix:  "io.niko.daemon",
	})
	if err != nil {
		t.Fatal(err)
	}
	if mainCommand.Use != "niko-daemon" || serviceUnitName != "niko-daemon.service" || defaultSocketPath != "/run/niko/niko.sock" {
		t.Fatalf("names not in use: %s %s %s", mainCommand.Use, serviceUnitName, defaultSocketPath)
	}
	if policyKitTakeOverAction != "io.niko.daemon.take-over-service" {
		t.Fatalf("polkit action %s", policyKitTakeOverAction)
	}
	flag := commandService.PersistentFlags().Lookup("working-directory")
	if commandServiceFlagWorkingDirectory != "/var/lib/niko" || flag.DefValue != "/var/lib/niko" {
		t.Fatalf("the service's working directory is %s (help: %s)", commandServiceFlagWorkingDirectory, flag.DefValue)
	}
}
