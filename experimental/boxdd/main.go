package boxdd

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/spf13/cobra"
)

var mainCommand = &cobra.Command{
	Use:     serviceName,
	Version: C.Version,
}

var commandVersion = &cobra.Command{
	Use:   "version",
	Short: "Print the daemon version",
	Args:  cobra.NoArgs,
	Run: func(command *cobra.Command, args []string) {
		fmt.Println(serviceName, "version", C.Version)
		fmt.Println("core api version", daemon.APIVersion)
	},
}

func init() {
	mainCommand.AddCommand(commandVersion)
}

// Main runs the daemon's command line with what a program adds to it (niko: services.go, names.go); cmd/boxdd gives
// nothing and is upstream's boxdd.
func Main(options Options) {
	addedServices = options.Services
	logFilter = options.LogFilter
	namesError := applyNames(options.Names)
	var stderr io.Writer = os.Stderr
	if logFilter != nil {
		stderr = filteringWriter{os.Stderr}
	}
	logFactory := log.NewDefaultFactory(context.Background(), log.Formatter{
		BaseTime:      time.Now(),
		DisableColors: true,
	}, stderr, "", nil, false)
	common.Must(logFactory.Start())
	log.SetStdLogger(logFactory.Logger())
	if namesError != nil {
		log.Fatal(E.Cause(namesError, "daemon names"))
	}
	err := mainCommand.Execute()
	if err != nil {
		log.Fatal(err)
	}
}
