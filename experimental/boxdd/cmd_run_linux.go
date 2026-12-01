package boxdd

import (
	"os"

	E "github.com/sagernet/sing/common/exceptions"
)

func runService() (bool, error) {
	if os.Getenv("INVOCATION_ID") != "" && listenAddress != "" {
		return true, E.New("--listen is not allowed in service mode")
	}
	return false, nil
}

// niko: the effective user id, a test's own
var processEffectiveUserID = os.Geteuid

func preparePlatformWorkingDirectory() error {
	err := os.MkdirAll(workingDirectory, 0o700)
	if err != nil {
		return err
	}
	// niko: the daemon as root writes each user's files, an added service's among them, into the working directory
	// (Host.UserDirectory). MkdirAll leaves a directory that was there as it was: one another user may write in, or a
	// path through a link, would let that user put a link where root then writes. Refused, as set-insecure-mode
	// refuses it; development mode's daemon runs as the user who started it
	if listenAddress == "" && processEffectiveUserID() == 0 {
		err = validateProtectedLinuxDirectory(workingDirectory)
		if err != nil {
			return E.Cause(err, "working directory")
		}
	}
	return nil
}
