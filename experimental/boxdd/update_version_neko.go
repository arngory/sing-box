package boxdd

import (
	"os"
	"strings"

	"github.com/sagernet/sing-box/common/badversion"
	E "github.com/sagernet/sing/common/exceptions"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// refuseOthersCore: an update stops the service and closes every user's window, so it waits while the core of another
// user than the caller runs.
func (d *Daemon) refuseOthersCore(userID string) error {
	_, live, _ := d.startedService.CoreState()
	if !live {
		return nil
	}
	return refuseOthersCore(userID, loadOwner)
}

func refuseOthersCore(userID string, loadOwner func() (string, error)) error {
	owner, err := loadOwner()
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err != nil || owner != userID {
		return status.Error(codes.FailedPrecondition, "the service runs for another user")
	}
	return nil
}

// newerVersion: the installer's version is over the installed one. A build's number after a plus (Flutter's 1.2.3+4) says
// nothing of that. A version that does not read, either's, is an error: nothing is installed over what is not known.
func newerVersion(installer, installed string) (bool, error) {
	installer, _, _ = strings.Cut(strings.TrimSpace(installer), "+")
	installed, _, _ = strings.Cut(strings.TrimSpace(installed), "+")
	if !badversion.IsValid(installer) {
		return false, E.New("update installer has an invalid version")
	}
	if !badversion.IsValid(installed) {
		return false, E.New("the installed application has an invalid version")
	}
	return badversion.Parse(installer).GreaterThan(badversion.Parse(installed)), nil
}
