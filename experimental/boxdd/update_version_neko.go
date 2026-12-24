package boxdd

import (
	"strings"

	"github.com/sagernet/sing-box/common/badversion"
	E "github.com/sagernet/sing/common/exceptions"
)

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
