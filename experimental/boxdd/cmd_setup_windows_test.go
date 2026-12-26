//go:build windows

package boxdd

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func refusedWith(t *testing.T, err error) int {
	t.Helper()
	var refused *folderError
	require.True(t, errors.As(err, &refused), "%v", err)
	return refused.code
}

func TestNekoInstallationFolder(t *testing.T) {
	require.Equal(t, folderNotLocal, refusedWith(t, prepareInstallationFolder(`\\server\share\Niko`, true)))
	require.Equal(t, folderNotLocal, refusedWith(t, prepareInstallationFolder(`Niko`, true)))
	require.Equal(t, folderNotEmpty, refusedWith(t, prepareInstallationFolder(`C:\`, true)))
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an administrator")
	}
	// a user's own folder: its parents are the user's to rename
	mine := filepath.Join(t.TempDir(), "deep", "Niko")
	require.Equal(t, folderReplaceable, refusedWith(t, prepareInstallationFolder(mine, false)))
	require.NoDirExists(t, filepath.Dir(mine))

	base := filepath.Join(os.Getenv("ProgramFiles"), "niko-test-folder")
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	folder := filepath.Join(base, "deep", "Niko")
	require.NoError(t, prepareInstallationFolder(folder, true))
	require.NoDirExists(t, base)
	require.NoError(t, prepareInstallationFolder(folder, false))
	require.NoError(t, validateNobodyWrites(folder))
	// the parents made on the way are the group's, with the access they inherit
	descriptor, err := windows.GetNamedSecurityInfo(filepath.Dir(folder), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	owner, _, err := descriptor.Owner()
	require.NoError(t, err)
	require.True(t, owner.IsWellKnown(windows.WinBuiltinAdministratorsSid), "%s", owner)
	accessList, _, err := descriptor.DACL()
	require.NoError(t, err)
	require.NotNil(t, accessList)
	require.NotZero(t, accessList.AceCount)
	// there already: empty, then an installation, then another program's
	require.NoError(t, prepareInstallationFolder(folder, false))
	require.NoError(t, os.WriteFile(filepath.Join(folder, "theirs.txt"), nil, 0o600))
	require.Equal(t, folderNotEmpty, refusedWith(t, prepareInstallationFolder(folder, false)))
	require.NoError(t, os.WriteFile(filepath.Join(folder, applicationExecutableName), nil, 0o600))
	require.NoError(t, prepareInstallationFolder(folder, false))
	// one that users may write in
	icacls := func(arguments ...string) {
		output, err := exec.Command("icacls", arguments...).CombinedOutput()
		require.NoError(t, err, string(output))
	}
	icacls(folder, "/grant", "*S-1-5-32-545:(OI)(CI)W")
	require.Equal(t, folderReplaceable, refusedWith(t, prepareInstallationFolder(folder, false)))
	require.NoError(t, validateTreeHasNoReparsePoints(folder))
	// this administrator's own, as every folder made where UAC is off: taken, and closed
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	own := func() {
		icacls(folder, "/remove:g", "*S-1-5-32-545")
		icacls(folder, "/grant", "*"+user.User.Sid.String()+":(OI)(CI)F")
		icacls(folder, "/setowner", "*"+user.User.Sid.String())
		require.Error(t, validateInstallationAncestor(folder, false))
	}
	control := false
	defer func(before func() bool) { userAccountControlOff = before }(userAccountControlOff)
	userAccountControlOff = func() bool { return !control }
	own()
	// with UAC on their ordinary programs could have opened it
	control = true
	require.Equal(t, folderReplaceable, refusedWith(t, prepareInstallationFolder(folder, false)))
	control = false
	require.NoError(t, prepareInstallationFolder(folder, true))
	require.Error(t, validateNobodyWrites(folder))
	require.NoError(t, prepareInstallationFolder(folder, false))
	require.NoError(t, validateNobodyWrites(folder))
	require.NoError(t, validateInstallationAncestor(folder, false))
	// users may write in it as well, or could make one beside it: refused
	own()
	icacls(folder, "/grant", "*S-1-5-32-545:(OI)(CI)W")
	require.Equal(t, folderReplaceable, refusedWith(t, prepareInstallationFolder(folder, false)))
	own()
	icacls(filepath.Dir(folder), "/grant", "*S-1-5-32-545:(AD)")
	require.Equal(t, folderReplaceable, refusedWith(t, prepareInstallationFolder(folder, false)))
}

func TestNekoEndPrograms(t *testing.T) {
	directory := t.TempDir()
	content, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "ping.exe"))
	require.NoError(t, err)
	program := filepath.Join(directory, "p.exe")
	require.NoError(t, os.WriteFile(program, content, 0o700))
	command := exec.Command(program, "-n", "60", "127.0.0.1")
	require.NoError(t, command.Start())
	names, err := holdersOf(directory)
	require.NoError(t, err)
	require.NotEmpty(t, names)
	programs, err := programsOf(directory)
	require.NoError(t, err)
	require.Len(t, programs, 1)
	require.NoError(t, endProgram(programs[0]))
	windows.CloseHandle(programs[0].handle)
	require.Error(t, command.Wait())
	programs, err = programsOf(directory + "x")
	require.NoError(t, err)
	require.Empty(t, programs)
}
