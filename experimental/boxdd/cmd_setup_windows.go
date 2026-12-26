//go:build windows

package boxdd

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/spf13/cobra"
	"github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

// What the installer asks of the daemon it brings, before that is installed (neko). The checks are service install's
// own, so a folder the user chose is refused before anything is written, and not once everything is.

// why a folder is no place for an installation: prepare-folder's exit codes, which the installer has words for
const (
	folderReplaceable = 11
	folderNotLocal    = 12
	folderNotEmpty    = 13
)

type folderError struct {
	code int
	error
}

const (
	installationDirectorySecurity = "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;AU)"
	installationFileSecurity      = "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;AU)"
)

var commandServiceFlagCheck bool

var commandServicePrepareFolder = &cobra.Command{
	Use:    "prepare-folder <folder>",
	Short:  "Make the folder of an installation, or refuse one that ordinary users could change",
	Args:   cobra.ExactArgs(1),
	Hidden: true,
	Run: func(command *cobra.Command, args []string) {
		err := prepareInstallationFolder(args[0], commandServiceFlagCheck)
		if err == nil {
			return
		}
		log.Error(E.Cause(err, "prepare folder"))
		var refused *folderError
		if errors.As(err, &refused) {
			os.Exit(refused.code)
		}
		os.Exit(1)
	},
}

var commandServiceRelease = &cobra.Command{
	Use:    "release <folder>",
	Short:  "Stop the service until the next service install, and end every program that runs from the folder",
	Args:   cobra.ExactArgs(1),
	Hidden: true,
	Run: func(command *cobra.Command, args []string) {
		err := E.Errors(releaseService(), endProgramsOf(args[0]))
		if err != nil {
			log.Fatal(E.Cause(err, "release"))
		}
	},
}

var commandServiceHolders = &cobra.Command{
	Use:    "holders <folder> <file>",
	Short:  "Write the names of the programs that hold the folder's files open, in UTF-16",
	Args:   cobra.ExactArgs(2),
	Hidden: true,
	Run: func(command *cobra.Command, args []string) {
		names, err := holdersOf(args[0])
		if err != nil {
			log.Fatal(E.Cause(err, "holders"))
		}
		content := []byte{0xff, 0xfe}
		for _, unit := range utf16.Encode([]rune(strings.Join(names, ", "))) {
			content = append(content, byte(unit), byte(unit>>8))
		}
		err = os.WriteFile(args[1], content, 0o600)
		if err != nil {
			log.Fatal(E.Cause(err, "holders"))
		}
	},
}

var commandServiceOpenWindow = &cobra.Command{
	Use:    "open-window <folder>",
	Short:  "Open the installed window as the user of this session, once SYSTEM's installer closed it",
	Args:   cobra.ExactArgs(1),
	Hidden: true,
	Run: func(command *cobra.Command, args []string) {
		err := openWindowAsUser(args[0])
		if err != nil {
			log.Fatal(E.Cause(err, "open window"))
		}
	},
}

func addSetupCommands() {
	commandServicePrepareFolder.Flags().BoolVar(&commandServiceFlagCheck, "check", false, "leave nothing made")
	commandService.AddCommand(commandServicePrepareFolder, commandServiceRelease, commandServiceHolders, commandServiceOpenWindow)
}

// prepareInstallationFolder makes path with the access an installation has (secureWindowsInstallation), so that there is
// no moment at which another user could put a file in it: what a folder on a second drive inherits lets every user write.
// One that is there is taken when it is an installation, or empty, and nobody but administrators can write in it.
func prepareInstallationFolder(path string, check bool) (err error) {
	path = filepath.Clean(path)
	if !onDrive(path) {
		return &folderError{folderNotLocal, E.New("not a folder on a drive of this computer: ", path)}
	}
	var made []string
	defer func() {
		if err == nil && !check {
			return
		}
		for _, directory := range slices.Backward(made) {
			_ = os.Remove(directory)
		}
	}()
	parent := filepath.Dir(path)
	if parent == path {
		return &folderError{folderNotEmpty, E.New("the root of a drive")}
	}
	var missing []string
	for current := parent; ; current = filepath.Dir(current) {
		_, statErr := os.Lstat(current)
		if statErr == nil {
			break
		}
		if !os.IsNotExist(statErr) || filepath.Dir(current) == current {
			return &folderError{folderNotLocal, statErr}
		}
		missing = append(missing, current)
	}
	existing := parent
	if len(missing) > 0 {
		existing = filepath.Dir(missing[len(missing)-1])
	}
	volumeRoot, err := validateFixedNTFSVolume(existing)
	if err != nil {
		return &folderError{folderNotLocal, err}
	}
	// the parents that are there first: nothing is made under one that is no place for it
	err = validateInstallationAncestors(existing, volumeRoot, false)
	if err != nil {
		return &folderError{folderReplaceable, err}
	}
	// administrators' as a group: an update is SYSTEM's to install, which knows no one administrator
	parents, err := windows.SecurityDescriptorFromString("O:BAG:BA")
	if err != nil {
		return err
	}
	for _, directory := range slices.Backward(missing) {
		err = createDirectory(directory, parents)
		if err != nil {
			return E.Cause(err, "create ", directory)
		}
		made = append(made, directory)
	}
	// with the access they inherited
	err = validateInstallationAncestors(parent, volumeRoot, false)
	if err != nil {
		return &folderError{folderReplaceable, err}
	}
	descriptor, err := windows.SecurityDescriptorFromString(installationDirectorySecurity)
	if err != nil {
		return err
	}
	// the owner is SYSTEM from the start: one who owns a folder may change its access
	err = createDirectory(path, descriptor)
	if err == nil {
		made = append(made, path)
		return nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return E.Cause(err, "create ", path)
	}
	err = validateInstallationFolder(path)
	if err != nil {
		return &folderError{folderReplaceable, err}
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return protectInstallationFolder(path, check)
	}
	for _, own := range []string{applicationExecutableName, filepath.Join("resources", "daemon", daemonExecutableName), ".previous", ".moving", ".unfinished"} {
		_, statErr := os.Lstat(filepath.Join(path, own))
		if statErr == nil {
			return protectInstallationFolder(path, check)
		}
	}
	return &folderError{folderNotEmpty, E.New("another program's files are in ", path)}
}

// createDirectory makes a folder with the owner of descriptor, and with its access list, or the inherited one for none.
func createDirectory(path string, descriptor *windows.SECURITY_DESCRIPTOR) error {
	pathPointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return winio.RunWithPrivilege(winio.SeRestorePrivilege, func() error {
		return windows.CreateDirectory(pathPointer, &windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: descriptor,
		})
	})
}

// validateInstallationFolder refuses a folder that is there and that an ordinary user made or can write in: a library may
// lie there, or a handle to a file be open, which keeps its rights whatever access the folder gets. Where UAC is off, what
// an administrator makes is their own and not the group's, and no program of theirs is an ordinary one: only there such
// a folder is taken, where none but administrators could make one (Program Files), when it is this administrator's, who
// installs now, and nobody else's to write in.
func validateInstallationFolder(path string) error {
	err := validateInstallationAncestor(path, false)
	if err == nil {
		return validateNobodyWrites(path)
	}
	token := windows.GetCurrentProcessToken()
	user, userErr := token.GetTokenUser()
	if userErr != nil || !token.IsElevated() || !userAccountControlOff() || validateNobodyWrites(filepath.Dir(path)) != nil {
		return err
	}
	descriptor, descriptorErr := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if descriptorErr != nil {
		return err
	}
	owner, _, ownerErr := descriptor.Owner()
	if ownerErr != nil || owner == nil || !owner.Equals(user.User.Sid) {
		return err
	}
	return validateWriters(path, user.User.Sid)
}

// userAccountControlOff: the token does not say it, one of a service's or a remote sign-in's has no plain twin either. A
// variable for the test.
var userAccountControlOff = func() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	enabled, _, err := key.GetIntegerValue("EnableLUA")
	return err == nil && enabled == 0
}

// protectInstallationFolder gives a folder that was taken the access of one made here, where it has another.
func protectInstallationFolder(path string, check bool) error {
	if validateInstallationAncestor(path, false) == nil && validateNobodyWrites(path) == nil {
		return nil
	}
	err := validateTreeHasNoReparsePoints(path)
	if err != nil {
		return &folderError{folderReplaceable, err}
	}
	if check {
		return nil
	}
	return applyProtectedTree(path, installationDirectorySecurity, installationFileSecurity)
}

// validateNobodyWrites: an ancestor may let users add files beside the installation, the installation's own folder not.
func validateNobodyWrites(path string) error {
	return validateWriters(path, nil)
}

// validateWriters refuses a folder that anyone but administrators and administrator (nil: nobody more) can change.
func validateWriters(path string, administrator *windows.SID) error {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	accessList, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	if accessList == nil {
		return E.New("no access control list: ", path)
	}
	for index := uint32(0); index < uint32(accessList.AceCount); index++ {
		var entry *windows.ACCESS_ALLOWED_ACE
		err = windows.GetAce(accessList, index, &entry)
		if err != nil {
			return err
		}
		if entry.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			uint32(entry.Mask)&(windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA|windows.GENERIC_WRITE|windows.GENERIC_ALL|
				windows.DELETE|windows.WRITE_DAC|windows.WRITE_OWNER|fileDeleteChildAccess) == 0 {
			continue
		}
		principal := (*windows.SID)(unsafe.Pointer(&entry.SidStart))
		if administrator != nil && principal.Equals(administrator) {
			continue
		}
		// CREATOR OWNER: whoever could make a file here
		if !trustedAdministrativeUser(principal) && !principal.IsWellKnown(windows.WinCreatorOwnerSid) {
			return E.New("an unprivileged principal can write in ", path)
		}
	}
	return nil
}

// releaseService stops the service and keeps Windows from starting it again meanwhile: a daemon that ends without a word
// in its stop has failed for Windows, which starts it five seconds later, in the middle of an update. `service install`
// sets the recovery again.
func releaseService() error {
	manager, err := mgr.Connect()
	if err != nil {
		return E.Cause(err, "connect to service manager")
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(serviceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return E.Cause(err, "open service")
	}
	defer service.Close()
	err = service.ResetRecoveryActions()
	if err != nil {
		log.Warn("reset recovery actions: ", err)
	}
	return stopServiceAndWait(service)
}

// programsEndWithin is how long the daemons of windows that were ended may take to put back what they changed (the
// system proxy): each ends by itself once its window is gone.
const programsEndWithin = 6 * time.Second

// openWindowAsUser: the installer that InstallUpdate starts is SYSTEM's in the user's session, and what it starts would be
// too. The token is the one the user is signed in with, for an administrator without the raised rights.
func openWindowAsUser(directory string) error {
	var sessionID uint32
	err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sessionID)
	if err != nil {
		return err
	}
	window := filepath.Join(filepath.Clean(directory), applicationExecutableName)
	application, err := windows.UTF16PtrFromString(window)
	if err != nil {
		return err
	}
	commandLine, err := windows.UTF16FromString(windows.ComposeCommandLine([]string{window}))
	if err != nil {
		return err
	}
	desktop, err := windows.UTF16PtrFromString(updateInstallerDesktop)
	if err != nil {
		return err
	}
	return winio.RunWithPrivileges([]string{seTcbPrivilege, seAssignPrimaryToken, seIncreaseQuota}, func() error {
		var user windows.Token
		err := windows.WTSQueryUserToken(sessionID, &user)
		if err != nil {
			return E.Cause(err, "query session user token")
		}
		defer user.Close()
		var environment *uint16
		err = windows.CreateEnvironmentBlock(&environment, user, false)
		if err != nil {
			return E.Cause(err, "create environment")
		}
		defer windows.DestroyEnvironmentBlock(environment)
		startup := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desktop}
		var process windows.ProcessInformation
		err = windows.CreateProcessAsUser(user, application, &commandLine[0], nil, nil, false,
			windows.CREATE_NEW_PROCESS_GROUP|windows.CREATE_UNICODE_ENVIRONMENT, environment, nil, &startup, &process)
		if err != nil {
			return err
		}
		windows.CloseHandle(process.Thread)
		windows.CloseHandle(process.Process)
		return nil
	})
}

type runningProgram struct {
	id     uint32
	path   string
	handle windows.Handle
}

// endProgramsOf ends what runs from directory, in every user's session: the windows first, the daemons they started
// after them.
func endProgramsOf(directory string) error {
	return winio.RunWithPrivilege("SeDebugPrivilege", func() error {
		programs, err := programsOf(directory)
		if err != nil {
			return err
		}
		defer func() {
			for _, program := range programs {
				windows.CloseHandle(program.handle)
			}
		}()
		var daemons []runningProgram
		for _, program := range programs {
			if strings.EqualFold(filepath.Base(program.path), daemonExecutableName) {
				daemons = append(daemons, program)
			} else {
				err = E.Errors(err, endProgram(program))
			}
		}
		deadline := time.Now().Add(programsEndWithin)
		for _, daemon := range daemons {
			event, _ := windows.WaitForSingleObject(daemon.handle, uint32(max(time.Until(deadline), 0).Milliseconds()))
			if event != windows.WAIT_OBJECT_0 {
				err = E.Errors(err, endProgram(daemon))
			}
		}
		return err
	})
}

func endProgram(program runningProgram) error {
	err := windows.TerminateProcess(program.handle, 1)
	event, _ := windows.WaitForSingleObject(program.handle, 5000)
	if event == windows.WAIT_OBJECT_0 {
		return nil
	}
	return E.Cause(E.Errors(err, E.New("still runs")), program.path, " (", program.id, ")")
}

func programsOf(directory string) ([]runningProgram, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, E.Cause(err, "list processes")
	}
	defer windows.CloseHandle(snapshot)
	prefix := strings.ToLower(filepath.Clean(directory)) + `\`
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	var programs []runningProgram
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if entry.ProcessID == 0 || entry.ProcessID == windows.GetCurrentProcessId() {
			continue
		}
		handle, openErr := windows.OpenProcess(
			windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, entry.ProcessID)
		if openErr != nil {
			continue // Windows' own protected ones
		}
		name := make([]uint16, windows.MAX_LONG_PATH)
		size := uint32(len(name))
		openErr = windows.QueryFullProcessImageName(handle, 0, &name[0], &size)
		path := windows.UTF16ToString(name[:size])
		if openErr != nil || !strings.HasPrefix(strings.ToLower(path), prefix) {
			windows.CloseHandle(handle)
			continue
		}
		programs = append(programs, runningProgram{entry.ProcessID, path, handle})
	}
	return programs, nil
}

var (
	restartManager          = windows.NewLazySystemDLL("rstrtmgr.dll")
	procRmStartSession      = restartManager.NewProc("RmStartSession")
	procRmRegisterResources = restartManager.NewProc("RmRegisterResources")
	procRmGetList           = restartManager.NewProc("RmGetList")
	procRmEndSession        = restartManager.NewProc("RmEndSession")
)

// restartProcessInfo is RM_PROCESS_INFO.
type restartProcessInfo struct {
	processID        uint32
	started          windows.Filetime
	applicationName  [256]uint16
	serviceShortName [64]uint16
	applicationType  uint32
	status           uint32
	sessionID        uint32
	restartable      int32
}

// holdersOf names the programs that hold a file under directory open, as the Restart Manager knows them.
func holdersOf(directory string) ([]string, error) {
	var files []*uint16
	err := filepath.WalkDir(directory, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return nil
		}
		pointer, err := windows.UTF16PtrFromString(path)
		if err == nil {
			files = append(files, pointer)
		}
		return nil
	})
	if err != nil || len(files) == 0 {
		return nil, err
	}
	var session uint32
	key := make([]uint16, 33)
	code, _, _ := procRmStartSession.Call(uintptr(unsafe.Pointer(&session)), 0, uintptr(unsafe.Pointer(&key[0])))
	if code != 0 {
		return nil, E.Cause(windows.Errno(code), "start session")
	}
	defer procRmEndSession.Call(uintptr(session))
	code, _, _ = procRmRegisterResources.Call(uintptr(session), uintptr(len(files)), uintptr(unsafe.Pointer(&files[0])), 0, 0, 0, 0)
	if code != 0 {
		return nil, E.Cause(windows.Errno(code), "register files")
	}
	processes := make([]restartProcessInfo, 64)
	count, needed, reasons := uint32(len(processes)), uint32(0), uint32(0)
	code, _, _ = procRmGetList.Call(uintptr(session), uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&count)),
		uintptr(unsafe.Pointer(&processes[0])), uintptr(unsafe.Pointer(&reasons)))
	if code != 0 {
		return nil, E.Cause(windows.Errno(code), "list programs")
	}
	var names []string
	for _, process := range processes[:min(count, uint32(len(processes)))] {
		if process.processID == windows.GetCurrentProcessId() {
			continue
		}
		name := windows.UTF16ToString(process.applicationName[:])
		if name == "" {
			name = "PID " + strconv.Itoa(int(process.processID))
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names, nil
}
