package boxdd

import (
	"runtime"
	"sync"
	"time"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

// niko: the end of the user's session (sign out, restart, shutdown), for the private daemon (private.go). Windows ends a
// process of the session without a word unless it has a window: the core's system proxy then stayed on, at a port nobody
// listens on, and after the restart no browser reached anything until Niko was opened. A hidden top-level window is told
// (a message-only one is not), and Windows waits for its answer: until the daemon has closed, five seconds by default.

const (
	wmEndSession          = 0x0016
	sessionEndCloseLimit  = 4 * time.Second
	sessionEndWindowClass = "NikoSessionEnd"
)

var (
	user32               = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
)

type windowClassEx struct {
	size       uint32
	style      uint32
	windowProc uintptr
	classExtra int32
	extra      int32
	instance   windows.Handle
	icon       windows.Handle
	cursor     windows.Handle
	background windows.Handle
	menuName   *uint16
	className  *uint16
	iconSmall  windows.Handle
}

type windowMessage struct {
	window  windows.HWND
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	x, y    int32
	private uint32
}

// watchSessionEnd: ended closes when the session ends; the system is then held until closed is called, or
// sessionEndCloseLimit. One for the process.
func watchSessionEnd() (ended <-chan struct{}, closed func(), err error) {
	endedChannel, closedChannel := make(chan struct{}), make(chan struct{})
	var endedOnce, closedOnce sync.Once
	procedure := windows.NewCallback(func(window windows.HWND, message uint32, wParam uintptr, lParam uintptr) uintptr {
		if message == wmEndSession && wParam != 0 {
			endedOnce.Do(func() { close(endedChannel) })
			select {
			case <-closedChannel:
			case <-time.After(sessionEndCloseLimit):
			}
			return 0
		}
		result, _, _ := procDefWindowProcW.Call(uintptr(window), uintptr(message), wParam, lParam)
		return result
	})
	created := make(chan error, 1)
	go func() {
		// a window's messages come to the thread that made it
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		created <- createHiddenWindow(sessionEndWindowClass, procedure)
		var message windowMessage
		for {
			result, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
			if int32(result) <= 0 {
				return
			}
			_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&message)))
		}
	}()
	err = <-created
	if err != nil {
		return nil, func() {}, err
	}
	return endedChannel, func() { closedOnce.Do(func() { close(closedChannel) }) }, nil
}

func createHiddenWindow(name string, procedure uintptr) error {
	className, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var instance windows.Handle
	err = windows.GetModuleHandleEx(0, nil, &instance)
	if err != nil {
		return E.Cause(err, "get the module")
	}
	class := windowClassEx{windowProc: procedure, instance: instance, className: className}
	class.size = uint32(unsafe.Sizeof(class))
	result, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&class)))
	if result == 0 {
		return E.Cause(err, "register the window's class")
	}
	result, _, err = procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(className)), 0, 0, 0, 0, 0, 0, 0, 0, uintptr(instance), 0)
	if result == 0 {
		return E.Cause(err, "create the window")
	}
	return nil
}
