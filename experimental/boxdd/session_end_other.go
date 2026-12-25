//go:build !windows

package boxdd

// watchSessionEnd: elsewhere the end of a session is a signal (private.go).
func watchSessionEnd() (ended <-chan struct{}, closed func(), err error) {
	return nil, func() {}, nil
}
