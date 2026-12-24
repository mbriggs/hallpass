package system

import "errors"

// InstallApp does nothing: the app is only for macOS.
func InstallApp(uint32) error { return nil }

// OpenApp reports that there is no app here.
func OpenApp() error { return errors.New("the app is only for macOS") }
