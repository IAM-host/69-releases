package ui

// Actions connects the native window to the authentication service. UI actions
// run on a worker goroutine. Status must return promptly and may be called while
// another action is running.
type Actions struct {
	Initialize  func() (string, error)
	Export      func(path string) (string, error)
	Start       func() (string, error)
	Stop        func() (string, error)
	OpenWebsite func() error
	Status      func() string
}
