package platform

import "errors"

// ErrLocked reports that another owner holds a lock, as opposed to a lock
// file that could not be created.
var ErrLocked = errors.New("locked by another process")
