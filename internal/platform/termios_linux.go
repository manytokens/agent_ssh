package platform

import "golang.org/x/sys/unix"

// setTermios also discards the input that nobody has read.
const getTermios, setTermios = unix.TCGETS, unix.TCSETSF
