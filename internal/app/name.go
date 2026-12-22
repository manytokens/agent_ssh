package app

import (
	"os"
	"regexp"
	"strings"
)

// A name must have a letter, as "@22222" means a port in the relay's helpers.
const maxName = 63

var (
	nameChars = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	nameOther = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	letter    = regexp.MustCompile(`[A-Za-z]`)
)

func validName(name string) bool {
	return len(name) <= maxName && nameChars.MatchString(name) && letter.MatchString(name)
}

func defaultName() string {
	host, _ := os.Hostname()
	return sanitizeName(host)
}

// sanitizeName makes a valid name of any host name.
func sanitizeName(host string) string {
	name := nameOther.ReplaceAllString(host, "-")
	name = strings.Trim(name[:min(len(name), maxName)], "-._")
	if letter.MatchString(name) {
		return name
	}
	return strings.TrimSuffix("device-"+name[:min(len(name), maxName-len("device-"))], "-")
}
