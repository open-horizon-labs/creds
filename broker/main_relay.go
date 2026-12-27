//go:build relay

package main

import (
	"errors"
	"os"
)

func main() {
	switch args := os.Args[1:]; {
	case len(args) == 0:
		finish(credentialRelay())
	case len(args) == 5 && args[0] == "session":
		finish(credentialSession(args[1:]))
	default:
		finish(errors.New("usage: creds-relay"))
	}
}
