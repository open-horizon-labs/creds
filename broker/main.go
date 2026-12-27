//go:build !relay

package main

import (
	"errors"
	"os"
)

func main() {
	switch args := os.Args[1:]; {
	case len(args) == 0:
		finish(serveCredential(localCredential))
	case len(args) == 1 && args[0] == "approve-connection":
		finish(serveLaptop())
	case len(args) == 2 && args[0] == "remote":
		finish(remoteBroker(args[1]))
	case len(args) == 2 && args[0] == "service":
		finish(serviceCredential(args[1]))
	case len(args) == 5 && args[0] == "session":
		finish(credentialSession(args[1:]))
	default:
		finish(errors.New("usage: creds-broker [remote WORKER | service NAME | approve-connection]"))
	}
}
