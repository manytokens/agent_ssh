package main

import (
	"os"

	"agent_ssh/internal/app"
	"agent_ssh/internal/toolproto"
)

func main() {
	if err := app.Main(os.Args[1:]); err != nil {
		app.PrintError(err)
		os.Exit(toolproto.ExitCode(err))
	}
}
