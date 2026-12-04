package main

import (
	"context"
	"fmt"
	"os"

	"proxy-guard/internal/cli"
	"proxy-guard/internal/sys"
)

func main() {
	err := cli.Run(context.Background(), os.Args[1:], cli.Deps{
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Runner: sys.ExecRunner{},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
