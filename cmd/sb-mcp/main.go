package main

import (
	"os"

	"github.com/ai-switchboard/ai-switchboard/internal/sbmcp"
)

func main() {
	os.Exit(sbmcp.RunCLI(os.Args[1:]))
}
