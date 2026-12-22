package main

import (
	"os"

	"github.com/debdutdeb/sks/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		os.Exit(1)
	}
}
