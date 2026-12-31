package main

import (
	"os"

	"github.com/fudgedr-project/fudgedr/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
