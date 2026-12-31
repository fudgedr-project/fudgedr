package main

import (
	"os"

	"github.com/fudgedr-project/fudgedr/internal/fudgecmd"
)

func main() {
	os.Exit(fudgecmd.Main(os.Args[1:]))
}
