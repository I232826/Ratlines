// Command ratlines-play runs one play session inside its container
// (pkg/playsession). The agent binary does the same when started under
// this name, which is how the play image gets it.
package main

import (
	"os"

	"github.com/I232826/ratlines/pkg/playsession"
)

func main() { playsession.Main(os.Args[1:]) }
