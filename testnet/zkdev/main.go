// zkdev serves the agent's control API with only the private cloud, on a
// unix socket, over two local storage nodes: for working on the desktop
// app's Files page without a network.
//
//	go run ./testnet/zkdev -socket /tmp/zk.sock -state /tmp/zkstate
//	RATLINES_SOCKET=/tmp/zk.sock desktop/ratlines-app
package main

import (
	"crypto/rand"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/I232826/Ratlines/pkg/agent"
	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/blobstore"
	"github.com/I232826/Ratlines/pkg/secretfile"
)

func main() {
	sock := flag.String("socket", "/tmp/ratlines-zkdev.sock", "control socket")
	state := flag.String("state", "/tmp/ratlines-zkdev", "state dir (kept between runs)")
	flag.Parse()
	var urls []string
	for i, n := range []string{"node1", "node2", "node3"} {
		dir := filepath.Join(*state, n)
		os.MkdirAll(dir, 0o700)
		bs, err := blobstore.New(dir, "tok")
		if err != nil {
			log.Fatal(err)
		}
		addr := "127.0.0.1:" + strconv.Itoa(47071+i)
		nl, err := net.Listen("tcp", addr)
		if err != nil {
			log.Fatal(err)
		}
		go http.Serve(nl, bs.Handler())
		urls = append(urls, "http://"+addr)
	}
	home := filepath.Join(*state, "home")
	os.MkdirAll(home, 0o700)
	os.Setenv("RATLINES_STORAGE_TOKEN", "tok")
	// A cloud key of its own (a real device's comes with its identity).
	if _, err := os.Stat(filepath.Join(home, "cloud.key")); err != nil {
		k := make([]byte, 32)
		rand.Read(k)
		secretfile.Write(filepath.Join(home, "cloud.key"), k, 0o600)
	}
	z := agent.NewZKAPI(home, strings.Join(urls, ","), 2, 1, nil, func() []string { return nil })
	s := &agentapi.Server{ZK: z}
	os.Remove(*sock)
	l, err := net.Listen("unix", *sock)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("serving %s over %v", *sock, urls)
	log.Fatal(http.Serve(l, s.Handler()))
}
