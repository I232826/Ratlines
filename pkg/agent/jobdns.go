package agent

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// JobDNS answers DNS for this owner's jobs on other hosts (COMPUTE.md):
// like their traffic, their name lookups go through the guest's own
// device and its own resolver, never the host's. It listens on this
// device's mesh address and answers only job-exit addresses.
type JobDNS struct {
	Logger *slog.Logger

	once sync.Once
}

// Start serves on ip:53 until ctx ends (once; later calls do nothing).
func (d *JobDNS) Start(ctx context.Context, ip string) {
	d.once.Do(func() {
		addr := net.JoinHostPort(ip, "53")
		go d.serveUDP(ctx, addr)
		go d.serveTCP(ctx, addr)
	})
}

// upstream is this device's own resolver.
func upstream() string {
	f, err := os.Open("/etc/resolv.conf")
	if err == nil {
		defer f.Close()
		s := bufio.NewScanner(f)
		for s.Scan() {
			fs := strings.Fields(s.Text())
			if len(fs) >= 2 && fs[0] == "nameserver" {
				return net.JoinHostPort(fs[1], "53")
			}
		}
	}
	return "127.0.0.53:53"
}

func fromJob(a net.Addr) bool {
	var ip net.IP
	switch v := a.(type) {
	case *net.UDPAddr:
		ip = v.IP
	case *net.TCPAddr:
		ip = v.IP
	}
	na, ok := netip.AddrFromSlice(ip)
	return ok && jobExitNet.Contains(na.Unmap())
}

func (d *JobDNS) serveUDP(ctx context.Context, addr string) {
	var pc net.PacketConn
	var err error
	for ctx.Err() == nil {
		if pc, err = net.ListenPacket("udp", addr); err == nil {
			break
		}
		time.Sleep(3 * time.Second) // the mesh address may not be up yet
	}
	if pc == nil {
		return
	}
	go func() { <-ctx.Done(); pc.Close() }()
	buf := make([]byte, 4096)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if !fromJob(from) {
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			c, err := net.DialTimeout("udp", upstream(), 3*time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write(q); err != nil {
				return
			}
			r := make([]byte, 4096)
			m, err := c.Read(r)
			if err == nil {
				pc.WriteTo(r[:m], from)
			}
		}()
	}
}

func (d *JobDNS) serveTCP(ctx context.Context, addr string) {
	var ln net.Listener
	var err error
	for ctx.Err() == nil {
		if ln, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(3 * time.Second)
	}
	if ln == nil {
		return
	}
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if !fromJob(c.RemoteAddr()) {
			c.Close()
			continue
		}
		go func() {
			defer c.Close()
			up, err := net.DialTimeout("tcp", upstream(), 3*time.Second)
			if err != nil {
				return
			}
			defer up.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			up.SetDeadline(time.Now().Add(30 * time.Second))
			go io.Copy(up, c)
			io.Copy(c, up)
		}()
	}
}
