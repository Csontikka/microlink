// The tailscale/wireguard-go end of the interoperability test: a real device on a
// channel TUN and a UDP socket on localhost. Configuration comes from the environment
// (see run.sh). Exit code 0 = a packet from the C peer came out of the tunnel.
package main

import (
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"
)

func main() {
	mode := os.Getenv("MODE") // c-init | go-init
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=%s\npublic_key=%s\n",
		os.Getenv("GO_PRIV"), os.Getenv("GO_PORT"), os.Getenv("C_PUB"))
	if psk := os.Getenv("PSK"); psk != "" {
		cfg += "preshared_key=" + psk + "\n"
	}
	cfg += fmt.Sprintf("hybrid=%s\nendpoint=127.0.0.1:%s\nallowed_ip=10.9.0.2/32\n",
		os.Getenv("GO_HYBRID"), os.Getenv("C_PORT"))

	tun := tuntest.NewChannelTUN()
	level := device.LogLevelError
	if os.Getenv("VERBOSE") != "" {
		level = device.LogLevelVerbose
	}
	dev := device.NewDevice(tun.TUN(), conn.NewDefaultBind(), device.NewLogger(level, "go: "))
	defer dev.Close()
	if err := dev.IpcSet(cfg); err != nil {
		fmt.Println("GO FAIL ipc:", err)
		os.Exit(2)
	}
	if err := dev.Up(); err != nil {
		fmt.Println("GO FAIL up:", err)
		os.Exit(2)
	}
	ping := tuntest.Ping(netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("10.9.0.1"))
	fmt.Println("GO READY")

	if mode == "go-init" {
		tun.Outbound <- ping // no session yet: this starts the handshake
	}
	select {
	case pkt := <-tun.Inbound:
		fmt.Printf("GO got %d bytes from the tunnel\n", len(pkt))
	case <-time.After(8 * time.Second):
		fmt.Println("GO FAIL: nothing came out of the tunnel")
		os.Exit(1)
	}
	if mode == "c-init" {
		tun.Outbound <- ping
		time.Sleep(500 * time.Millisecond)
	}
	fmt.Println("GO OK")
}
