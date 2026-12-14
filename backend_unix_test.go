//go:build linux || darwin

package main

import (
	"os"
	"strings"
	"testing"
)

func TestParseProcNetIPv4IPv6(t *testing.T) {
	cases := []struct {
		line string
		v6   bool
		want string
	}{{"  0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12345", false, "127.0.0.1"}, {"  0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12345", true, "::1"}}
	for _, c := range cases {
		f, e := os.CreateTemp(t.TempDir(), "proc")
		if e != nil {
			t.Fatal(e)
		}
		_, _ = f.WriteString("sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n" + c.line + "\n")
		_, _ = f.Seek(0, 0)
		r, e := parseProcNet(f, "TCP", 8080, map[string]int{"12345": 42}, c.v6)
		f.Close()
		if e != nil || len(r) != 1 || !strings.Contains(r[0].LocalAddr, c.want) {
			t.Fatalf("rows=%+v err=%v", r, e)
		}
	}
}
func TestLsofParserExactPort(t *testing.T) {
	r, e := parseLsof("p12\ncserver\nf3\nn127.0.0.1:8080\np13\ncother\nf4\nn127.0.0.1:18080\n", 8080)
	if e != nil || len(r) != 1 || r[0].PID != "12" {
		t.Fatalf("%+v %v", r, e)
	}
}
