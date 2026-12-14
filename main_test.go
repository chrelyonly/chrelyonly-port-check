package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestParsePort(t *testing.T) {
	for _, v := range []string{"1", "65535", " 8080 "} {
		if _, e := parsePort(v); e != nil {
			t.Errorf("%q rejected", v)
		}
	}
	for _, v := range []string{"", "0", "65536", "x", "-1"} {
		if _, e := parsePort(v); e == nil {
			t.Errorf("%q accepted", v)
		}
	}
}
func TestInteractiveLoop(t *testing.T) {
	var out bytes.Buffer
	calls := 0
	check := func(p int) (PortResult, error) { calls++; return PortResult{}, nil }
	code := run(nil, strings.NewReader("bad\n0\n80\n81\nq\n"), &out, check)
	if code != 0 || calls != 2 {
		t.Fatalf("code=%d calls=%d", code, calls)
	}
	if !strings.Contains(out.String(), "请输入 1-65535") || !strings.Contains(out.String(), "端口 [80]") || !strings.Contains(out.String(), "端口 [81]") {
		t.Fatal(out.String())
	}
}
func TestEOFAndQueryError(t *testing.T) {
	if code := run(nil, strings.NewReader(""), &bytes.Buffer{}, func(int) (PortResult, error) { return PortResult{}, nil }); code != 0 {
		t.Fatal(code)
	}
	if code := run([]string{"80"}, strings.NewReader(""), &bytes.Buffer{}, func(int) (PortResult, error) { return PortResult{}, assertionError{} }); code == 0 {
		t.Fatal("query failure returned success")
	}
}

type assertionError struct{}

func (assertionError) Error() string { return "query failure" }
func TestHelp(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"--help"}, strings.NewReader(""), &out, func(int) (PortResult, error) { return PortResult{}, nil }); code != 0 || !strings.Contains(out.String(), "用法") {
		t.Fatalf("code=%d output=%q", code, out.String())
	}
}
