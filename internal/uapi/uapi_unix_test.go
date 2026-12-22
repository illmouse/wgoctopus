package uapi

import (
	"bufio"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequestValidatesConnectionBeforeIO(t *testing.T) {
	for _, method := range []string{"get", "set"} {
		for _, refuse := range []bool{true, false} {
			name := method
			if refuse {
				name += "_refused"
			} else {
				name += "_accepted"
			}
			t.Run(name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "uapi.sock")
				listener, err := net.Listen("unix", path)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				received := make(chan string, 1)
				go func() {
					conn, err := listener.Accept()
					if err != nil {
						received <- "accept error: " + err.Error()
						return
					}
					defer conn.Close()
					if refuse {
						data, _ := io.ReadAll(conn)
						received <- string(data)
						return
					}
					reader := bufio.NewReader(conn)
					var request strings.Builder
					for {
						line, err := reader.ReadString('\n')
						request.WriteString(line)
						if err != nil || line == "\n" {
							break
						}
					}
					received <- request.String()
					_, _ = io.WriteString(conn, "listen_port=1234\nerrno=0\n\n")
				}()
				denied := errors.New("refused")
				called := false
				client := Client{Socket: path, ValidateConn: func(conn *net.UnixConn) error {
					called = true
					if conn == nil {
						t.Error("missing connection")
					}
					if refuse {
						return denied
					}
					return nil
				}}
				if method == "get" {
					live, err := client.Get()
					if refuse && !errors.Is(err, denied) {
						t.Errorf("Get error = %v", err)
					}
					if !refuse && (err != nil || live.ListenPort != "1234") {
						t.Errorf("Get = %+v, %v", live, err)
					}
				} else {
					err := client.Set(Ops{Fields: map[string]string{"listen_port": "1234"}})
					if refuse && !errors.Is(err, denied) {
						t.Errorf("Set error = %v", err)
					}
					if !refuse && err != nil {
						t.Errorf("Set error = %v", err)
					}
				}
				if !called {
					t.Error("validator not called")
				}
				got := <-received
				want := ""
				if !refuse && method == "get" {
					want = "get=1\n\n"
				}
				if !refuse && method == "set" {
					want = "set=1\nlisten_port=1234\n\n"
				}
				if got != want {
					t.Errorf("request = %q, want %q", got, want)
				}
			})
		}
	}
}
