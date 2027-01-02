package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/illmouse/wgoctopus/internal/state"
	"golang.org/x/sys/unix"
)

const maxStateBytes = 16 << 20

// The directory and its ancestors must be trusted by the caller.
func checkState(dir string, out io.Writer) bool {
	// A trailing slash makes the kernel follow the final symlink despite O_NOFOLLOW.
	if trimmed := strings.TrimRight(dir, "/"); trimmed != "" {
		dir = trimmed
	}
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		fmt.Fprintln(out, "state: unreadable")
		return false
	}
	defer unix.Close(dfd)
	fd, err := unix.Openat(dfd, "state.json", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		_, err = fmt.Fprintln(out, "state: absent")
		return err == nil
	}
	if err != nil {
		fmt.Fprintln(out, "state: unreadable")
		return false
	}
	f := os.NewFile(uintptr(fd), "state.json")
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxStateBytes {
		fmt.Fprintln(out, "state: unreadable")
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil || len(b) > maxStateBytes {
		fmt.Fprintln(out, "state: unreadable")
		return false
	}
	digest := sha256.Sum256(b)
	if !validStoredState(b) {
		fmt.Fprintf(out, "state: invalid sha256:%x\n", digest)
		return false
	}
	_, err = fmt.Fprintf(out, "state: valid sha256:%x\n", digest)
	return err == nil
}

func validStoredState(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	original, err := readJSONValue(dec)
	if err != nil {
		return false
	}
	if _, ok := original.(map[string]any); !ok {
		return false
	}
	if _, err = dec.Token(); err != io.EOF {
		return false
	}
	strict := json.NewDecoder(bytes.NewReader(b))
	strict.DisallowUnknownFields()
	var s state.State
	if strict.Decode(&s) != nil || s.Validate() != nil {
		return false
	}
	encoded, err := json.Marshal(s)
	if err != nil {
		return false
	}
	roundtrip := json.NewDecoder(bytes.NewReader(encoded))
	roundtrip.UseNumber()
	var result any
	if roundtrip.Decode(&result) != nil {
		return false
	}
	return reflect.DeepEqual(original, result)
}

// readJSONValue detects duplicate keys at every object depth before decoding structs.
func readJSONValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch d {
	case '{':
		m := make(map[string]any)
		for dec.More() {
			t, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := t.(string)
			if !ok {
				return nil, fmt.Errorf("invalid key")
			}
			if _, exists := m[key]; exists {
				return nil, fmt.Errorf("duplicate key")
			}
			value, err := readJSONValue(dec)
			if err != nil {
				return nil, err
			}
			m[key] = value
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return nil, fmt.Errorf("invalid object")
		}
		return m, nil
	case '[':
		a := make([]any, 0)
		for dec.More() {
			value, err := readJSONValue(dec)
			if err != nil {
				return nil, err
			}
			a = append(a, value)
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return nil, fmt.Errorf("invalid array")
		}
		return a, nil
	default:
		return nil, fmt.Errorf("invalid delimiter")
	}
}
