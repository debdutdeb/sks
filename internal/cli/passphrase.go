package cli

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"

	"github.com/debdutdeb/sks/internal/secret"
)

func readLineNoBuffer(r io.Reader) ([]byte, error) {
	var (
		buf []byte
		one [1]byte
	)
	for {
		n, err := r.Read(one[:])
		if n > 0 {
			if one[0] == '\n' {
				break
			}
			buf = append(buf, one[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			clear(buf)
			return nil, err
		}
	}
	if len(buf) > 0 && buf[len(buf)-1] == '\r' {
		buf[len(buf)-1] = 0
		buf = buf[:len(buf)-1]
	}
	return buf, nil
}

// ReadPassphrase acquires a non-empty passphrase from (in order):
//  1. file descriptor fd (when fd >= 0)
//  2. environment variable envVar (when non-empty)
//  3. piped stdin (when stdin is not a terminal)
//  4. interactive hidden terminal prompt (confirming twice when confirm is true)
func ReadPassphrase(prompt string, fd int, envVar string, confirm bool) (*secret.Bytes, error) {
	var raw []byte
	var err error

	switch {
	case fd >= 0:
		f := os.NewFile(uintptr(fd), fmt.Sprintf("passphrase-fd-%d", fd))
		if f == nil {
			return nil, fmt.Errorf("invalid passphrase file descriptor %d", fd)
		}
		if fd != int(os.Stdin.Fd()) && fd != int(os.Stdout.Fd()) && fd != int(os.Stderr.Fd()) {
			defer f.Close()
		}
		raw, err = readLineNoBuffer(f)
		if err != nil {
			return nil, fmt.Errorf("read passphrase from fd %d: %w", fd, err)
		}
	case envVar != "" && os.Getenv(envVar) != "":
		return secret.NewString(os.Getenv(envVar)), nil
	case !term.IsTerminal(int(os.Stdin.Fd())):
		raw, err = readLineNoBuffer(os.Stdin)
		if err != nil {
			return nil, fmt.Errorf("read passphrase from stdin: %w", err)
		}
	default:
		fmt.Fprint(os.Stderr, prompt)
		raw, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			clear(raw)
			return nil, fmt.Errorf("read passphrase from terminal: %w", err)
		}
		if confirm {
			fmt.Fprint(os.Stderr, "Confirm passphrase: ")
			second, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			if err != nil {
				clear(raw)
				clear(second)
				return nil, fmt.Errorf("read passphrase confirmation: %w", err)
			}
			match := subtle.ConstantTimeCompare(raw, second) == 1
			clear(second)
			if !match {
				clear(raw)
				return nil, errors.New("passphrases do not match")
			}
		}
	}

	defer clear(raw)
	if len(raw) == 0 {
		return nil, errors.New("passphrase must not be empty")
	}
	return secret.NewBytes(raw), nil
}
