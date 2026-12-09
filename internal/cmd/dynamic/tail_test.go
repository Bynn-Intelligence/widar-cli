package dynamic

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/redact"
)

// tail's reconnects end: a stream that connects and drops at
// once is a failure, two in a row stop it, an event resets the count, the
// waits grow to 30 s, and the hour holds at most 20 reconnects.
func TestTailStopsOnStreamsThatDropAndCapsItsReconnects(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := tailState{}
	if wait, stop := s.after(now, false, 0, time.Second); stop != "" || wait != 2*time.Second {
		t.Fatalf("a first short stream waits 2 s: %v %q", wait, stop)
	}
	if _, stop := s.after(now, false, 0, time.Second); stop == "" {
		t.Fatal("a second short stream in a row stops")
	}
	s = tailState{}
	s.after(now, true, 0, 0)
	if wait, stop := s.after(now, false, 3, time.Minute); stop != "" || wait != time.Second {
		t.Fatalf("an event resets the count: %v %q", wait, stop)
	}
	s = tailState{}
	for i := 0; i < reconnectsPerHour; i++ {
		if _, stop := s.after(now.Add(time.Duration(i)*time.Second), false, 1, time.Minute); stop != "" {
			t.Fatalf("reconnect %d stopped: %q", i, stop)
		}
	}
	if _, stop := s.after(now.Add(time.Minute), false, 1, time.Minute); !strings.Contains(stop, "20 times") {
		t.Fatalf("the 21st reconnect within the hour stops: %q", stop)
	}
	if _, stop := s.after(now.Add(2*time.Hour), false, 1, time.Minute); stop != "" {
		t.Fatalf("an hour later it reconnects again: %q", stop)
	}
}

// tail that cannot connect stops after two failures in a row and says
// why, with the address cut to its scheme, host and path; an address it
// cannot even make does not parse, so it is withheld but for its scheme.
// Neither keeps the address's user, password or query.
func TestTailSaysWhyItStoppedWithNoSecretOfTheAddress(t *testing.T) {
	t.Setenv("WIDAR_API_KEY", "wd_test_"+strings.Repeat("0123456789abcdef", 4))
	t.Setenv("WIDAR_NO_KEYCHAIN", "1")
	t.Setenv("WIDAR_BASE_URL", "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	base := "http://agent-user:pw-SECRET@" + addr
	for channels, want := range map[string]string{"marks": "http://" + addr + "/v1/realtime", "marks\x7fSECRET": "http://" + redact.Withheld} {
		c := &cobra.Command{}
		c.SetOut(io.Discard)
		err := tail(context.Background(), c, &globals.Globals{BaseURL: base}, map[string]any{"channels": []string{channels}})
		if err == nil {
			t.Fatalf("%q: tail with no API ended with no error", channels)
		}
		if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "agent-user") {
			t.Errorf("%q: the error keeps a secret of the address: %s", channels, err)
		}
		if !strings.Contains(err.Error(), `"`+want+`"`) {
			t.Errorf("%q: the error does not name the address: %s", channels, err)
		}
	}
}
