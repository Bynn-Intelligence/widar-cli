package dynamic

import (
	"bufio"
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/redact"
)

// noRedirects never follows one: the key is never sent to another address.
var noRedirects = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// The reconnect rules of tail: a stream that ends within shortLived, or
// before its first event, counts as a failure like a connection error, and
// only an event resets the count; two failures in a row stop it; between
// connections it waits 1, 2, 4 ... 30 s with jitter; at most
// reconnectsPerHour reconnects an hour.
const (
	shortLived        = 5 * time.Second
	reconnectsPerHour = 20
	maxBackoff        = 30 * time.Second
)

// tailState decides, after each connection, whether to connect again and
// after how long, or why it stops.
type tailState struct {
	failures   int
	reconnects []time.Time
	jitter     func() float64
}

// after takes how a connection went (whether it failed to connect, how
// many events it gave, how long it lasted) and answers the wait before the
// next one, or the reason to stop.
func (t *tailState) after(now time.Time, connectErr bool, events int, lasted time.Duration) (time.Duration, string) {
	if connectErr || events == 0 || lasted < shortLived {
		t.failures++
	} else {
		t.failures = 0
	}
	if t.failures >= 2 {
		return 0, "the stream failed twice in a row"
	}
	kept := t.reconnects[:0]
	for _, at := range t.reconnects {
		if now.Sub(at) < time.Hour {
			kept = append(kept, at)
		}
	}
	t.reconnects = kept
	if len(t.reconnects) >= reconnectsPerHour {
		return 0, fmt.Sprintf("it reconnected %d times in the last hour", reconnectsPerHour)
	}
	t.reconnects = append(t.reconnects, now)
	wait := time.Second << t.failures
	if wait > maxBackoff {
		wait = maxBackoff
	}
	j := 1.0
	if t.jitter != nil {
		j = 0.5 + t.jitter()/2
	}
	return time.Duration(float64(wait) * j), ""
}

// tail follows the live events as server-sent events, one JSON line each,
// and resumes after a drop from the last event id. Its exits: an
// interrupt, a refusal (401, 403, 404: written), two failed connections in
// a row, or the hour's reconnects used; each says why, with the last event
// id to resume from, and a connection that failed names its address cut
// to its scheme, host and path.
func tail(ctx context.Context, cmd *cobra.Command, g *globals.Globals, values map[string]any) error {
	key, _, err := g.Credential(ctx)
	if err != nil {
		return err
	}
	client, err := g.Client()
	if err != nil {
		return err
	}
	last, _ := values["last_event_id"].(string)
	state := tailState{jitter: rand.Float64}
	for {
		q := []string{}
		for _, name := range []string{"channels", "types"} {
			if v, ok := values[name].([]string); ok && len(v) > 0 {
				q = append(q, name+"="+strings.Join(v, ","))
			}
		}
		url := client.BaseURL() + "/v1/realtime"
		if len(q) > 0 {
			url += "?" + strings.Join(q, "&")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return redact.Error(err)
		}
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Authorization", "Bearer "+key)
		if last != "" {
			req.Header.Set("Last-Event-ID", last)
		}
		began := time.Now()
		events := 0
		resp, err := noRedirects.Do(req)
		connectErr := err != nil
		if err != nil && ctx.Err() != nil {
			return nil
		}
		if err == nil {
			if resp.StatusCode != http.StatusOK {
				body := make([]byte, 4096)
				n, _ := resp.Body.Read(body)
				resp.Body.Close()
				fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(body[:n])))
				return fmt.Errorf("the stream was refused: %d", resp.StatusCode)
			}
			scanner := bufio.NewScanner(resp.Body)
			scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
			var data []string
			for scanner.Scan() {
				line := scanner.Text()
				switch {
				case strings.HasPrefix(line, "id:"):
					last = strings.TrimSpace(line[3:])
				case strings.HasPrefix(line, "data:"):
					data = append(data, strings.TrimSpace(line[5:]))
				case line == "":
					if len(data) > 0 {
						fmt.Fprintln(cmd.OutOrStdout(), strings.Join(data, "\n"))
						data = nil
						events++
					}
				}
			}
			resp.Body.Close()
			if ctx.Err() != nil {
				return nil
			}
		}
		wait, stop := state.after(time.Now(), connectErr, events, time.Since(began))
		if stop != "" {
			if connectErr {
				stop += " (" + redact.Error(err).Error() + ")"
			}
			resume := ""
			if last != "" {
				resume = " Run it again with --last-event-id " + last + " to resume."
			}
			return fmt.Errorf("stopped following the events: %s.%s", stop, resume)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}
