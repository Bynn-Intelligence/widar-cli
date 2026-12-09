package dynamic

// Calls that send a file's bytes as their body, the other parameters in
// the query: a marking, a verification of a file, a check, a manifest.
// The file is sent exactly as it is; nothing of it is kept on the way.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	widar "github.com/Bynn-Intelligence/widar-go"
	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/files"
	"github.com/Bynn-Intelligence/widar-cli/internal/output"
	"github.com/Bynn-Intelligence/widar-cli/internal/spec"
)

// maxParallel is the most files markings create sends at once.
const maxParallel = 16

// The sizes a check takes: a file sent in the call
// itself is at most the API's body bound, which is also all a check
// without an account takes; a signed-in customer's check takes a larger
// one by upload, straight to widar's storage, deleted once checked.
const (
	directMax = 25 << 20
	uploadMax = 100 << 20
)

// checkEntries are the entries that check a file: a customer's check, which
// may go by upload, and the checks without an account, which may not.
var checkEntries = map[string]bool{
	"verifications.create":        true,
	"public_verifications.create": false,
	"verify_pages.check":          false,
}

// sizeWords is a file's size as the console says it: "30.0 MB".
func sizeWords(n int64) string { return fmt.Sprintf("%.1f MB", float64(n)/(1<<20)) }

// checkByUpload checks a file of a customer's over the direct bound: one
// upload with purpose verification (its bytes PUT straight to storage),
// then the check names it by upload_id, the other parameters in the query.
func checkByUpload(ctx context.Context, client *widar.Client, c *call, path string) (*widar.Result, error) {
	ids, err := uploadAll(ctx, client, []string{path}, "verification")
	if err != nil {
		return nil, err
	}
	if q := queryOf(c.values); q != "" {
		c.template += "?" + q
	}
	c.values = map[string]any{"upload_id": ids[0]}
	return send(ctx, client, c)
}

// sendContent sends one file as the body, or, where the entry takes one
// instead (a URL or a text to check), those as a JSON body with the other
// parameters in the query.
func sendContent(ctx context.Context, cmd *cobra.Command, client *widar.Client, e *spec.Entry, c *call, rest []string) error {
	if len(rest) > 0 {
		info, err := files.Describe(rest[0])
		if err != nil {
			return show(cmd, fmt.Errorf("%w: %v", widar.ErrInvalidArgument, err))
		}
		if byUpload, isCheck := checkEntries[e.ID]; isCheck && info.Size > directMax {
			clear(info.Data)
			if !byUpload {
				return show(cmd, fmt.Errorf("%w: %s is %s; a check without an account takes files up to 25 MB. Sign in (widar login, or a key in WIDAR_API_KEY) and run widar verify %s to check files up to 100 MB",
					widar.ErrInvalidArgument, info.Name, sizeWords(info.Size), rest[0]))
			}
			if info.Size > uploadMax {
				return show(cmd, fmt.Errorf("%w: %s is %s; a check takes files up to 100 MB", widar.ErrInvalidArgument, info.Name, sizeWords(info.Size)))
			}
			res, err := checkByUpload(ctx, client, c, rest[0])
			if err != nil {
				return show(cmd, err)
			}
			return write(cmd, e, res)
		}
		res, err := send(ctx, client, c, widar.WithContent(info.ContentType, info.Data))
		if err != nil {
			return show(cmd, err)
		}
		return write(cmd, e, res)
	}
	body := map[string]any{}
	for _, n := range e.Content.JSON {
		if v, given := c.values[n]; given && v != nil {
			body[n] = v
			delete(c.values, n)
		}
	}
	if len(body) == 0 {
		alt := ""
		for _, n := range e.Content.JSON {
			alt += " or --" + kebab(n)
		}
		return show(cmd, fmt.Errorf("%w: give a file%s", widar.ErrInvalidArgument, alt))
	}
	if q := queryOf(c.values); q != "" {
		c.template += "?" + q
	}
	c.values = body
	res, err := send(ctx, client, c)
	if err != nil {
		return show(cmd, err)
	}
	return write(cmd, e, res)
}

// queryOf is the values as a query: a list comma-separated, null left out.
func queryOf(values map[string]any) string {
	q := url.Values{}
	for k, v := range values {
		if v == nil {
			continue
		}
		switch x := v.(type) {
		case []string:
			q.Set(k, strings.Join(x, ","))
		case []any:
			parts := make([]string, len(x))
			for i, p := range x {
				parts[i] = fmt.Sprint(p)
			}
			q.Set(k, strings.Join(parts, ","))
		default:
			q.Set(k, fmt.Sprint(x))
		}
	}
	return q.Encode()
}

// markFiles marks each file in its own call, up to --parallel at once,
// and saves each marked file: beside its file as <name>.marked<ext> by
// default, never over a file already there; where --output says for one
// file (- for stdout), or in the folder --output names for several. Its
// exits: every file sent; at once on a refusal of the key, the plan, the
// rights or the rate (401, 402, 403, 429); after two failures in a row.
// The files not sent then are listed as skipped, with why.
func markFiles(ctx context.Context, cmd *cobra.Command, client *widar.Client, e *spec.Entry, c *call, paths []string) error {
	parallel := 1
	if cmd.Flags().Lookup("parallel") != nil {
		parallel, _ = cmd.Flags().GetInt("parallel")
	}
	if parallel < 1 || parallel > maxParallel {
		return fmt.Errorf("--parallel is 1 to %d, not %d", maxParallel, parallel)
	}
	target := ""
	if cmd.Flags().Lookup("output") != nil {
		target, _ = cmd.Flags().GetString("output")
	}
	if len(paths) > 1 {
		if target == "-" {
			return fmt.Errorf("--output - takes one file; give a folder for several")
		}
		if target != "" {
			if st, err := os.Stat(target); err != nil || !st.IsDir() {
				return fmt.Errorf("--output is a folder when several files are marked: %s is not one", target)
			}
		}
		if k, _ := cmd.Flags().GetString("idempotency-key"); k != "" {
			return fmt.Errorf("--idempotency-key is for one file; each file gets its own key")
		}
	}
	if len(paths) == 0 {
		// a long audio or video file uploaded with purpose marking: the
		// upload is named and no body is sent; the job is answered
		if v, given := c.values["upload"]; !given || v == nil || v == "" {
			return show(cmd, fmt.Errorf("%w: give a file, or --upload with an upload made with purpose marking (widar uploads create <file> --purpose marking)", widar.ErrInvalidArgument))
		}
		res, err := send(ctx, client, c, widar.WithContent("application/octet-stream", []byte{}))
		if err != nil {
			return show(cmd, err)
		}
		return write(cmd, e, res)
	}
	if _, given := c.values["upload"]; given && c.values["upload"] != nil && c.values["upload"] != "" {
		return fmt.Errorf("--upload names the file already uploaded: give no file with it")
	}
	if len(paths) == 1 {
		item, err := markOne(ctx, cmd, client, c, paths[0], target, false)
		if err != nil {
			return show(cmd, err)
		}
		if target == "-" {
			return output.Value(cmd.ErrOrStderr(), item)
		}
		return output.Value(cmd.OutOrStdout(), item)
	}
	items := make([]map[string]any, len(paths))
	var (
		mu      sync.Mutex
		stopped string
		inARow  int
		failed  int
		wg      sync.WaitGroup
	)
	slots := make(chan struct{}, parallel)
	for i, p := range paths {
		slots <- struct{}{}
		mu.Lock()
		halt := stopped
		mu.Unlock()
		if halt != "" {
			<-slots
			items[i] = map[string]any{"file": p, "skipped": halt}
			continue
		}
		wg.Add(1)
		go func(i int, p string) {
			defer wg.Done()
			defer func() { <-slots }()
			item, err := markOne(ctx, cmd, client, c, p, target, true)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				inARow = 0
				items[i] = item
				return
			}
			failed++
			inARow++
			items[i] = map[string]any{"file": p, "error": errorBody(err)}
			switch {
			case stopped != "":
			case fatal(err):
				stopped = "stopped after a refusal no other file would pass: " + err.Error()
			case inARow >= 2:
				stopped = "stopped after two failures in a row"
			}
		}(i, p)
	}
	wg.Wait()
	skipped := 0
	for _, it := range items {
		if _, ok := it["skipped"]; ok {
			skipped++
		}
	}
	out := map[string]any{"object": "list", "items": items}
	if stopped != "" {
		out["stopped"] = stopped
	}
	if err := output.Value(cmd.OutOrStdout(), out); err != nil {
		return err
	}
	if failed+skipped > 0 {
		return fmt.Errorf("%d of %d files were not marked", failed+skipped, len(paths))
	}
	return nil
}

// markOne marks one file and saves the marked file.
func markOne(ctx context.Context, cmd *cobra.Command, client *widar.Client, c *call, path, target string, many bool) (map[string]any, error) {
	info, err := files.Describe(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", widar.ErrInvalidArgument, err)
	}
	res, err := send(ctx, client, c, widar.WithContent(info.ContentType, info.Data))
	clear(info.Data)
	if err != nil {
		return nil, err
	}
	item := map[string]any{"file": path}
	if res.IsJSON() {
		// not a marked file: the API's answer as it is
		item["answer"] = json.RawMessage(res.Body)
		return item, nil
	}
	ext := filepath.Ext(path)
	if ext == "" {
		ext = files.ExtensionOf(res.ContentType)
	}
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)) + ".marked" + ext
	dest, replace := filepath.Join(filepath.Dir(path), name), false
	switch {
	case target == "-":
		if _, err := cmd.OutOrStdout().Write(res.Body); err != nil {
			return nil, err
		}
		dest = "-"
	case target != "":
		if st, err := os.Stat(target); err == nil && st.IsDir() {
			dest = filepath.Join(target, name)
		} else if !many {
			dest, replace = target, true
		}
	}
	n := int64(len(res.Body))
	if dest != "-" {
		if n, err = writeFile(dest, bytes.NewReader(res.Body), replace, false); err != nil {
			return nil, err
		}
	}
	item["saved"] = dest
	item["content_type"] = res.ContentType
	item["byte_size"] = n
	item["mark_id"] = header(res, "Widar-Mark-Id")
	item["manifest_id"] = header(res, "Widar-Manifest-Id")
	item["timestamp_id"] = header(res, "Widar-Timestamp-Id")
	item["watermark"] = header(res, "Widar-Watermark")
	item["watermark_reason"] = header(res, "Widar-Watermark-Reason")
	item["delivery"] = header(res, "Widar-Delivery")
	item["manifest_url"] = header(res, "Widar-Manifest-Url")
	item["request_id"] = res.RequestID
	// an external credential is a file of its own, bound to the marked
	// file as it was answered: saved beside it as <name>.c2pa
	if item["delivery"] == "external" && item["manifest_id"] != nil {
		saved, err := saveManifest(ctx, client, item["manifest_id"].(string), dest, replace)
		if err != nil {
			item["manifest_error"] = errorBody(err)
		} else {
			item["manifest_saved"] = saved
		}
	}
	return item, nil
}

// saveManifest fetches a marking's external manifest store and saves it
// beside the marked file at dest as <name>.c2pa; "-" when the marked file
// went to stdout, so nothing is written.
func saveManifest(ctx context.Context, client *widar.Client, manifestID, dest string, replace bool) (any, error) {
	if dest == "-" {
		return nil, fmt.Errorf("the marked file went to stdout: fetch its credential with widar manifests download %s", manifestID)
	}
	res, err := client.Request(ctx, "manifests.download", []string{manifestID}, nil, widar.WithHeader("Accept", "application/c2pa"))
	if err != nil {
		return nil, err
	}
	to := strings.TrimSuffix(dest, filepath.Ext(dest)) + ".c2pa"
	if _, err := writeFile(to, bytes.NewReader(res.Body), replace, false); err != nil {
		return nil, err
	}
	return to, nil
}

func header(res *widar.Result, name string) any {
	if res.Header == nil || res.Header.Get(name) == "" {
		return nil
	}
	return res.Header.Get(name)
}

// fatal reports whether a refusal would refuse every other call too: the
// key, the plan or credit, the rights, or the rate.
func fatal(err error) bool {
	var e *widar.Error
	if !errors.As(err, &e) {
		return false
	}
	switch e.Status {
	case 401, 402, 403, 429:
		return true
	}
	return false
}

// errorBody is an error as a list item shows it.
func errorBody(err error) map[string]any {
	var e *widar.Error
	if errors.As(err, &e) {
		return map[string]any{"status": nonZero(e.Status), "code": nonEmpty(e.Code), "message": e.Message, "request_id": nonEmpty(e.RequestID)}
	}
	return map[string]any{"message": err.Error()}
}

func nonZero(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

func nonEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
