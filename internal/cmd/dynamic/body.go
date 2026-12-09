package dynamic

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	widar "github.com/Bynn-Intelligence/widar-go"
	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/files"
	"github.com/Bynn-Intelligence/widar-cli/internal/output"
	"github.com/Bynn-Intelligence/widar-cli/internal/spec"
)

// readData reads --data: a JSON object, or @file holding one.
func readData(cmd *cobra.Command) (map[string]any, error) {
	values := map[string]any{}
	raw, _ := cmd.Flags().GetString("data")
	if raw == "" {
		return values, nil
	}
	b := []byte(raw)
	if strings.HasPrefix(raw, "@") {
		var err error
		if b, err = os.ReadFile(raw[1:]); err != nil {
			return nil, fmt.Errorf("--data: %w", err)
		}
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.UseNumber()
	if err := d.Decode(&values); err != nil {
		return nil, fmt.Errorf("--data is not a JSON object: %w", err)
	}
	return values, nil
}

// convert turns a flag's text into the parameter's value. `none` is null
// where the parameter takes null, and for any value that is not text. An
// amount of money the API takes as {"usd": n} (a key's daily spend cap) is
// given as the number alone, as its usage says: `--daily-spend-cap 2.5`.
func convert(raw string, p param) (any, error) {
	if raw == "none" && (p.schema.Nullable() || p.kind != "string") {
		return nil, nil
	}
	if also := p.schema.Also; also != nil {
		// one form JSON, the other text or a list, both taken by the
		// API: text that is JSON is sent as JSON, any other in the other
		// form (an address as one line, documents as a list)
		if t := strings.TrimSpace(raw); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
			if v, err := decodeJSON([]byte(t)); err == nil {
				return v, nil
			}
		}
		if p.kind == "json" {
			p = param{name: p.name, flag: p.flag, kind: also.Kind(), schema: also}
		}
	}
	if pattern := dataURLPattern(p.schema); pattern != "" && !strings.HasPrefix(raw, "data:") {
		// a file the API takes as a data URL (a logo): the file's bytes
		return fileDataURL(raw, pattern, p.schema)
	}
	if field, ok := moneyField(p.schema); ok && !strings.HasPrefix(strings.TrimSpace(raw), "{") {
		// sent as written, never through a float: the API reads the
		// amount exactly and refuses a third decimal
		if !usdText.MatchString(raw) {
			return nil, fmt.Errorf("an amount in USD such as 2.50, got %q", raw)
		}
		return map[string]any{field: json.Number(raw)}, nil
	}
	switch p.kind {
	case "integer":
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("a whole number, got %q", raw)
		}
		return n, nil
	case "number":
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, fmt.Errorf("a number, got %q", raw)
		}
		return json.Number(strconv.FormatFloat(f, 'f', -1, 64)), nil
	case "list":
		if raw == "" {
			return []string{}, nil
		}
		parts := strings.Split(raw, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return parts, nil
	case "json":
		var v any
		d := json.NewDecoder(strings.NewReader(raw))
		d.UseNumber()
		if err := d.Decode(&v); err != nil {
			return nil, fmt.Errorf("JSON, got %q", raw)
		}
		return v, nil
	default:
		return raw, nil
	}
}

// dataURLPattern is the pattern of a text parameter that is a data URL
// (^data:image/(svg+xml|png)...), or "" for any other.
func dataURLPattern(s *spec.Schema) string {
	if s == nil {
		return ""
	}
	if s.Kind() == "string" && strings.HasPrefix(s.Pattern, "^data:") {
		return s.Pattern
	}
	for _, a := range s.AnyOf {
		if p := dataURLPattern(a); p != "" {
			return p
		}
	}
	return ""
}

// fileDataURL is the file at path as the data URL a parameter takes: its
// media type, from its name or its first bytes, and its bytes in base64.
// A file of a type the parameter does not take is refused here.
func fileDataURL(path, pattern string, s *spec.Schema) (string, error) {
	data, err := readCapped(path, paramFileMax)
	if err != nil {
		return "", err
	}
	ct := files.TypeOf(path, data)
	url := "data:" + ct + ";base64," + base64Std(data)
	clear(data)
	if re, err := regexp.Compile(pattern); err == nil && !re.MatchString(url) {
		why := strings.TrimSuffix(strings.TrimSpace(s.Description), ".")
		if why == "" {
			why = "not a type it takes"
		}
		return "", fmt.Errorf("%s is %s: %s", path, ct, nullWord.ReplaceAllString(lowerFirst(why), "none"))
	}
	return url, nil
}

// usdText is an amount in US dollars as a flag gives it: digits, and a
// decimal part.
var usdText = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,30})?$`)

// moneyField names the one number of an object a parameter is (or may be,
// beside null): `usd` of {"usd": n}. Any other shape is not an amount.
func moneyField(s *spec.Schema) (string, bool) {
	if s == nil {
		return "", false
	}
	if s.Type == "object" && len(s.Properties) == 1 {
		for name, f := range s.Properties {
			if name == "usd" && f.Kind() == "number" {
				return name, true
			}
		}
	}
	for _, a := range s.AnyOf {
		if field, ok := moneyField(a); ok {
			return field, true
		}
	}
	return "", false
}

// uploadFiles presigns every file in one call, sends each one's bytes, and
// writes the API's answer.
func uploadFiles(ctx context.Context, cmd *cobra.Command, client *widar.Client, paths []string, values map[string]any) error {
	var entries []any
	var infos []*files.Info
	for _, p := range paths {
		info, err := files.Describe(p)
		if err != nil {
			return show(cmd, fmt.Errorf("%w: %v", widar.ErrInvalidArgument, err))
		}
		infos = append(infos, info)
		entries = append(entries, map[string]any{"file_name": info.Name, "content_type": info.ContentType, "byte_size": info.Size, "checksum": info.MD5, "sha256": info.SHA256})
	}
	values["files"] = entries
	res, err := client.Request(ctx, "uploads.create", nil, values)
	if err != nil {
		return show(cmd, err)
	}
	var list struct {
		Uploads []widar.Upload `json:"uploads"`
	}
	if err := res.Decode(&list); err != nil || len(list.Uploads) != len(infos) {
		return show(cmd, fmt.Errorf("the upload answer does not list every file"))
	}
	for i := range list.Uploads {
		if err := client.PutUpload(ctx, &list.Uploads[i], infos[i].Path); err != nil {
			return show(cmd, err)
		}
	}
	return output.JSON(cmd.OutOrStdout(), res.Body)
}

// uploadAll uploads each file for the purpose given, in one presign call,
// and answers their upload ids in order.
func uploadAll(ctx context.Context, client *widar.Client, paths []string, purpose string) ([]string, error) {
	var entries []any
	var infos []*files.Info
	for _, p := range paths {
		info, err := files.Describe(p)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", widar.ErrInvalidArgument, err)
		}
		infos = append(infos, info)
		entries = append(entries, map[string]any{"file_name": info.Name, "content_type": info.ContentType, "byte_size": info.Size, "checksum": info.MD5, "sha256": info.SHA256})
	}
	res, err := client.Request(ctx, "uploads.create", nil, widar.Params{"purpose": purpose, "files": entries})
	if err != nil {
		return nil, err
	}
	var list struct {
		Uploads []widar.Upload `json:"uploads"`
	}
	if err := res.Decode(&list); err != nil || len(list.Uploads) != len(infos) {
		return nil, fmt.Errorf("the upload answer does not list every file")
	}
	ids := make([]string, len(list.Uploads))
	for i := range list.Uploads {
		if err := client.PutUpload(ctx, &list.Uploads[i], infos[i].Path); err != nil {
			return nil, err
		}
		ids[i] = list.Uploads[i].UploadID
	}
	return ids, nil
}

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
