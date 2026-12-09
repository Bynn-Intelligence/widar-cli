// Package files describes a local file the way the API asks for it: its
// name, media type, size and digests.
package files

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// Info is one file, described.
type Info struct {
	Path        string
	Name        string
	ContentType string
	Size        int64
	MD5         string
	SHA256      string
	Data        []byte
}

// types are the media types the CLI sends, by extension.
var types = map[string]string{
	".pdf":      "application/pdf",
	".jpg":      "image/jpeg",
	".jpeg":     "image/jpeg",
	".png":      "image/png",
	".gif":      "image/gif",
	".webp":     "image/webp",
	".avif":     "image/avif",
	".heic":     "image/heic",
	".heif":     "image/heif",
	".tif":      "image/tiff",
	".tiff":     "image/tiff",
	".svg":      "image/svg+xml",
	".mp3":      "audio/mpeg",
	".wav":      "audio/wav",
	".flac":     "audio/flac",
	".m4a":      "audio/mp4",
	".ogg":      "audio/ogg",
	".opus":     "audio/opus",
	".mp4":      "video/mp4",
	".m4v":      "video/mp4",
	".mov":      "video/quicktime",
	".webm":     "video/webm",
	".mkv":      "video/x-matroska",
	".txt":      "text/plain",
	".md":       "text/markdown",
	".html":     "text/html",
	".json":     "application/json",
	".csv":      "text/csv",
	".c2pa":     "application/c2pa",
	".zip":      "application/zip",
	".dng":      "image/x-adobe-dng",
	".jxl":      "image/jxl",
	".aac":      "audio/aac",
	".avi":      "video/x-msvideo",
	".markdown": "text/markdown",
	".epub":     "application/epub+zip",
	".docx":     "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".xlsx":     "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	".pptx":     "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	".odt":      "application/vnd.oasis.opendocument.text",
	".ods":      "application/vnd.oasis.opendocument.spreadsheet",
	".odp":      "application/vnd.oasis.opendocument.presentation",
	".odg":      "application/vnd.oasis.opendocument.graphics",
	".oxps":     "application/oxps",
}

// TypeOf is the media type of a file: by its extension, else by its first
// bytes, else application/octet-stream.
func TypeOf(name string, data []byte) string {
	if t, ok := types[strings.ToLower(filepath.Ext(name))]; ok {
		return t
	}
	if len(data) > 0 {
		head := data
		if len(head) > 512 {
			head = head[:512]
		}
		if t := http.DetectContentType(head); t != "" {
			return strings.TrimSpace(strings.Split(t, ";")[0])
		}
	}
	return "application/octet-stream"
}

// preferred is the extension a file of a media type is saved with, where
// several extensions name the type.
var preferred = map[string]string{
	"image/jpeg":    ".jpg",
	"image/tiff":    ".tiff",
	"video/mp4":     ".mp4",
	"audio/mp4":     ".m4a",
	"text/markdown": ".md",
	"text/plain":    ".txt",
}

// ExtensionOf is a file extension for a media type, or "" when none is
// known.
func ExtensionOf(contentType string) string {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	if ext, ok := preferred[ct]; ok {
		return ext
	}
	best := ""
	for ext, t := range types {
		if t == ct && (best == "" || ext < best) {
			best = ext
		}
	}
	return best
}

// Describe reads a file whole and describes it. It is never changed.
func Describe(path string) (*Info, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %v", path, err)
	}
	m := md5.Sum(data)
	s := sha256.Sum256(data)
	return &Info{
		Path:        path,
		Name:        filepath.Base(path),
		ContentType: TypeOf(path, data),
		Size:        int64(len(data)),
		MD5:         base64.StdEncoding.EncodeToString(m[:]),
		SHA256:      base64.StdEncoding.EncodeToString(s[:]),
		Data:        data,
	}, nil
}
