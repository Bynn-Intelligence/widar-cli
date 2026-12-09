package api

import (
	"encoding/json"
	"os"
	"strings"
)

func jsonObject(raw string, into *map[string]any) error {
	b := []byte(raw)
	if strings.HasPrefix(raw, "@") {
		var err error
		if b, err = os.ReadFile(raw[1:]); err != nil {
			return err
		}
	}
	return json.Unmarshal(b, into)
}
