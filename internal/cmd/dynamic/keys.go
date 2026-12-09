package dynamic

// A watermark key registered or imported from a file: the call answers the
// key awaiting_key with a one-time wrapping public key; the CLI then reads
// the key from --key-file, wraps it on this machine and sends it once. The
// key is never a flag value, never printed and never kept.
//
// The wrapping is the one the API answers: X25519-HKDF-SHA256-AES-256-GCM
// (an ephemeral X25519 key agreed with the answer's public_jwk, HKDF-SHA256
// salted with both public keys, AES-256-GCM with the watermark key's id as
// associated data), or RSA-OAEP SHA-256 to a PEM key.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"strings"

	widar "github.com/Bynn-Intelligence/widar-go"
	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/spec"
)

const (
	sendMaterial    = "watermark_keys.send_material"
	materialRoute   = "/v1/watermark_keys/{watermark_key_id}/material"
	wrapAlgorithm   = "RSA-OAEP-256"
	x25519Algorithm = "X25519-HKDF-SHA256-AES-256-GCM"
	x25519Info      = "widar watermark key wrap v1"
	minWrapKeyBits  = 2048
	awaitingKeyWord = "awaiting_key"
)

// readKeyFile reads the key named by --key-file, or nil when none is given.
func readKeyFile(cmd *cobra.Command) ([]byte, error) {
	if cmd.Flags().Lookup("key-file") == nil {
		return nil, nil
	}
	path, _ := cmd.Flags().GetString("key-file")
	if path == "" {
		return nil, nil
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot read the key file %s: %v", widar.ErrInvalidArgument, path, err)
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("%w: the key file %s is empty", widar.ErrInvalidArgument, path)
	}
	return key, nil
}

// sendKeyMaterial wraps the key with the wrapping public key the answer
// carries and sends it once, answering the key as it stands after. An
// answer with no wrapping key and not awaiting the key (a registered key
// moved to attribution) is answered as it is.
func sendKeyMaterial(ctx context.Context, client *widar.Client, res *widar.Result, key []byte) (*widar.Result, error) {
	m, err := res.Map()
	if err != nil {
		return nil, fmt.Errorf("the answer is not a watermark key: %v", err)
	}
	id, _ := m["id"].(string)
	state, _ := m["state"].(string)
	if public, kid, ok := x25519KeyOf(m); ok {
		if kid == "" {
			kid = id
		}
		if kid == "" {
			return nil, fmt.Errorf("the answer carries a wrapping key but no key id; nothing was sent")
		}
		params, err := wrapX25519(public, kid, key)
		if err != nil {
			return nil, fmt.Errorf("the wrapping key of %s: %v; nothing was sent", kid, err)
		}
		if op, known := widar.Operations[sendMaterial]; known && op.Path == materialRoute {
			return client.Request(ctx, sendMaterial, []string{kid}, params)
		}
		return client.Do(ctx, "POST", materialRoute, []string{kid}, params)
	}
	pemText, algorithm := wrappingKeyOf(m)
	if pemText == "" {
		if state == awaitingKeyWord {
			return nil, fmt.Errorf("watermark key %s awaits its key but the answer carries no wrapping key; nothing was sent", id)
		}
		return res, nil
	}
	if algorithm != "" && algorithm != wrapAlgorithm {
		return nil, fmt.Errorf("watermark key %s asks for %s; this CLI wraps with %s only; nothing was sent", id, algorithm, wrapAlgorithm)
	}
	if id == "" {
		return nil, fmt.Errorf("the answer carries a wrapping key but no key id; nothing was sent")
	}
	pub, err := rsaPublicKey(pemText)
	if err != nil {
		return nil, fmt.Errorf("the wrapping key of %s: %v; nothing was sent", id, err)
	}
	if max := pub.Size() - 2*sha256.Size - 2; len(key) > max {
		return nil, fmt.Errorf("%w: the key file holds %d bytes; a %d-bit wrapping key wraps at most %d", widar.ErrInvalidArgument, len(key), pub.N.BitLen(), max)
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, key, nil)
	if err != nil {
		return nil, fmt.Errorf("could not wrap the key: %v", err)
	}
	params := widar.Params{"wrapped_key": base64Std(wrapped), "algorithm": wrapAlgorithm}
	if op, known := widar.Operations[sendMaterial]; known && op.Path == materialRoute {
		return client.Request(ctx, sendMaterial, []string{id}, params)
	}
	return client.Do(ctx, "POST", materialRoute, []string{id}, params)
}

// wrappingKeyOf finds the wrapping public key in an answer: wrapping_key
// {algorithm, public_key_pem}, or wrapping_public_key as a PEM.
func wrappingKeyOf(m map[string]any) (pemText, algorithm string) {
	if w, ok := m["wrapping_key"].(map[string]any); ok {
		pemText, _ = w["public_key_pem"].(string)
		algorithm, _ = w["algorithm"].(string)
		if pemText != "" {
			return pemText, algorithm
		}
	}
	if s, ok := m["wrapping_public_key"].(string); ok {
		return s, ""
	}
	return "", ""
}

// rsaPublicKey reads an RSA public key of 2048 bits or more from PEM, in
// PKIX or PKCS #1 form.
func rsaPublicKey(text string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, fmt.Errorf("not PEM")
	}
	var pub *rsa.PublicKey
	if k, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		r, ok := k.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("not an RSA key")
		}
		pub = r
	} else if r, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		pub = r
	} else {
		return nil, fmt.Errorf("not a public key")
	}
	if pub.N.BitLen() < minWrapKeyBits {
		return nil, fmt.Errorf("%d bits, fewer than %d", pub.N.BitLen(), minWrapKeyBits)
	}
	return pub, nil
}

// x25519KeyOf finds an X25519 wrapping key in an answer: wrapping_key
// {alg, kid, public_jwk {kty OKP, crv X25519, x}}.
func x25519KeyOf(m map[string]any) (public []byte, kid string, ok bool) {
	w, _ := m["wrapping_key"].(map[string]any)
	if w == nil {
		return nil, "", false
	}
	alg, _ := w["alg"].(string)
	jwk, _ := w["public_jwk"].(map[string]any)
	if jwk == nil || (alg != "" && alg != x25519Algorithm) {
		return nil, "", false
	}
	if crv, _ := jwk["crv"].(string); crv != "X25519" {
		return nil, "", false
	}
	x, _ := jwk["x"].(string)
	public, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(x, "="))
	if err != nil || len(public) != 32 {
		return nil, "", false
	}
	kid, _ = w["kid"].(string)
	return public, kid, true
}

// wrapX25519 wraps key to the one-time public key for the watermark key
// kid, as the material route takes it: the ephemeral public key, the
// nonce and the ciphertext, in base64.
func wrapX25519(public []byte, kid string, key []byte) (map[string]any, error) {
	if len(key) > maxWrappedKey {
		return nil, fmt.Errorf("%w: the key file holds %d bytes; at most %d are taken", widar.ErrInvalidArgument, len(key), maxWrappedKey)
	}
	curve := ecdh.X25519()
	peer, err := curve.NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	eph, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(peer)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	salt := append(append([]byte{}, public...), eph.PublicKey().Bytes()...)
	aesKey, err := hkdf.Key(sha256.New, shared, salt, x25519Info, 32)
	if err != nil {
		return nil, err
	}
	defer clear(aesKey)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, key, []byte(kid))
	return map[string]any{
		"encrypted_key": base64Std(eph.PublicKey().Bytes()),
		"iv":            base64Std(nonce),
		"ciphertext":    base64Std(sealed),
	}, nil
}

// maxWrappedKey is the longest key the API takes, unwrapped.
const maxWrappedKey = 4096

// sendKey is watermark-keys send: the key from --key-file, wrapped to the
// one-time wrapping key a registered or imported key awaiting its key
// answers, and sent once.
func sendKey(cmd *cobra.Command, args []string, e *spec.Entry, g *globals.Globals) error {
	client, err := g.Client()
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	key, err := readKeyFile(cmd)
	if err != nil {
		return show(cmd, err)
	}
	if key == nil {
		return show(cmd, fmt.Errorf("%w: --key-file is required: the file holding the key", widar.ErrInvalidArgument))
	}
	defer clear(key)
	res, err := client.Do(ctx, "GET", "/v1/watermark_keys/{watermark_key_id}", []string{args[0]}, nil)
	if err != nil {
		return show(cmd, err)
	}
	m, err := res.Map()
	if err != nil {
		return show(cmd, fmt.Errorf("the answer is not a watermark key: %v", err))
	}
	if state, _ := m["state"].(string); state != awaitingKeyWord {
		return show(cmd, fmt.Errorf("%w: watermark key %s is %s, not awaiting its key; nothing was sent", widar.ErrInvalidArgument, args[0], state))
	}
	if res, err = sendKeyMaterial(ctx, client, res, key); err != nil {
		return show(cmd, err)
	}
	return write(cmd, e, res)
}
