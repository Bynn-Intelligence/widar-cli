package dynamic

// `widar credit buy` (credit.buy, POST /v1/credit): a machine payment in
// two calls. Without a credential the API answers 402 with one challenge
// per method; the command prints them, so the agent's wallet can pay one.
// With --credential (MPP) or --payment-signature (x402) the same call
// settles the payment and books the credit; the command prints the answer
// and the receipt header. Without a key the payment makes an agent
// workspace, whose key is printed once. A credential is a bearer of money:
// it is best kept off the command line (where other users' process lists
// and the shell's history see it), so `--credential -` reads it from stdin
// and WIDAR_PAYMENT_CREDENTIAL gives it from the environment; the same
// holds for --payment-signature and WIDAR_PAYMENT_SIGNATURE.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Bynn-Intelligence/widar-cli/internal/buildinfo"
	"github.com/Bynn-Intelligence/widar-cli/internal/cmd/globals"
	"github.com/Bynn-Intelligence/widar-cli/internal/output"
	"github.com/Bynn-Intelligence/widar-cli/internal/redact"
	"github.com/Bynn-Intelligence/widar-cli/internal/spec"
)

const buyEntry = "credit.buy"

// The environment that gives a payment's credential without a flag.
const (
	credentialEnv = "WIDAR_PAYMENT_CREDENTIAL"
	signatureEnv  = "WIDAR_PAYMENT_SIGNATURE"
)

// secretLimit bounds a credential read from stdin: a Payment token or an
// x402 signature is a few kilobytes.
const secretLimit = 64 << 10

// paymentSecret is a credential's value: the flag's, stdin's for "-", or
// the environment's when the flag is not given.
func paymentSecret(cmd *cobra.Command, flag, env string) (string, error) {
	v, _ := cmd.Flags().GetString(flag)
	if v == "-" {
		b, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), secretLimit+1))
		if err != nil {
			return "", fmt.Errorf("--%s -: %w", flag, err)
		}
		if len(b) > secretLimit {
			return "", fmt.Errorf("--%s -: more than %d bytes on stdin", flag, secretLimit)
		}
		v = strings.TrimSpace(string(b))
		if v == "" {
			return "", fmt.Errorf("--%s -: nothing on stdin", flag)
		}
		return v, nil
	}
	if v == "" && !cmd.Flags().Changed(flag) {
		v = strings.TrimSpace(os.Getenv(env))
	}
	return v, nil
}

// buyWait bounds one call: a payment is confirmed in seconds, and an
// answer that takes longer is the API's 503, to be sent again.
const buyWait = 60 * time.Second

// configureBuy gives credit.buy's command its own flags and run.
func configureBuy(c *cobra.Command, e *spec.Entry, g *globals.Globals) {
	c.Flags().String("credential", "", "the MPP credential your wallet made from a challenge, sent as Payment-Authorization (\"Payment ...\"); - reads it from stdin, and "+credentialEnv+" gives it without the flag, so it stays off the command line")
	c.Flags().String("payment-signature", "", "the x402 payment signature your wallet made, sent as PAYMENT-SIGNATURE; - reads it from stdin, and "+signatureEnv+" gives it without the flag")
	c.RunE = func(cmd *cobra.Command, args []string) error {
		return buy(cmd, e, g)
	}
}

// bought is what the command prints.
type bought struct {
	Status int `json:"status"`
	// The 402's challenges, one per MPP method, as WWW-Authenticate sent them.
	Challenges []string `json:"challenges,omitempty"`
	// The 402's x402 offer, as PAYMENT-REQUIRED sent it (base64 JSON).
	PaymentRequired string `json:"payment_required,omitempty"`
	// Where a challenge is paid (the Link header).
	Link string `json:"link,omitempty"`
	// The settled payment's receipt header (MPP Payment-Receipt or x402
	// PAYMENT-RESPONSE).
	PaymentReceipt string          `json:"payment_receipt,omitempty"`
	Body           json.RawMessage `json:"body,omitempty"`
}

func buy(cmd *cobra.Command, e *spec.Entry, g *globals.Globals) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, buyWait)
	defer cancel()
	values, err := readData(cmd)
	if err != nil {
		return err
	}
	if cmd.Flags().Changed("amount") {
		values["amount"] = cmd.Flags().Lookup("amount").Value.String()
	}
	// the company a keyless purchase is invoiced to, where the flags give it
	var company []param
	for _, p := range params(e) {
		if p.name != "amount" {
			company = append(company, p)
		}
	}
	given, err := collect(cmd, company)
	if err != nil {
		return err
	}
	for k, v := range given {
		if _, set := values[k]; !set || cmd.Flags().Changed(kebab(k)) {
			values[k] = v
		}
	}
	credential, err := paymentSecret(cmd, "credential", credentialEnv)
	if err != nil {
		return err
	}
	signature, err := paymentSecret(cmd, "payment-signature", signatureEnv)
	if err != nil {
		return err
	}
	// either may come in --data too: a header, never a body field
	for name, to := range map[string]*string{"credential": &credential, "payment_signature": &signature} {
		if v, given := values[name]; given {
			delete(values, name)
			if *to == "" && v != nil {
				*to = fmt.Sprint(v)
			}
		}
	}
	if credential != "" && signature != "" {
		return fmt.Errorf("send --credential or --payment-signature, not both")
	}
	var body io.Reader
	if len(values) > 0 {
		b, err := json.Marshal(values)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	base := g.Base()
	if base == "" {
		base = "https://api.widar.com"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+e.API.Path, body)
	if err != nil {
		return redact.Error(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	key, _, err := g.CredentialFor(ctx, globals.KeyOptional)
	if err != nil {
		return err
	}
	// a full or keys-scope key: the credit lands in its workspace; none
	// makes an agent workspace
	if globals.IsKey(key) {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if credential != "" {
		if !strings.HasPrefix(credential, "Payment ") {
			credential = "Payment " + credential
		}
		req.Header.Set("Payment-Authorization", credential)
	}
	if signature != "" {
		req.Header.Set("PAYMENT-SIGNATURE", signature)
	}
	req.Header.Set("User-Agent", "widar-cli/"+buildinfo.Version)
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach the API: %w", redact.Error(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return redact.Error(err)
	}
	out := bought{
		Status:          resp.StatusCode,
		Challenges:      resp.Header.Values("WWW-Authenticate"),
		PaymentRequired: resp.Header.Get("PAYMENT-REQUIRED"),
		Link:            resp.Header.Get("Link"),
		PaymentReceipt:  firstOf(resp.Header.Get("Payment-Receipt"), resp.Header.Get("PAYMENT-RESPONSE")),
	}
	if json.Valid(raw) {
		out.Body = raw
	}
	// The first call's 402 is the offer, the command's answer; a 402 to a
	// credential is a refusal, with fresh challenges to pay instead.
	offered := resp.StatusCode == http.StatusPaymentRequired && credential == "" && signature == ""
	if err := output.Value(cmd.OutOrStdout(), out); err != nil {
		return err
	}
	if resp.StatusCode/100 == 2 || offered {
		return nil
	}
	return fmt.Errorf("%d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
