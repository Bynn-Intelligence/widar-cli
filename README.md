# widar CLI

widar from your terminal, a script or a pipeline. Mark files with an invisible watermark and a signed C2PA credential, verify files, request and renew free C2PA certificates, and do everything else the console does: `widar <resource> <verb>`, answering the API's own JSON.

## Install

macOS and Linux, with Homebrew:

```bash
brew install --cask bynn-intelligence/bynn/widar
```

Any macOS or Linux machine, checked against the release's checksums:

```bash
curl -fsSL https://raw.githubusercontent.com/Bynn-Intelligence/widar-cli/main/install.sh | sh
```

It installs into `/usr/local/bin` when it can write there, else into `~/.local/bin`; `WIDAR_INSTALL_DIR` chooses another folder.

Windows, with Scoop:

```powershell
scoop bucket add bynn https://github.com/Bynn-Intelligence/scoop-bynn
scoop install widar
```

With Go 1.25 or later: `go install github.com/Bynn-Intelligence/widar-cli/cmd/widar@latest`. Every release, with its checksums, is on this repository's releases page.

## Sign in

```bash
widar login
widar auth status
```

Your browser opens widar's sign-in: choose the workspace and say yes, and the CLI acts as you there, with your role. The sign-in is kept in your system's keychain and renewed by itself. A key works too, for scripts and servers: the CLI reads it from `WIDAR_API_KEY`, else `WIDAR_TOKEN` (an AI agent's token). A key is never a flag, so it stays out of your shell history. A test key (`wd_test_`) works in test mode, where nothing is billed.

## Mark a file

```bash
widar markings create photo.png --system sys_0193f6b8e1a47c2d
```

The file is sent exactly as it is and comes back marked, signed and timestamped, saved beside it as `photo.marked.png` (never over a file already there; `--output <path>` chooses where, `--output -` writes to stdout). The command prints what was saved and the ids of the mark record, the credential and the timestamp:

```json
{
  "saved": "photo.marked.png",
  "content_type": "image/png",
  "byte_size": 482113,
  "mark_id": "mrk_0193f6b8e1a47c2d",
  "manifest_id": "mft_0193f6b8e1a47c2d",
  "timestamp_id": "tst_0193f6b8e1a47c2d",
  "delivery": "embedded",
  "request_id": "req_0193f6b8e1a47c2d"
}
```

- `--delivery external` keeps the credential out of the file: it is saved beside it as `photo.marked.c2pa`. `hosted` and `embedded_and_hosted` publish it at a public address, printed as `manifest_url`.
- Images, audio, video, PDF, Office and OpenDocument files, EPUB, plain text and Markdown are taken. A format that carries no watermark takes the signed credential alone, and says so in `watermark` and `watermark_reason`.
- Several files are marked one call each: `widar markings create *.png --system sys_... --parallel 4`. A refusal no other file would pass, or two failures in a row, stops the run; the files not sent are listed as skipped.
- A long audio or video file is uploaded first and marked by a job: `widar uploads create talk.mp4 --purpose marking`, then `widar markings create --system sys_... --upload upl_...`.

widar never keeps your files: only a record of what was marked (hashes and metadata).

## Verify a file

```bash
widar verify clip.mp4
widar verify --url https://example.com/photo.jpg
widar verify --text "A paragraph to check."
```

The answer lists what was found: a widar watermark, a C2PA credential, who signed it and when. No mark found never means made by a person. A verify page checks with no key: `widar verify-pages check <slug> <file>`.

## Certificates

```bash
widar domains create example.com
widar certificates request sys_0193f6b8e1a47c2d --domain example.com
widar certificates renew --all
```

Certificates are free, valid 60 days and renewed every 30. `certificates request` makes an ECDSA P-384 key on this machine, writes it to `example.com.key` with mode 0600, and sends only a certificate request: the private key never leaves the machine and is never a flag. `--key-location widar_key_store` lets widar make and keep the key instead; `--csr` sends a request you made yourself. The public log of every certificate widar issued is `widar certificate-log list`.

## Every command

`widar <resource> --help` lists a resource's commands, and `widar <resource> <verb> --help` a command's arguments, flags and docs link. An id in the path is an argument; every other parameter is a flag with hyphens (`content_type` is `--content-type`); `--data @params.json` sends them all at once. The output is the API's JSON exactly as it was sent; a refusal prints the API's error and exits with `1`. Calls are tried again after a `429`, a `5xx` or a lost connection, a capped number of times, with the same idempotency key, so a write never runs twice.

## Documentation

The CLI's page: https://widar.com/docs/cli. Every command is on its resource's page at https://widar.com/docs, beside its API call and MCP tool.

## Support

Write to support@widar.com, with the request id the error printed. Report a security issue to security@widar.com, as `SECURITY.md` says.

## Licence

Apache-2.0. See `LICENSE`.
