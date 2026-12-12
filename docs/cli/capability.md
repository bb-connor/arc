# `chio capability present` and `chio capability prove`

`TODO(pq-code)`: cards a8a-6 and a8i-2 specify these commands. They are
specified and not yet shipped.

These two commands let a shell script call a route that `chio api protect`
or the sidecar guards. The group is `capability` because `chio proof`
already names bundle verification (see `proof-verify.md`).

## `chio capability present`

```
chio capability present --url <base> --token-file <path> \
  --subject-seed-file <path> --replay-authority-file <path> \
  [--transport-bearer-file <path>]
```

The command presents the token once to `POST <base>/v1/capabilities/present`.
The body is `{"capability": <token>, "caller_proof": "<proof>"}`. The
command prints the capability handle, `caph1.` followed by 64 lowercase hex
characters.

### Transport authentication

`--transport-bearer-file <path>` is optional on both commands. When it is
given, the command sends `Authorization: Bearer <file contents, trimmed>` on
every request it makes; when it is absent, no such header is sent. Use it when
the Chio listener sits behind platform authentication, such as a Cloud Run IAM
invoker token. It authenticates the hop to the platform only, proves nothing
to Chio, and is not part of what a proof binds.

The value comes from a file only. There is no argument form and no
environment variable for the value or the path. An empty file, or a file with
more than one line, is refused before any request. Neither command has a
general header option.

The request you send afterwards with the two handles is your own (curl or an
SDK), so it must carry the same platform bearer itself. `TODO(pq-code)`:
specified in card a8a-6 and not built.

## `chio capability prove`

```
chio capability prove --url <request url> --method <METHOD> \
  [--body-file <path>] --token-file <path> \
  --subject-seed-file <path> --replay-authority-file <path> \
  [--transport-bearer-file <path>]
```

The command signs one subject proof for the request and sends it to
`POST /v1/proofs/present`. It prints a proof handle, `prfh1.` followed by 64
lowercase hex characters, 70 characters in all. The proof handle is single
use and lives at most 60 seconds. It is bound to the method, path, query and
body digest, so `--url`, `--method` and `--body-file` must match the request
exactly. A proof is accepted only for a capability that the same subject key
has already presented to that process.

## Replay authority

Both commands need the deployment's proof replay authority. Pass it with
`--replay-authority-file`, or set `CHIO_DPOP_REPLAY_AUTHORITY_FILE`. There is
no default, and the commands never fetch it. A client compares its value
with `GET /v1/proofs/authority` and refuses on any difference.

## Use in a script

Present once. Then run `prove` once, directly before each request.

```sh
HANDLE=$(chio capability present --url https://api.example.test \
  --token-file capability.json --subject-seed-file subject.seed \
  --replay-authority-file replay-authority.txt)

PROOF=$(chio capability prove --url https://api.example.test/v1/quote \
  --method POST --body-file quote.json --token-file capability.json \
  --subject-seed-file subject.seed --replay-authority-file replay-authority.txt)
curl -sS -X POST https://api.example.test/v1/quote \
  -H "X-Chio-Capability: $HANDLE" \
  -H "x-chio-proof-handle: $PROOF" \
  -H 'Content-Type: application/json' --data-binary @quote.json
```

Handles are per process, so run the sidecar as exactly one replica for the
alpha. `chio api protect` refuses to start with more than one declared replica
until a PostgreSQL handle store exists. Declaring fewer replicas than are
actually running allows proof replay. `TODO(pq-code)`: card a8n specifies the
replica check. It is specified and not built.

The normative route text is `spec/HTTP-SUBSTRATE.md` section 6.1.
