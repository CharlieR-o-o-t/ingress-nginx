# Controller -> NGINX golden tests

`TestGoldenDataPlane` (`../../golden_test.go`) pins everything the controller
hands to NGINX today, so that later changes (the control plane / data plane
split, an NGINX bump) can be shown not to change it.

Each fixture directory holds:

- `input.yaml`: Kubernetes objects added on top of `common.yaml`. An object
  with the same kind/namespace/name replaces the common one; data of the
  controller ConfigMap `ingress-nginx/ingress-nginx-controller` is merged key
  by key. Controller flags (default certificate, default backend, tcp/udp
  ConfigMaps) are set per fixture in `goldenFixtures`.
- `golden/`: the recorded output.

The objects go into a fake clientset and through the real code: `store.New`
and its informers and annotation parsers, then `syncIngress` -> `OnUpdate`
(template, Lua and OpenTelemetry config, `nginx -t`, write, reload) ->
`configureDynamically`. Only the nginx binary is replaced (a recorder behind
the existing `NginxExecTester` interface), and the Lua endpoints are a recorder
listening on the real ports 10246 (HTTP) and 10247 (stream socket).

## Golden files

| File | What leaves the controller |
| --- | --- |
| `nginx.conf` | rendered configuration written to `/etc/nginx/nginx.conf` |
| `lua-cfg.json` | `/etc/nginx/lua/cfg.json`, the general Lua settings |
| `post-configuration-backends.json` | body of `POST /configuration/backends` |
| `post-configuration-servers.json` | body of `POST /configuration/servers` (certificates by UID, hostname -> UID) |
| `stream-configuration.json` | payload sent to the stream socket (TCP/UDP services) |
| `calls.txt` | `nginx -t`, `nginx -s reload`, the POSTs and the stream send, in order |
| `files.txt` | every file the controller wrote: path, mode, size and sha256 |

The controller does not send `POST /configuration/general`: Lua reads
`cfg.json` instead. `calls.txt` states that explicitly.

The test also checks that the content validated with `nginx -t` is byte for
byte the `nginx.conf` that is written and reloaded.

## Normalisations

Applied to every recorded artefact (`normalise` in the test), nothing else:

1. **Test root prefix.** The controller writes to a temporary directory
   (`cfgPath`, `luaCfgPath`, `file.DefaultSSLDirectory`, `auth.AuthDirectory`,
   `$TMPDIR` and the `opentelemetry-config` path are redirected there). The
   prefix is removed, so paths read as in production (`/etc/nginx/nginx.conf`,
   `/etc/ingress-controller/ssl/...`).
2. **`nginx -t` temp file name.** `os.CreateTemp` adds a random suffix:
   `/tmp/nginx/nginx-cfg<random>`.
3. **`# Configuration checksum:`** in `nginx.conf` becomes `<checksum>`. It is a
   hash of the whole configuration, including the certificate file paths under
   the test root, so it changes on every run.
4. **`backlog=`** in `listen` directives becomes `<somaxconn>`: it is read from
   `/proc/sys/net/core/somaxconn` of the host.
5. **JSON layout.** JSON artefacts are re-indented with `json.Indent`
   (whitespace only; key order and values are untouched). The stream socket
   payload is split, not trimmed: the JSON document goes to
   `stream-configuration.json`, and the bytes after it (the `"\r\n"`
   terminator Lua reads up to) are written verbatim into the `SEND` line of
   `calls.txt`.
6. **Ports** in `calls.txt` are written as `<status-port>` / `<stream-port>`.

Inputs pinned instead of normalised (in `common.yaml` and the test):

- `worker-processes`, `max-worker-open-files`: the defaults come from
  `runtime.NumCPU` and `RLIMIT_NOFILE`.
- `disable-ipv6-dns`: the default depends on IPv6 support of the host.
- Resolver (`10.96.0.10`) and `isIPV6Enabled=false`: read from the host in
  `NewNGINXController`.
- The fake (catch-all) certificate is built from `certs/fake.*` instead of
  `ssl.GetFakeSSLCert`, which generates a new key on every start.
- Certificates in `certs/` are static test material valid until 2126 (CA
  `ca.crt`; `server.crt` for `tls.example.com` and `auth-tls.example.com`;
  `default.crt` for `default.example.com`). No private key of the CA is kept.

## Regenerate

```console
go test ./internal/ingress/controller/ -run TestGoldenDataPlane -update
```

Review the diff of `testdata/golden/*/golden` before committing it: any change
there is a change of what NGINX receives.

## Not covered

- Process start (`nginx` without arguments) and `nginx -s quit` on shutdown.
- `--enable-ssl-passthrough`, `ssl-session-ticket-key`
  (`/etc/ingress-controller/tickets.key`), `ssl-dh-param`, CRLs, GeoIP
  (`internal/nginx/maxmind.go`) downloads, global external auth.
- The admission webhook path (`CheckIngress`, which also runs `nginx -t`).
- Metrics sent by Lua to the controller's socket (that direction is
  NGINX -> controller).
