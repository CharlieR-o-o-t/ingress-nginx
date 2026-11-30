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
`configureDynamically`. The objects are loaded in two phases: everything but
the Ingresses is preloaded, and the Ingresses are created through the client
once the store has applied the controller ConfigMap. Every Ingress is
therefore parsed against the fixture configuration, and the ConfigMap and
Ingress handlers of the store never run at the same time (with everything
preloaded, `go test -race` reports `store.syncIngress` against
`store.setConfig`). Only the nginx binary is replaced: the real
`NginxCommand` runs with `Binary` pointed at a stub script, so the `nginx`
lines in `calls.txt` carry the argv `NginxCommand` builds. The Lua endpoints
are a recorder. It listens on two free ports, opened once for the whole test
so no other process can take them between fixtures: the test points
`nginx.StatusPort` and `nginx.StreamPort` at them, because other packages
tested in parallel bind or probe 10246/10247 (`pkg/flags` fails when 10246 is
taken).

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

## Later syncs

A fixture can list further steps in `goldenFixtures`. Each step starts from
what the first sync left running (`runningConfig`, the files, the recorder),
optionally replaces objects with the ones in `step-<name>.yaml` of the fixture
(and waits until the store has seen them), syncs again and records only what
that sync sends, as `step<N>-<name>-calls.txt` plus the bodies
(`step<N>-<name>-post-*.json`, `step<N>-<name>-stream-configuration.json`).
A step that sends nothing has `# nothing sent to NGINX` in its calls file.
`nginx.conf`, `lua-cfg.json` and `files.txt` are compared with the state
before the step and recorded as `step<N>-<name>-<file>` only when the step
changed them. No step has such a file today: a dynamic-only sync that
rewrote a file would produce one and fail the test.

- `plain-http`: step 2 adds an endpoint to the `echo` EndpointSlice: only
  `POST /configuration/backends`, no `nginx -t`, no reload, no servers POST.
  Step 3 resyncs without changes: nothing is sent.
- `tcp-udp`: step 2 adds an endpoint behind the UDP service: only the stream
  socket send. Step 3 resyncs without changes: nothing is sent.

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
7. **Lua ports.** The free ports the test uses are mapped back to the defaults
   where the controller renders them: `127.0.0.1:<port>` (the `listen`
   directives in `nginx.conf`) and `"status_port"` in `cfg.json`. Only those
   exact strings are replaced; the test fails if the ports are not the
   defaults when it starts.

Inputs pinned instead of normalised (in `common.yaml` and the test):

- `worker-processes`, `max-worker-open-files`: the defaults come from
  `runtime.NumCPU` and `RLIMIT_NOFILE`.
- `disable-ipv6-dns`: the default depends on IPv6 support of the host.
- The process umask is set to `022` for the test: the modes in `files.txt` are
  the controller's modes filtered by it (the CA file is `0644` with `022`,
  `0600` with `077`).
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
- Later syncs other than the two above: a certificate-only change (Secret
  update, servers POST only), an Ingress change that needs a reload, and a
  failing `nginx -t` or Lua POST.
- `--enable-ssl-passthrough`, `ssl-session-ticket-key`
  (`/etc/ingress-controller/tickets.key`), `ssl-dh-param`, CRLs, GeoIP
  (`internal/nginx/maxmind.go`) downloads, global external auth.
- The wiring in `NewNGINXController` and the flag parsing before it. The test
  builds `NGINXController` by hand (listen ports, resolver, monitor batch
  size, internal logger address), and `goldenFakeCertificate` repeats the
  store steps of `ssl.GetFakeSSLCert` with a static key pair. The values match
  the flag defaults today; a change in that wiring does not show up here.
- The admission webhook path (`CheckIngress`, which also runs `nginx -t`).
- Metrics sent by Lua to the controller's socket (that direction is
  NGINX -> controller).
