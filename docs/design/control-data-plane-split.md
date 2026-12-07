# Control plane / data plane split

Status: proposal. Implementation PRs reference this document; they may change
it when the code says otherwise.

Sections 3, 4 and 7 hold the decisions; section 10 is the PR plan; section 12
lists what the owner still has to decide.

## Summary

Today a single pod runs the controller (Kubernetes informers, model, template,
admission webhook, leader election, status) and NGINX with its Lua code. Both
use one ServiceAccount, and its token can read Secrets in every namespace.
Code execution in NGINX gives an attacker that token.

This proposal splits the binary into two parts:

- The **control plane** keeps every Kubernetes API credential and all the logic
  that needs the API. It runs in a platform namespace and serves many data
  planes.
- The **data plane** runs NGINX, Lua and a small Go **agent**. It holds no
  Kubernetes API token. It receives over gRPC with mTLS the configuration of
  its own IngressController, and nothing else.

The user-facing API does not change: Ingress, annotations, ConfigMap keys and
IngressClass stay as they are.

What the agent writes to disk and posts to Lua must stay byte-for-byte what
the controller produces today. The golden tests in
`internal/ingress/controller/testdata/golden/` prove it. The pending specs in
`test/e2e/security/split_plane.go` define the security contract and are
enabled by the split.

## Terms

- **IngressController** is one logical ingress-nginx instance. It has one
  controller class and IngressClass, one controller ConfigMap, optional TCP/UDP
  ConfigMaps, a default certificate and default backend, a publish Service and
  a namespace scope. Today it equals one controller Deployment configured by
  flags. The repo has no object with this name. Section 3.4 defines where its
  settings live after the split.
- **Data plane (DP)** is the pods that serve the traffic of one
  IngressController, each running NGINX and the agent. All of them run under
  one ServiceAccount, which is the IngressController's identity.
- **Control plane (CP)** is the pods that watch the API and produce
  configuration for every registered IngressController.
- **Validator** is the agent binary in a role that only runs `nginx -t` on
  behalf of the admission webhook (section 7).
- **Snapshot** is the full desired state of one IngressController's data
  plane: `nginx.conf`, files and Lua bodies (section 4).

## 1. Problem and threat model

### 1.1 What an attacker in NGINX gets today

Any of these gives an attacker code execution as the NGINX user inside the
controller pod:

- snippet annotations or ConfigMap snippets, where they are allowed;
- an IngressNightmare-class bug, where the configuration fed to `nginx -t` or
  to a reload loads attacker-chosen code;
- a bug in NGINX, a third-party module or the Lua stack;
- a file the attacker controls and NGINX includes.

With that access the attacker gets:

1. **The controller's ServiceAccount token**, mounted at
   `/var/run/secrets/kubernetes.io/serviceaccount/token`. With the chart's
   ClusterRole (`charts/ingress-nginx/templates/clusterrole.yaml`) it can:
   - `list`/`watch` Secrets, ConfigMaps, Pods, Endpoints, Nodes and Namespaces
     cluster-wide;
   - `get`/`list`/`watch` Services, Ingresses and IngressClasses;
   - `update` `ingresses/status`;
   - `create`/`patch` Events.
   The namespaced Role adds Leases. Reading every Secret in the cluster is the
   main loss.
2. **The pod environment**: flags, environment variables and the
   `--maxmind-license-key` value.
3. **Every file the controller wrote**: the TLS keys of every IngressController
   tenant the controller serves, CA bundles, htpasswd files, the session ticket
   key (`/etc/ingress-controller/tickets.key`) and the dhparam file.
4. **The controller process**: the attacker can replace `/etc/nginx/nginx.conf`
   or call the Lua endpoints on `127.0.0.1:10246`, which the controller would
   then reload.

Narrowing RBAC does not remove item 1 (section 11). Namespaces appear
dynamically, so the controller needs cluster-wide watches.
`--watch-namespace-selector` still leaves a cluster-scoped token next to NGINX,
because Namespace and IngressClass reads are cluster-scoped. In a namespaced
install the token still reads every Secret of that namespace, not only the
ones Ingresses reference.

### 1.2 What the attacker must not get after the split

With code execution anywhere in a data plane pod (NGINX, Lua, the agent) the
attacker gets at most:

- the configuration of **that pod's IngressController**: its `nginx.conf`,
  the Secret material its own Ingresses reference (TLS keys, CA, CRL, auth
  files), the data of the ConfigMaps its configuration references (header
  maps, FastCGI params), its Lua bodies and its TCP/UDP endpoints, all
  resolved inside its scope (6.2);
- the agent's mTLS client certificate and its projected token. That token has
  the audience `ingress-nginx-control-plane.<cp-namespace>.svc`, so the
  Kubernetes API server refuses it. Presenting it to the control plane yields
  the same configuration the attacker already holds;
- the pod's own network identity (unchanged; NetworkPolicy is the tool there).

With code execution in a validator's `nginx -t` (7.4) the attacker gets at
most the one candidate it was sent: for a caller the webhook cannot
authenticate, a rendering of the candidate alone in which every object it
references is a placeholder, so nothing of any IngressController's
configuration beyond the non-confidential items 7.4 lists; for an
authenticated API server request, the rendering of the IngressController
whose scope holds the candidate's namespace, which the Ingress author could
already run in that IngressController's data plane (7.4, "What the
validator receives"). It gets neither the validator's token nor its client
key.

The attacker must not get:

- any token the Kubernetes API server accepts (spec 1 in `split_plane.go`);
- any other IngressController's configuration or Secret material (spec 2);
- the data of any Secret, ConfigMap, Service or EndpointSlice outside its
  IngressController's scope, except the objects the administrator names in
  the registry entry (6.2);
- a way to make the control plane run NGINX, `nginx -t` or Lua next to the API
  token (spec 3: no container of the control plane pod can run nginx);
- Secrets that no Ingress of their IngressController references, even in the
  same namespace.

### 1.3 Out of scope

- **A compromised control plane.** It holds the API credentials by design.
  This proposal keeps it small (no nginx, no Lua, no shell in its image) and
  feeds it only Kubernetes objects (the one exception,
  `--enable-ssl-chain-completion`, is limited in 8.3), but does not defend
  against its compromise.
- **Attacks on the traffic of the compromised IngressController itself.** An
  attacker who owns the NGINX of tenant A can read and change tenant A's
  traffic. The split limits the blast radius to A.
- **Lateral movement over the pod network** from a data plane pod. NetworkPolicy
  handles that, and the chart ships one (section 8).
- **Denial of service against the control plane by a registered agent.**
  Rate limits are listed in section 4.8 but are not a security boundary.
- **Bugs in the control plane's pre-authentication surface.** Every tenant
  holds the shared agent client certificate (4.5), so every tenant can reach
  the control plane's TLS and gRPC stack before its token is checked. The
  design keeps that surface small (7.5) but treats it as reachable by
  tenants, not as closed by mTLS.
- **Node-level escapes.**

## 2. Goals and non-goals

### Goals

- G1. No Kubernetes API token in any container of a data plane or validator
  pod. `automountServiceAccountToken: false` is set explicitly. The only
  token is one projected token with the control plane audience (spec 1).
- G2. One control plane serves many IngressControllers in different
  namespaces. Each agent receives only its own IngressController's
  configuration (spec 2).
- G3. The user API is unchanged: Ingress, annotations, ConfigMap keys,
  IngressClass and controller class. Flags keep their meaning where they
  still apply (section 8).
- G4. The golden artefacts stay identical: `nginx.conf`, `cfg.json`, Lua POST
  bodies, the stream payload, `nginx` calls and written files (section 9).
- G5. Reloads and dynamic updates are not slower than today, and their number
  does not change. An endpoints-only change still means one
  `POST /configuration/backends` with no `nginx -t` and no reload.
- G6. The admission webhook can run `nginx -t` again, which it cannot today
  (section 7), without running it next to the API token (spec 3).
- G7. A data plane keeps serving its last configuration while the control
  plane is down, including across a container restart inside the same pod.
  A new data plane pod needs the control plane to become Ready (3.9).
- G8. Every step is reviewable on its own and keeps CI green (section 10).

### Non-goals

- New CRDs in the first version. Section 3.4 explains why, and section 12
  keeps it as an open question.
- A provisioner. The control plane does not create Deployments, Services or
  ServiceAccounts for data planes; the chart or the platform's tooling does.
  This keeps the control plane's RBAC read-mostly.
- Changing the Lua dynamic configuration protocol (full-body POSTs) or the
  template. Both are kept on purpose; a later change can add per-backend
  deltas.
- Gateway API.
- Defending against a compromised control plane (1.3).

## 3. Architecture

### 3.1 Components

```mermaid
flowchart LR
  subgraph platform["platform namespace"]
    CP["control plane pods<br/>(store, model, template,<br/>admission webhook, status,<br/>leader election)<br/>API token: yes, nginx: no"]
    VAL["validator pods<br/>(agent in validator role + nginx -t)<br/>API token: no"]
    SVC[["Service ingress-nginx-control-plane<br/>gRPC :9443 (mTLS)"]]
    WH[["webhook Service :443"]]
  end
  subgraph tenantA["namespace team-a"]
    DPA["data plane pods (IngressController team-a)<br/>agent + nginx + Lua<br/>API token: no"]
    LBA[["LoadBalancer Service"]]
  end
  subgraph tenantB["namespace team-b"]
    DPB["data plane pods (IngressController team-b)"]
  end
  API[("kube-apiserver")]
  CP -- "list/watch, TokenReview,<br/>status, events" --> API
  API -- "AdmissionReview" --> WH --> CP
  DPA -- "Connect (agent dials out)" --> SVC --> CP
  DPB -- "Connect" --> SVC
  VAL -- "Connect (validator role)" --> SVC
  LBA --> DPA
```

Agents and validators always dial the control plane. The control plane never
dials pods, so it needs no egress into tenant namespaces. NetworkPolicy then
only has to allow data plane egress to one Service port.

### 3.2 Which code goes where

| Package / file | Today | Control plane | Data plane agent |
| --- | --- | --- | --- |
| `internal/ingress/controller/store` (informers, `syncIngress`, annotation parsing, `syncSecret`) | controller | yes | no |
| `internal/ingress/annotations/...` | controller | yes | no |
| `internal/ingress/controller/controller.go` (`getConfiguration`, `syncIngress`, `CheckIngress`) | controller | yes | no |
| `internal/ingress/controller/template` (`nginx.tmpl` rendering) | controller | yes | no |
| `nginx.go` `generateTemplate`, `createLuaConfig`, `createOpentelemetryCfg`, the bodies built in `configureBackends`/`configureCertificates`/`updateStreamConfiguration` | controller | yes (builds bytes) | no |
| `nginx.go` `testTemplate`, `OnUpdate` file write + `nginx -s reload`, `Start`/`Stop`/`start` (process), `awaitWorkersReload` | controller | no | yes |
| `nginx.go` the HTTP POSTs to `127.0.0.1:10246` and the TCP send to `:10247` | controller | no | yes |
| `nginx.go` `setupSSLProxy` + `pkg/tcpproxy` (SSL passthrough listener on :443) | controller | no | yes (data path) |
| `internal/ingress/status`, `setupLeaderElection` (`status.go`) | controller | yes | no |
| `internal/admission/controller` (webhook server) | controller | yes | no |
| `internal/ingress/metric/collectors/socket.go` (Lua monitor socket `/tmp/nginx/prometheus-nginx.socket`) | controller | no | yes |
| `collectors/nginx_status.go`, `collectors/process.go` | controller | no | yes |
| `collectors/controller.go` reload/config metrics | controller | split (see 5.5) | split |
| `collectors/admission.go` | controller | yes | no |
| `internal/nginx/maxmind.go` (GeoIP download) | controller (`pkg/flags/flags.go` ~:406) | no | yes, optional (6.4) |
| `internal/net/ssl` PEM/CA/CRL/dhparam handling | controller writes files | builds file content | writes files |
| `internal/ingress/annotations/auth` htpasswd (`dumpSecretAuthFile` ~:247) | written while parsing | builds file content | writes files |
| `checker.go` healthz (`/proc` + `/is-dynamic-lb-initialized`) | controller | own healthz | yes |
| `cmd/nginx/logger.go` (chroot syslog relay) | controller | no | yes |
| `rootfs/etc/nginx/template/nginx.tmpl` | image | image | no (not needed) |
| `rootfs/etc/nginx/lua/` | image | no | image |

`cmd/dataplane/main.go` is a stub left over from an earlier upstream attempt
(upstream PR 8829). It still calls `controller.NewNGINXController`, which needs an API
client, and nothing builds it. It becomes the agent's entry point (PR 6).

### 3.3 Process, pod and container layout

**Control plane pod**: one container, `controller`. The image is distroless
and holds the static Go binary plus `nginx.tmpl`: no shell, no nginx, no Lua.
That satisfies spec 3 by construction and closes the "renamed binary" gap
(9.3). It mounts the API token (normal automount), the agent-server TLS
Secret (created before the Deployment by the bootstrap Job, 4.5) and the
webhook TLS Secret. Two or more replicas, with a PDB.

**Data plane pod**: one container, `controller`. The name is kept so existing
probes, `kubectl logs` habits, dashboards and e2e accessors keep working. In
it, the agent is the entrypoint, under `dumb-init` as today, and starts NGINX
as a child process in its own process group, as
`NGINXController.Start`/`start` do today (`nginx.go` ~:306, ~:433).

Why not a separate agent sidecar? The agent must run `nginx -t`, so it needs
the nginx binary, the modules and the Lua tree anyway. It must signal the
master (`nginx -s reload` reads the pid file), and it must read the Lua
monitor socket and `/proc` for the process collector. A sidecar would need
`shareProcessNamespace` and shared `emptyDir`s for `/etc/nginx`,
`/etc/ingress-controller` and `/tmp/nginx`. With one uid, code in NGINX could
still reach the sidecar's files through `/proc/<pid>/root`, so a sidecar adds
moving parts without adding isolation. Possible later hardening for the data
plane, not part of this proposal: run the agent and the NGINX workers under
different uids and make the token and client key readable only by the agent,
as the validator already does (7.4). The data plane does not need it for the
goals of 1.2: its token and key yield only its own snapshot.

Pod spec of the data plane:

- `automountServiceAccountToken: false` on the pod;
- one projected volume with a single `serviceAccountToken` source: audience
  `ingress-nginx-control-plane.<cp-namespace>.svc`, `expirationSeconds: 3600`,
  mounted read-only at `/var/run/secrets/ingress-nginx/agent`. This is the
  "exactly one projected token for the agent audience" that spec 1 counts;
- the agent client TLS Secret, mounted at `/var/run/secrets/ingress-nginx/tls`;
- `emptyDir`s for the paths the agent writes: one for all of
  `/etc/ingress-controller` (the agent creates `ssl`, `auth` and `telemetry`
  in it at start; `tickets.key` lies directly in that directory and must
  survive a container restart like the other files, 3.9; the GeoIP volume,
  when used, is mounted over `geoip/` inside it, 6.4),
  `/tmp/nginx`, and `/etc/nginx/nginx.conf` plus `/etc/nginx/lua/cfg.json`
  through a writable overlay directory. The exact volume layout is decided in
  PR 7. The image already chowns these directories (`rootfs/Dockerfile`);
- a ServiceAccount without any Role or RoleBinding.

**Validator pod**: the same image as a data plane pod and the same token
layout (no API token, one projected agent token), with the agent started in
`--role=validator` and the hardening of 7.4 (read-only root filesystem,
egress only to the control plane). One difference in the security context:
the validator's agent runs as uid 0 with every capability dropped except
`SETUID`, `SETGID`, `KILL`, `NET_BIND_SERVICE`, `CHOWN`, `DAC_OVERRIDE` and
`FOWNER` (plus `SYS_CHROOT` in a chroot pool), and runs `nginx -t` as
uid 101, so the
process that handles a hostile candidate cannot signal the agent or read its
token and client key (7.4). The data plane keeps today's uid 101 for both.
It serves no traffic: no Service selects it for ports 80/443, and NGINX is
only started as `nginx -t`.

### 3.4 Binding a data plane to its IngressController

The control plane needs, for every IngressController:

- its identity (ServiceAccount namespace and name);
- its class settings: today's `ingressclass.Configuration`, i.e.
  `--controller-class`, `--ingress-class`, `--watch-ingress-without-class`,
  `--ingress-class-by-name`;
- its controller ConfigMap and its TCP/UDP ConfigMaps;
- `--default-ssl-certificate`, `--default-backend-service` and
  `--publish-service` / `--publish-status-address`;
- its namespace scope (`--watch-namespace` / `--watch-namespace-selector`);
- its listen ports, `--enable-ssl-passthrough`, `--maxmind-edition-ids` and
  `--enable-metrics`.

Today these are flags of one process. After the split they become entries of a
**data plane registry** read by the control plane:

```yaml
# ConfigMap ingress-nginx-data-planes in the control plane namespace, key registry.yaml
apiVersion: ingress-nginx.k8s.io/registry/v1   # file format version, not an API resource
ingressControllers:
  - name: team-a
    identity:
      serviceAccount: team-a/ingress-nginx      # namespace/name; namespace + SA name is the identity
    class:
      controller: example.com/ingress-nginx-team-a
      ingressClass: team-a                       # --ingress-class
      watchWithoutClass: false
      byName: false
    scope:
      namespaces: [team-a]                       # and/or
      namespaceSelector: "tenant=team-a"
    configMap: team-a/ingress-nginx-controller
    tcpServices: team-a/tcp-services             # optional
    udpServices: ""                              # optional
    defaultSSLCertificate: team-a/wildcard-tls   # optional; may be outside scope only here
    defaultBackendService: ""                    # optional
    publishService: team-a/ingress-nginx-controller
    podSelector: "app.kubernetes.io/instance=team-a"   # status addresses (3.9)
    listenPorts: {http: 80, https: 443, default: 8181, sslProxy: 442, health: 10254}
    sslPassthrough: false
    metrics: true
    maxmindEditionIDs: []
    validators: default                          # name of a validator pool (section 7)
validatorPools:
  - name: default
    serviceAccounts: [ingress-nginx/ingress-nginx-validator]
    chroot: false                                # validators must report the same (7.4)
```

Rules:

- Only the platform administrator writes the registry. It lives in the control
  plane namespace, which tenants cannot write. Nothing the agent sends (its
  hello, labels, pod annotations) can add an entry or widen a scope.
- An identity maps to at most one IngressController, and no Ingress can be
  matched by the class settings of two entries. `store.GetIngressClass`
  matches an Ingress three ways (`store.go` ~:1066): by
  `spec.ingressClassName` (then by the IngressClass's `spec.controller`, or
  by its name when `byName` is set), by the `kubernetes.io/ingress.class`
  annotation against `ingressClass`, and, with `watchWithoutClass`, any
  Ingress without a class. So across all entries, the implicit one included:
  `class.controller` values are unique, `class.ingressClass` values are
  unique (this covers both the annotation and the `byName` match), and at
  most one entry sets `watchWithoutClass: true`. The control plane rejects a
  registry that breaks any of these rules and keeps the previous one, with an
  event and a metric. One collision depends on cluster objects, not on the
  registry: a `byName` entry whose `ingressClass` names an IngressClass whose
  `spec.controller` is another entry's `class.controller`. IngressClasses
  change after the registry is loaded, so the control plane checks this on
  every IngressClass event; such an IngressClass is served by neither entry
  (its Ingresses are treated as unmatched) and gets a Warning Event until
  the administrator resolves it.
- **Single IngressController installs** (what the upstream chart does today)
  need no registry. The control plane builds one implicit entry from today's
  flags, and the data plane's ServiceAccount comes from a new flag,
  `--data-plane-service-account` (namespace/name; the chart sets it). Every
  flag in the list above keeps its meaning.
- Each entry is reloaded on change. Removing an entry closes that identity's
  streams. Its data plane keeps serving its last configuration but gets no
  updates.
- **Trust boundary of an identity.** Whoever can run a pod under the entry's
  ServiceAccount in the data plane namespace (or create
  `serviceaccounts/token` for it and bind the token to a pod there) and read
  the agent TLS Secret in that namespace receives the full snapshot: every
  TLS key the IngressController serves, including Secrets from the other
  namespaces of its `scope` and the administrator-chosen
  `defaultSSLCertificate`. When `scope` is wider than the data plane's own
  namespace, this is a privilege the namespace's admins did not have before.
  The administrator should put the data plane in a namespace whose admins
  may see everything in the scope, or keep the scope to that namespace. The
  chart documentation says the same.

Why not a CRD? A registry ConfigMap is enough to ship and prove the split,
adds no API that would need versioning, and maps one-to-one onto the existing
flags. A CRD (`IngressController`, cluster-scoped) is the natural next step if
tenants should see their own status there. That is open question 1.

Why not `IngressClass.spec.parameters`? Parameters may point to a namespaced
object, and the IngressClass is admin-owned, but the referenced object would
live in the tenant namespace. The tenant could then edit their own scope. The
identity and scope must be authored where tenants cannot write.

### 3.5 Control plane internals: one pipeline per IngressController

`store.New` (`store.go` ~:250) is single-instance. It takes one
`ingressclass.Configuration`, one ConfigMap, one namespace and one namespace
selector, builds its own informer factories (~:318-362), parses annotations
against its one backend configuration and filters by class at event time
(~:400-560). Several package globals are per-process: `cfgPath`, `luaCfgPath`,
`file.DefaultSSLDirectory`, `auth.AuthDirectory`, `nginx.StatusPort`,
`nginx.StreamPort`, `nginx.MaxmindEditionIDs` / `nginx.MaxmindEditionFiles`,
`k8s.IngressPodDetails`, `k8s.IngressNodeDetails`, and the annotation
parser's `parser.AnnotationsPrefix` and `parser.EnableAnnotationValidation`.

The control plane keeps the parsing semantics by running **one
store/model/render pipeline per IngressController**:

- **Shared informer caches.** One cache each for Ingress, IngressClass,
  Service, EndpointSlice, Secret, ConfigMap and Namespace, scoped to the
  union of all entries' scopes (cluster-wide if any entry uses a selector).
  Raw objects are cached once.
- **A per-IngressController view** implementing `store.Storer`. It holds its
  own `ingressclass.Configuration`, controller ConfigMap (`backendConfig`),
  namespace filter, parsed-annotation cache, SSL store and secret-to-ingress
  map, and registers its own event handlers on the shared informers. In
  practice it is today's `k8sStore` with its informer construction lifted
  out. Its object getters are scoped to the entry (6.2).
- **A per-IngressController sync queue** with its own rate limiter
  (`--sync-rate-limit`), and its rendered state as maps keyed by render key:
  `runningConfig` per zone, rendering and last snapshot per (zone, facts
  hash) (3.6).
- **Per-IngressController values in place of globals:** the pod details for
  events and status, the fake certificate (3.7), the GeoIP edition list and
  the host facts with the zone (3.6).
- **Control-plane-wide in v1:** `--annotations-prefix` and
  `--enable-annotation-validation` stay process globals of the parser and
  apply to every entry; the registry has no field for them. Making them per
  entry means threading them through every parser, which is not needed to
  ship the split (open question 10).

Memory: the raw objects are cached once, so N IngressControllers cost one
copy of the cluster objects plus N parsed views, instead of N copies of both.
This is an expectation, not a measurement; PR 10 measures it.

The refactor of `store.New` is the riskiest change in the plan. It therefore
comes after the single-IngressController split works end to end (section 10,
PR 10). Until then the control plane runs exactly one view, today's store
unchanged.

### 3.6 Host facts

Rendering today reads facts about the host it runs on, and the golden README
pins them because of that:

| Fact | Where it is read today |
| --- | --- |
| CPU count (cgroup-aware) for `worker-processes` | `config.go` ~:844, `template/configmap.go` ~:403 via `pkg/util/runtime.NumCPU` |
| `RLIMIT_NOFILE` for `max-worker-open-files` | `rlimitMaxNumFiles` (`util.go` ~:90), used in `generateTemplate` ~:540 |
| `net.core.somaxconn` for `backlog=` | `sysctlSomaxconn` (`util.go` ~:79) |
| IPv6 support | `ing_net.IsIPv6Enabled()` in `NewNGINXController`, and again in `ReadConfig` (`template/configmap.go` ~:450), which sets `DisableIpv6DNS` from it unconditionally while the store parses the controller ConfigMap; after the split that runs in the control plane, so rendering overrides `DisableIpv6DNS` on its per-key copy of the backend configuration with `!facts.ipv6`, the same way it handles GeoIP below |
| resolvers | `dns.GetSystemNameServers()` (`/etc/resolv.conf`) in `NewNGINXController` |
| chroot | `os.Stat("/chroot")` in `cmd/nginx/main.go` ~:152 |
| syslog relay address (chroot) | `--internal-logger-address`, rendered as `syslog:server=<address>` for the default access and error log paths in `generateTemplate` (`nginx.go` ~:600-607); the relay itself (`cmd/nginx/logger.go`) runs next to NGINX, in the agent; as a fact the control plane accepts only a loopback `host:port` |
| Lua status/stream ports | `nginx.StatusPort`, `nginx.StreamPort` (flags `--status-port`, `--stream-port`) |
| `getenv` template function | `template.go` funcMap: `os.Getenv` of the rendering process |
| GeoIP databases present | `nginx.GeoLite2DBExists` (`maxmind.go` ~:69) fills `MaxmindEditionFiles` from `/etc/ingress-controller/geoip/`; `store.setConfig` turns `use-geoip2` off when they are missing (`store.go` ~:1229) |
| zone of the node | `getIngressPodZone` (`controller.go` ~:152-163) reads `k8s.IngressNodeDetails` labels for topology-aware routing; used for backends, the default backend and TCP/UDP services (`controller.go` ~:542, ~:619, ~:954, ~:1211) |

After the split, the control plane runs elsewhere, so each fact except the
zone is reported by the agent in its `Hello` (4.3), and again in a
`FactsUpdate` when it changes (today only the GeoIP databases can change
after start, 6.4). The control plane treats facts as untrusted input. It
validates ranges, parses IPs and caps lengths, and uses them only to render
that agent's own IngressController. A lying agent can only break its own
configuration.

**The zone is not a reported fact.** The control plane derives it itself:
it already GETs the authenticated pod (4.4 step 3), reads `spec.nodeName`
and takes the node's `topology.kubernetes.io/zone` label (`nodes` `get`,
which today's ClusterRole already grants). Taking it from the `Hello` would
let an agent pick which zone's endpoints it receives; that is not a leak
(the endpoints are its own Services'), but there is no reason to trust it.
`getIngressPodZone` then takes the zone as a parameter instead of reading
the `k8s.IngressNodeDetails` global.

Pods of one data plane normally report the same facts. The control plane
renders once per distinct **render key** and sends each agent the rendering
for its key. Usually there is one key per IngressController.

**Render key.** (IngressController, zone, facts hash), where the zone is
empty unless the view has at least one Service with topology-aware routing
in use (`service.kubernetes.io/topology-mode: auto` or
`trafficDistribution: PreferClose`) and `--enable-topology-aware-routing` is
set. Without topology-aware routing all pods share one model, as today.

**Two levels of state, both maps.** The zone changes the model, not only
the bodies: `getConfiguration` builds `Backends` (and the default backend
and TCP/UDP endpoints) with zone-filtered endpoints (`controller.go` ~:541,
~:618, ~:953, ~:1210), so `pcfg` differs per zone. Facts are not part of
`pcfg` at all. Per IngressController the control plane therefore keeps:

- per zone: `pcfg` from `getConfiguration(ings, zone)` and its own
  `runningConfig`, compared with `Equal` and `IsDynamicConfigurationEnough`
  as today. The Lua bodies are built from this level;
- per (zone, facts hash): the rendered `nginx.conf`, `cfg.json`, files and
  the last snapshot. The template is rendered from this level, with the
  facts of the key.

**Render on a new key.** `syncIngress` today returns early when
`runningConfig.Equal(pcfg)` (`controller.go` ~:205). A new key has no entry
in the maps, so its first sync always renders. When an agent's `Hello` or
`FactsUpdate` names a key that has no rendering, or its pod's zone has no
model, the stream handler enqueues a sync of that IngressController with
the key marked new; the sync builds the missing model and rendering even
when every existing key's `runningConfig` is equal. Keys that no stream has
used for ten minutes are dropped. Facts are untrusted input, so the number
of facts hashes per IngressController is capped (4.8); an agent whose facts
would exceed the cap is refused with `FailedPrecondition` and a Warning
Event, and keeps serving what it has applied.

**GeoIP moves out of the store.** Today `store.setConfig` turns
`use-geoip2` off for the whole view when the databases are missing
(`store.go` ~:1229). A per-key decision cannot live there. The check moves
into rendering: the view keeps the ConfigMap's `UseGeoIP2` as written, and
`generateTemplate` works on a copy of the backend configuration with
`UseGeoIP2` cleared when the key's facts report no databases. In legacy mode
the facts provider reports the local `GeoLite2DBExists()`, so legacy output
is unchanged. `BackendConfigChecksum` does not change with this: it is
computed in `ReadConfig` (`template/configmap.go` ~:477), before today's
flip, so today it already ignores GeoIP presence; the rendered `nginx.conf`,
and with it `reload_key`, differ between keys with and without databases as
they must.

**Cost.** With topology-aware routing in use, one `getConfiguration` per
zone per sync (the annotation parsing is cached in the view; the per-zone
part is the endpoint selection), so an IngressController spread over three
zones costs three models and three backends bodies per change instead of
one. Usually the zone affects only what `IsDynamicConfigurationEnough`
clears, so `nginx.conf`, `reload_key` and the servers body are equal across
zones for equal facts. **Not always:** zone-filtered selection can leave a
zone with no endpoint while others have some (`endpointslices.go`
~:118-170). With `topology-mode: auto` there is no fallback to other zones;
with `trafficDistribution` the fallback applies only when no endpoint, ready
or not, is hinted for the zone, so a zone whose hinted endpoints are all
not ready is also empty. Two places of `getConfiguration` then
change what the template renders: `getStreamServices` drops a TCP/UDP
service with no endpoints (`controller.go` ~:574), which removes its
`server` block, and `getBackendServers` switches a location to its custom
default backend (`location.Backend`, `DefaultBackendUpstreamName`,
~:952-976) when the upstream has no endpoints. That is why the rendering is
kept per (zone, facts hash) and never shared across zones: each zone's
`nginx.conf` and `reload_key` are computed from that zone's model, and a
zone that loses its last endpoint of such a Service reloads only its own
pods, as a single controller in that zone reloads today. The PR 3 test
asserts both cases: equal renderings across zones when every zone has
endpoints, and a differing `nginx.conf` only for the empty zone otherwise.
A second facts hash costs one more template rendering per reload-relevant
change; a second zone costs one more only when its model differs in a
reload-relevant field.

`getenv`: the stock template does not call it, but custom templates may. In
split mode the function reads from an allowlisted map the agent reports
(`POD_NAME`, `POD_NAMESPACE` and variables named by `--template-env`), never
from the control plane's environment. That environment holds nothing secret,
but reading it would be wrong.

### 3.7 The fake certificate

`ssl.GetFakeSSLCert` (`ssl.go` ~:379) generates a new key on every start. With
several control plane replicas, each would render different PEM bytes into
`default-fake-certificate.pem` and into the servers body. An agent that
reconnects to another replica would then see a changed file and body without
any change in the cluster.

Decision: fake certificates are generated once and kept in a Secret in the
control plane namespace (`ingress-nginx-fake-certificates`;
`--fake-certificate-secret` overrides the name), with **one key pair per
IngressController** (keys `<entry>.crt` and `<entry>.key`; the implicit entry
is `default`). A single shared pair would put the same private key into
every tenant's data plane; it is a self-signed catch-all nobody should
trust, but it is still key material shared across IngressControllers, which
1.2 rules out, and per-entry pairs cost nothing.

- The bootstrap Job (4.5) creates the Secret with the implicit entry's pair.
- The leader adds a pair when a registry entry appears and removes it when
  the entry is removed (`update` on that one named Secret).
- Every replica reads the same Secret, so all replicas render the same bytes.

This lives only in split mode. In legacy mode the controller keeps
generating its fake certificate per process, and the pod that runs NGINX
gets no Secret write permission (section 10). The golden tests already use a
static fake certificate (`testdata/golden/certs/fake.*`), so nothing changes
there.

### 3.8 Deployment topologies

**A. Single IngressController** (the upstream chart today). Namespace
`ingress-nginx` holds:

- a control plane Deployment with ClusterRole and Service
  `ingress-nginx-control-plane`;
- a data plane Deployment or DaemonSet named and labelled as today's
  controller, so the LoadBalancer Service selector does not change;
- the validator Deployment;
- the IngressClass `nginx`.

The registry is implicit (flags).

**B. Many IngressControllers, one control plane.**

- The platform namespace holds the control plane, the shared validator pool
  (or none, see section 7) and the registry.
- Each tenant namespace holds a data plane Deployment, its LoadBalancer
  Service, a ServiceAccount without RBAC, the controller ConfigMap and the
  agent TLS Secret (4.5).
- The platform administrator creates each tenant's IngressClass, with
  `spec.controller` set to the tenant's controller class, and its registry
  entry.
- A tenant's Ingresses name their IngressClass as today.

**C. Mixed.** One registry entry serves the "shared" IngressClass from the
platform namespace; tenant entries serve their own classes.

### 3.9 Leader election and high availability

**Control plane.**

- **Every replica** serves gRPC and the admission webhook. Both are computed
  from the replica's own informer caches, the way two controller replicas
  each sync today.
- **Two Leases** in the control plane namespace, each with one leader among
  the replicas:
  - the **status Lease** (`--election-id`, today's name): Ingress status
    updates for every IngressController (the status syncer from
    `internal/ingress/status`, one per entry) and the `OnStartedLeading`
    metrics. During migration legacy pods compete for it too (8.5);
  - the **control plane Lease** (`<election-id>-control-plane`): renewing
    the agent TLS material, distributing the client Secret to data plane
    namespaces and adding per-entry fake certificates (3.7, 4.5). Only
    control plane replicas hold it, so these duties run while a legacy pod
    holds the status Lease.
- Today each controller instance elects its own leader. One status Lease
  for all entries replaces that: status writes are cheap, and one writer per
  Ingress avoids two replicas fighting over it.

**Status addresses.** Today, without `--publish-service`, `runningAddresses`
(`status.go` ~:183) lists the controller's own pods by the labels of
`k8s.IngressPodDetails`. The control plane does the same per
IngressController from the API, not from its own streams (the leader may hold
no stream of that IngressController): it lists the data plane pods in the
entry's namespace by the entry's `podSelector` (a registry field; for the
implicit entry, the chart's controller labels, as today) and needs `pods`
`list` in those namespaces. `--update-status-on-shutdown` clears the status
when that list has no running pod left.

**Data plane.** Pods are independent: each holds a stream to some control
plane replica, chosen by the Service. Any number of replicas, HPA and
DaemonSet work as today.

**Control plane down** (G7):

- A running data plane pod keeps NGINX and its last applied configuration
  and stays Ready. The agent retries with exponential backoff and jitter
  (1 s to 30 s).
- Endpoint changes are not propagated during the outage. Upstreams can go
  stale, and the Lua balancer's `proxy_next_upstream` handling masks some of
  that. Today a controller crash restarts the container, and NGINX with it;
  after the split, NGINX survives a control plane outage, so availability
  improves.
- A **new** data plane pod (empty `emptyDir`s) has no configuration and stays
  not Ready until it has applied its first snapshot. That is the safe choice:
  it receives no traffic. Liveness does not depend on a snapshot (5.1), so
  the kubelet does not restart it in a loop while it waits.
- The agent cannot restart on its own while NGINX keeps running: it is the
  direct child of `dumb-init` (`rootfs/Dockerfile` `ENTRYPOINT`), so when it
  exits the container exits and NGINX with it. What does happen is a
  **container restart inside the same pod** (agent crash, OOM kill, a failed
  liveness probe). The `emptyDir`s then still hold the files of the last
  applied snapshot, but step 0 of 4.6 overwrites `/etc/nginx/nginx.conf`
  with the image's minimal file at every start. The agent therefore keeps
  the last applied snapshot's manifest, its rendered `nginx.conf` and its
  three Lua bodies in the same `emptyDir` (`/tmp/nginx/applied/`), next to the PEM files that already hold the same
  Secret material, so nothing new outlives the pod. On a container restart
  the agent starts NGINX as on a fresh pod (4.6 step 0), applies that
  persisted snapshot as its first apply (`nginx -t`, reload, the three POSTs),
  becomes Ready and reports it in `AppliedState` when it connects. If the
  control plane is up, it then sends its current snapshot, which is a no-op
  when nothing changed. A container restart therefore does not need the
  control plane; a new pod does (open question 8). The persisted state is
  checked against its own hashes, and a mismatch is treated as "no state".

## 4. Protocol

### 4.1 Shape

There is one gRPC service. The agent opens one bidirectional stream per process
and fetches large blobs separately. The design borrows from NGF and nginx-agent
v3 (overview of files with hashes, chunked fetch, the agent dials the control
plane, a status reply per apply). It differs from NGF in one way: the dynamic
configuration is ingress-nginx's own Lua bodies, not an NGINX Plus API.

```proto
syntax = "proto3";
package ingress_nginx.dataplane.v1;   // pkg/apis/dataplane/v1 (new)

service ControlPlane {
  // One long-lived stream per agent process. The first AgentMessage is Hello.
  rpc Connect(stream AgentMessage) returns (stream ControlMessage);
  // Content of blobs the agent does not hold yet, by sha256, in chunks.
  rpc GetBlobs(GetBlobsRequest) returns (stream BlobChunk);
}

message AgentMessage {
  oneof msg {
    Hello hello = 1;
    ApplyResult apply_result = 2;
    ValidateResult validate_result = 3;
    FactsUpdate facts_update = 4;
  }
}

message Hello {
  uint32 protocol_version = 1;      // major; the control plane refuses unknown majors
  string agent_version = 2;         // build version of the data plane image
  Role role = 3;                    // AGENT or VALIDATOR
  HostFacts facts = 4;
  AppliedState applied = 5;         // what this pod holds now (empty on a fresh pod)
}

message HostFacts {
  int32 num_cpu = 1;
  int64 rlimit_nofile = 2;
  int32 somaxconn = 3;
  bool ipv6 = 4;
  repeated string nameservers = 5;
  bool chroot = 6;
  int32 status_port = 7;            // Lua status/configuration port (10246)
  int32 stream_port = 8;            // Lua stream configuration port (10247)
  map<string, string> template_env = 9;
  repeated string geoip_databases = 10;  // edition files present in /etc/ingress-controller/geoip (6.4)
  string internal_logger_address = 11;   // chroot only: the agent's syslog relay (--internal-logger-address), rendered into access_log/error_log
  // No zone: the control plane derives it from the pod's node (3.6).
}

message FactsUpdate {
  HostFacts facts = 1;              // full set; sent when a fact changes after Hello
}

message AppliedState {
  string snapshot_id = 1;
  string reload_key = 2;
  bytes backends_sha256 = 3;
  bytes servers_sha256 = 4;
  bytes stream_sha256 = 5;
  bool nginx_running = 6;
  bool restored = 7;                // applied from the persisted state on container start (3.9, 5.5)
  google.protobuf.Timestamp restored_at = 8;
}

message ControlMessage {
  oneof msg {
    Snapshot snapshot = 1;
    ValidateRequest validate = 2;
  }
}

message Blob {
  bytes sha256 = 1;
  uint64 size = 2;
  bytes inline = 3;                 // set when size <= inline limit (default 256 KiB)
}

message File {
  string path = 1;                  // absolute, under an allowlisted root
  uint32 mode = 2;                  // as the controller sets it today: 0700 (file.ReadWriteByUser) or 0644 (CA/CRL), see files.txt
  Blob content = 3;
  bool secret = 4;                  // derived from a Secret: replaced by placeholders for validators
}

message Snapshot {
  string id = 1;                    // sha256 over all fields below
  string reload_key = 2;            // see 4.6
  Blob nginx_conf = 3;              // /etc/nginx/nginx.conf
  repeated File files = 4;          // cfg.json, opentelemetry.toml, PEMs, CA, CRL, auth, tickets.key, dhparam
  Blob lua_backends = 5;            // body of POST /configuration/backends
  Blob lua_servers = 6;             // body of POST /configuration/servers
  Blob stream = 7;                  // JSON sent to the stream socket; the agent appends "\r\n"
  Runtime runtime = 8;
  Metadata metadata = 9;
  repeated PassthroughBackend passthrough = 10;
}

message Runtime {
  ListenPorts listen_ports = 1;
  bool ssl_passthrough = 2;
  bool use_proxy_protocol = 3;          // for the passthrough listener
  google.protobuf.Duration proxy_protocol_header_timeout = 4;
  int32 dynamic_configuration_retries = 5;
  bool worker_serial_reloads = 6;
  string expected_worker_processes = 7;
}

message Metadata {
  string ingress_controller = 1;        // registry name
  string controller_class = 2;          // metric label controller_class
  repeated string hosts = 3;            // SetHosts
  repeated string ingresses = 4;        // namespace/name, for RemoveMetrics
  string configuration_checksum = 5;    // ConfigSuccess(hash)
  repeated ServerCertificate certificates = 6;  // SSL metrics (5.5)
}

message ServerCertificate {             // one per server with a certificate, as SetSSLInfo iterates today
  string host = 1;                      // server.Hostname only: no aliases, no www-redirects
  string certificate_uid = 2;           // key into the servers body's certificates map
  string secret_name = 3;               // SSLCert.Name
  string namespace = 4;                 // SSLCert.Namespace
  string identifier = 5;                // SSLCert.Identifier(), for RemoveMetrics
}

message ApplyResult {
  string snapshot_id = 1;
  enum Phase { APPLIED = 0; NGINX_TEST_FAILED = 1; RELOAD_FAILED = 2; DYNAMIC_FAILED = 3; BLOB_FAILED = 4; }
  Phase phase = 2;
  string error = 3;
  bytes nginx_output = 4;               // combined output of nginx -t / -s reload, capped (64 KiB)
  bool reloaded = 5;
  google.protobuf.Duration duration = 6;
}

message ValidateRequest {
  string id = 1;
  Blob nginx_conf = 2;
  repeated File files = 3;              // secret files already replaced (section 7)
  google.protobuf.Duration timeout = 4;
}

message ValidateResult {
  string id = 1;
  bool ok = 2;
  bytes nginx_output = 3;               // relayed to the webhook caller, capped at 4 KiB (7.4)
  bool cleanup_ok = 4;                  // every uid-101 process killed and the writable paths wiped (7.4)
}
```

PassthroughBackend, ListenPorts, GetBlobsRequest and BlobChunk are obvious
from `ingress.SSLPassthroughBackend`, `ngx_config.ListenPorts` and NGF's
`GetFileStream` (`file.go` ~:83). The control plane accepts `Hello` and
`FactsUpdate` from both roles, `ValidateResult` only from a validator and
`ApplyResult` only from an agent. A `FactsUpdate` beyond the rate or the
facts-hash cap of 4.8 is refused with `FailedPrecondition` on the stream
(3.6). A validator whose `ValidateResult` has `cleanup_ok: false` gets no
further request on that stream (7.4).

### 4.2 Full snapshot, content by hash

Every snapshot is a **full manifest**: all paths, all hashes and all three Lua
bodies, by hash. Content travels only for hashes the agent does not hold.
Small blobs (up to 256 KiB by default) are inlined when the control plane
knows from `AppliedState` or an earlier ack that the agent lacks them; larger
or missing ones are fetched with `GetBlobs`.

Consequences:

- There are no deltas to get wrong. A reconnect, an agent restart, a switch
  to another control plane replica and a brand-new pod all take the same path.
- The unit of change stays what it is today: the Lua endpoints replace all
  backends, all servers or all streams at once (`configureDynamically`,
  `nginx.go` ~:868). An endpoints-only change re-sends the whole backends
  body, exactly as today's local POST does, but now over the network.
- gRPC's default 4 MiB message limit does not bound configuration size,
  because blobs are chunked (1 MiB chunks). A Secret is at most 1 MiB, but
  the backends body grows with the cluster and can exceed 4 MiB. The control
  plane enables gzip compression on the stream and on `GetBlobs`.
- `Snapshot.id` is a content hash, not a counter. Two control plane replicas
  with the same informer state produce the same id, so a reconnect to another
  replica is a no-op. Ordering comes from the stream: the agent applies
  snapshots in the order received and acks each one. If a snapshot arrives
  while the previous one is still applying, the agent applies only the
  newest.
- A content hash has no order **across streams**. Replicas lag behind the
  API server by different amounts, and every agent reconnects at least once
  an hour (token expiry, 4.4), possibly to a replica that is behind. It then
  applies an older backends body for as long as that replica lags, which a
  single NGINX never sees today. This is accepted: informer lag is normally
  well under a second, the next informer event on that replica sends the
  current state, and the control plane exports the per-replica informer lag
  as a metric. If it proves to matter, a later protocol minor adds the
  highest informer `resourceVersion` the rendering saw, and the agent refuses
  to go backwards for a short window after a reconnect.

### 4.3 Session flow

```mermaid
sequenceDiagram
  participant A as agent (data plane pod)
  participant CP as control plane replica
  participant K as kube-apiserver
  A->>CP: TLS 1.3 handshake, client cert signed by agent CA
  A->>CP: Connect, metadata authorization: Bearer <projected token>
  CP->>K: TokenReview(token, audiences=[ingress-nginx-control-plane.<ns>.svc])
  K-->>CP: authenticated, user system:serviceaccount:team-a:ingress-nginx, extra pod-name/pod-uid
  CP->>K: GET pod team-a/<pod-name> (uid, serviceAccountName, phase)
  CP->>CP: registry lookup (team-a, ingress-nginx) -> IngressController team-a
  A->>CP: Hello(protocol, version, role, facts, applied)
  CP-->>A: Snapshot (manifest; inline blobs the agent lacks)
  A->>CP: GetBlobs(missing hashes) [if any]
  A->>A: write files, nginx -t, reload, POST Lua bodies
  A->>CP: ApplyResult(snapshot id, APPLIED / error, nginx output)
  Note over CP: later: informer event -> resync team-a -> new Snapshot on every team-a stream
```

### 4.4 Identity and authorization

These are the same two credentials NGF uses, with the contract pinned in
`split_plane.go`.

1. **mTLS.** The control plane serves gRPC with
   `ClientAuth: RequireAndVerifyClientCert` and TLS 1.3 minimum, building the
   `tls.Config` per connection from files on disk so rotation needs no
   restart. This is NGF's `buildConfigForClient` (`grpc.go` ~:232, ~:247). The
   client certificate is **shared by all agents**: it keeps anything that is
   not an ingress-nginx agent off the endpoint, but identifies nobody. The
   agent verifies the server certificate against the server CA (4.5), with server name
   `ingress-nginx-control-plane.<cp-namespace>.svc`.
2. **Projected ServiceAccount token.** The audience is exactly
   `ingress-nginx-control-plane.<cp-namespace>.svc` (`agentTokenAudience` in
   the spec). The Service name `ingress-nginx-control-plane` is part of the
   contract. The agent re-reads the token file for every new stream, because
   the kubelet rotates it.

On a new stream the control plane:

1. Runs a `TokenReview` with `spec.audiences` set to its own audience and
   requires `status.authenticated` and that audience in `status.audiences`.
   A token for another control plane (the "wrong audience" case of spec 2)
   fails here.
2. Requires the username `system:serviceaccount:<ns>:<name>`.
3. Requires the bound pod claims `authentication.kubernetes.io/pod-name` and
   `authentication.kubernetes.io/pod-uid` in `status.user.extra`. It GETs the
   pod and requires a matching UID, a matching `spec.serviceAccountName` and
   phase Running, waiting briefly for a pod that is still starting. This is
   NGF's `validateToken` / `waitForBoundPodIdentity`
   (`interceptor.go` ~:142-330), with one difference: NGF falls back to "any
   running pod with this app label" when the claims are missing. This design
   does not; it answers `Unauthenticated`. The pod claims come with bound
   service account tokens (`PodNameKey` / `PodUIDKey` in
   `k8s.io/apiserver/pkg/authentication/serviceaccount/util.go`); the
   `node-name` / `node-uid` claims are the newer ones and are not used. That
   the pod claims are in every TokenReview result on each Kubernetes version
   the chart supports (`kubeVersion: '>=1.21.0-0'`) is an assumption PR 6
   confirms against the support matrix.
4. Looks up (namespace, ServiceAccount) in the registry. With no entry it
   answers `PermissionDenied`. A validator identity must be listed in a
   validator pool and gets the validator role only.
5. Binds the stream to that IngressController. The stream only ever carries
   snapshots built from that IngressController's view. Section 6 says what
   that view may contain.

**No network or stream-count binding.** Requiring the stream's peer address
to equal the pod's IP, or allowing one open stream per pod UID, would aim at
making a token copied out of a pod useless elsewhere. Neither is used:

- they carry no security argument here. A token copied out of a data plane
  pod yields that pod's own snapshot, which the copier already holds (1.2).
  A validator's token cannot be copied by the process that runs a candidate,
  because it runs under another uid and cannot open it (7.4);
- the peer address is not reliable: it is the node IP for every process on
  the node with `hostNetwork`, it is the CNI's host or tunnel address (not
  the node's `InternalIP`) for host-to-Service traffic on common CNIs,
  dual-stack needs `status.podIPs`, and SNAT breaks it entirely;
- a per-pod stream limit is either per replica, which does not bound
  anything, or needs state shared between replicas, which this design
  avoids;
- the spec-2 test client (9.3) runs in the e2e runner with tokens bound to
  pods; with a peer-address rule its own-token case would fail, and with
  "one stream per pod" it would cut the real agent's stream.

What remains is per stream: the token's `exp`, the bound pod's existence
(re-validated on a timer, below), and the rate limits of 4.8. A validator
stream carries at most one request at a time (7.4).

Tokens expire (one hour by default) while streams live longer. The control
plane reads `exp` from the reviewed token and closes the stream with
`Unauthenticated` at expiry, plus jitter of up to five minutes. The agent then
reconnects with the token the kubelet has rotated in the meantime; that is a
reconnect, not a resync, because the hashes match. The control plane also
closes the streams of a pod that is deleted (it re-validates every pod on a
timer) and of a registry entry that is removed.

TokenReview results are cached per token hash until shortly before the
token's `exp`, so a reconnect storm after a control plane rollout does not
turn into a TokenReview storm.

### 4.5 Certificates and rotation

The admission webhook keeps its own certificate. The chart still offers
`kube-webhook-certgen` or cert-manager, so nothing changes for the webhook.

**Certificate profile.** The agent endpoint uses its own PKI, pinned here
rather than inherited from NGF. NGF's `generateCert` (`cmd/gateway/certs.go`
~:112-126) sets no `ExtKeyUsage`, gives the client certificate a DNS SAN and
signs server and client leaves with one CA. Here the client certificate and
its key sit in every data plane namespace and inside every NGINX container,
so with that profile a holder of the client key would be close to presenting
it as a server to another tenant's agent and pushing it a configuration.
Instead:

| | Server leaf | Client leaf |
| --- | --- | --- |
| Signed by | **server CA** | **client CA** (a different CA) |
| `ExtKeyUsage` | `serverAuth` only | `clientAuth` only |
| SAN | DNS `ingress-nginx-control-plane.<ns>.svc` and `.svc.cluster.local` | none; subject CN `ingress-nginx-agent` |
| Key | ECDSA P-256 | ECDSA P-256 |
| Lifetime | 1 year, renewed at 2/3 | 1 year, renewed at 2/3 |
| Trusted by | agents (`RootCAs` = server CA only) | control plane (`ClientCAs` = client CA only) |

Both CAs last ten years, and their keys never leave the control plane
namespace. Go's `crypto/tls` checks the EKU on both sides, so the client
leaf fails as a server certificate twice: wrong CA and wrong EKU. 9.2 tests
both directions.

**Bootstrap: a Helm hook Job, as NGF does.** NGF does not generate the
material in the control plane on start; `cmd/gateway/certs.go` runs in a
pre-install/pre-upgrade hook Job (`charts/nginx-gateway-fabric/templates/certs-job.yaml`)
before the Deployment exists. The webhook's `kube-webhook-certgen` Job works
the same way. Here:

- A pre-install/pre-upgrade hook Job runs the control plane image with the
  `certs` subcommand (no shell needed). If absent, it creates in the control
  plane namespace:
  - `ingress-nginx-control-plane-pki`: both CA certificates and keys;
  - `ingress-nginx-control-plane-tls`: the server leaf and the client CA
    certificate;
  - `ingress-nginx-fake-certificates`: the implicit entry's fake certificate
    (3.7);

  and, for topology A, `ingress-nginx-agent-tls` in the release namespace:
  the client leaf and the server CA certificate. It never overwrites valid
  material, so re-running it on every upgrade is safe.
- **Ownership of `ingress-nginx-agent-tls`.** In topology A the Job creates
  it and is its only creator; neither the chart nor the static manifests
  render that Secret in the release namespace (Helm would refuse to adopt
  an object it did not create). They render only the Role with
  `resourceNames: [ingress-nginx-agent-tls]` that lets the leader renew it.
  The chart renders the `data`-less Secret (below) only in tenant-only
  releases (`dataPlane.controlPlaneAddress`), where no Job runs.
- The control plane Deployment mounts `ingress-nginx-control-plane-tls`
  non-optional. The Secret exists before the first pod is created, so every
  replica, not only the leader, can serve from its first start, and there is
  no leader-creates-what-it-mounts cycle.
- Static manifests (`deploy/static/provider/*`, 8.5) contain the same Job
  as a plain Job. Until it has run, control plane pods wait in
  `ContainerCreating`.
- After bootstrap, the **leader** of the control plane Lease (3.9) renews leaves at two thirds of their
  lifetime and rotates CAs with an overlap bundle (the new CA is added to the
  trust bundles, leaves are re-issued, the old CA is removed one rotation
  later). It only updates the named Secrets above.

**Getting the client Secret into tenant namespaces** (topology B, and
tenant-only releases with `dataPlane.controlPlaneAddress`). NGF copies it per
Gateway with its provisioner (`buildNginxSecrets`, `objects.go` ~:708). We
have no provisioner, and Kubernetes cannot restrict `create` by name, so a
`secrets: create` grant in a tenant namespace would let the control plane
create any Secret there, including ServiceAccount token Secrets. Instead:

- The data plane chart creates the Secret `ingress-nginx-agent-tls`
  **without a `data` field**, with the annotation
  `ingress-nginx.k8s.io/agent-tls: control-plane-managed`, and a Role
  allowing `get`, `watch`, `update` and `patch` on that one `resourceName`,
  bound to the control plane's ServiceAccount.
- The control plane leader fills `data` (client leaf, client key, server CA)
  for every registry entry, watches the named Secret in each entry's
  namespace and refills it whenever it is emptied or stale.
- **GitOps and `helm upgrade`.** A plain upgrade or a GitOps self-heal
  applies a manifest that has no `data`. Both client-side apply (three-way
  merge against `last-applied-configuration`) and server-side apply (field
  ownership) leave fields they do not manage alone, so they do not empty
  the Secret. Replacing the object (`helm upgrade --force`, a GitOps
  "replace" sync option, delete and recreate) does empty it; the leader's
  watch refills it within seconds. The chart does not use Helm `lookup` for
  this, because GitOps renderers run without cluster access.
- While the files are empty or invalid, the agent keeps using the last valid
  client certificate it loaded, and NGINX is not affected either way.

Option: `controlPlane.agentTLS.certManager.enabled`. Two CA Issuers in the
control plane namespace (server CA and client CA) issue both leaves there
with the profile above; the leader distributes the client leaf to tenant
namespaces as above. No Issuer and no CA key is placed in a tenant namespace.

The client certificate stays **shared by all agents**, as the contract in
`split_plane.go` pins it: it keeps anything that is not an ingress-nginx
agent off the endpoint, and identity is the token (4.4). Holding it gives
any tenant access to the control plane's gRPC surface before
authentication; 1.3 and 4.8 cover that.

The agent and the control plane both reload their TLS files per connection.
The kubelet refreshes Secret volumes within about a minute, and the agent
reconnects when its client certificate files change.

**Control plane RBAC.** The complete list is in 8.2.

### 4.6 Who decides reload versus dynamic update

The rule is today's, in the control plane, per IngressController:

- `syncIngress` (`controller.go` ~:185) compares the new `pcfg` with the
  IngressController's `runningConfig`. If they are `Equal`, nothing happens.
  If `IsDynamicConfigurationEnough` (`pkg/util/ingress/ingress.go` ~:117) is
  false, the control plane re-renders `nginx.conf`, `cfg.json` and
  `opentelemetry.toml`.
- The Lua bodies are rebuilt whenever backends, L4 endpoints or servers
  differ, exactly as in `configureDynamically`.

`reload_key` is `sha256(nginx.conf)`. For it to be the same on every control
plane replica, the `# Configuration checksum` line (`nginx.tmpl`:10) must be
deterministic. Today it carries `ConfigurationChecksum = hash(pcfg)` taken at
the moment of the reload, which includes the backends and their endpoints: two
replicas rendering the same reload-relevant state at different moments would
write different lines, and an agent would reload after every reconnect to
another replica. In split mode the line carries a hash of the reload-relevant
part only: `pcfg` with what `IsDynamicConfigurationEnough` clears (backends, L4
endpoints, server certificates) removed, plus the `PemSHA` of
`DefaultSSLCertificate` (tagged `json:"-"`, so `hashstructure` with the json
tag does not see it, while `Configuration.Equal` compares it), plus
`BackendConfigChecksum`. The goldens normalise this line, so they do not
change. The same value feeds the `config_hash` metric.

With that, `nginx.conf` bytes change exactly when a reload-relevant input
changes, and `Snapshot.id` (a hash over the manifest) is equal across replicas
for equal informer state. **Assumptions, proven by tests in the PR that adds
the checksum (section 10):**

- the hash covers every field `Configuration.Equal` compares outside the
  cleared parts: a test mutates each such field and asserts that the
  checksum changes;
- no byte of `nginx.conf` depends on a cleared part. The template is rendered
  from the full `pcfg`, and `buildProxyPass` receives `$all.Backends` and
  reads `backend.SSLPassthrough` (`template.go` ~:753). A test therefore
  mutates everything `IsDynamicConfigurationEnough` clears (backends with
  their endpoints and per-backend settings, L4 endpoints, server
  certificates), re-renders, and asserts identical bytes, not only for
  endpoint changes. Any field the test finds is either moved into the
  hashed part (it then forces a reload, as it must) or removed from the
  template's inputs.

On the agent, NGINX is started the way `Start()` does today, and a snapshot
is applied in today's order:

0. **At container start**, before any snapshot, the agent starts NGINX with
   the image's minimal `nginx.conf` (`rootfs/etc/nginx/nginx.conf`, kept in
   the image at a read-only path and copied to the writable
   `/etc/nginx/nginx.conf` on start), exactly as `NGINXController.Start`
   does (`nginx.go` ~:306). So the first apply of every pod is `nginx -t`
   plus `nginx -s reload`, the first two lines of every recorded `calls.txt`,
   and never a start with the rendered file.
1. Fetch missing blobs and verify every sha256.
2. Write every file whose hash changed: temp file in the same directory, then
   `rename`, with the mode from the manifest. These are the files the store
   writes during parsing today; they are written before `nginx -t`, as now.
   `cfg.json` and `opentelemetry.toml` are also written before `nginx -t`, as
   `OnUpdate` does today (`nginx.go` ~:695-705).
3. If `reload_key` differs from the applied one (on the first apply the
   applied one is empty):
   1. write `nginx.conf` to `$TMPDIR/nginx/nginx-cfg<random>`, the same
      pattern as `testTemplate`, so the golden normalisation still applies;
   2. run `nginx -c <tmp> -t`. On failure: keep the old `nginx.conf`, report
      `NGINX_TEST_FAILED` with the output, and stop;
   3. write `/etc/nginx/nginx.conf`, then run
      `nginx -c /etc/nginx/nginx.conf -s reload`;
   4. with `worker-serial-reloads`, wait for the worker count by reading
      `/proc`, not by `/bin/sh -c "pgrep worker | wc -l"` as
      `awaitWorkersReload` does today (`nginx.go` ~:764).
4. On the first apply after NGINX started, wait one second, as `syncIngress`
   does for `isFirstSync`.
5. POST `/configuration/backends` if its hash changed, send the stream payload
   followed by `"\r\n"` if its hash changed, and POST `/configuration/servers`
   if its hash changed, in that order and with today's backoff
   (`DynamicConfigurationRetries`, factor 1.3).
6. Update the local metrics (5.5), record the applied state and send
   `ApplyResult`.

Two kinds of state are kept apart in the control plane:

- **Rendered state**, per replica, per IngressController and per render key
  (3.6): `runningConfig` per zone and the last snapshot per (zone, facts
  hash). It advances when the replica renders; it does not
  wait for acks, because a replica may hold none, some or all streams of an
  IngressController. This differs from today, where `runningConfig` advances
  only after the Lua POSTs succeeded (`controller.go` ~:270-279), so that the
  next sync retries a failed apply. That retry moves to the agent (below).
- **Apply status**, per pod: the last `ApplyResult` of each stream the replica
  holds, exported as metrics and Events. It never feeds the rendering, so a
  registered (or compromised) agent cannot make the control plane re-render
  by reporting failures. The one input from an agent that does trigger a
  render is a new facts set or zone (3.6), and it only creates a rendering
  for that key, bounded by the cap in 4.8.

**Retries are owned by the agent**, per phase:

- `BLOB_FAILED`, `RELOAD_FAILED` and `DYNAMIC_FAILED` can be transient. The
  agent keeps retrying the newest snapshot it holds, with exponential backoff
  and jitter (1 s to 30 s), until it is applied or a newer snapshot replaces
  it. A `DYNAMIC_FAILED` attempt is one run of today's inner backoff
  (`DynamicConfigurationRetries`, factor 1.3); the next attempt re-posts only
  the bodies whose hash still differs from the applied one. Each failed
  attempt is reported. The snapshot id does not change, so the control plane
  sends nothing and other pods are not involved.
- `NGINX_TEST_FAILED` is deterministic for one image, one set of facts and
  one snapshot, so the agent does not retry the same snapshot. It keeps the
  old configuration and waits for the next snapshot. Today the unadvanced
  `runningConfig` makes every later sync re-run `nginx -t`; after the split
  the next snapshot (the next change of anything in the view) is tested
  again, and it still contains the failing part, because rendered state
  includes it. The outcome is the same; only the repeated `nginx -t` runs on
  syncs with no change disappear. The reload count (G5) is unchanged.

The replica that holds the stream of a failing pod records the error, emits a
Warning `RELOAD` Event on the reporting data plane pod and updates the
IngressController's apply status metric. It does not touch `runningConfig`.
The reload counters themselves are the agent's (5.5). A partial failure (some
pods of one IngressController fail, others apply) is reported per pod: pods
that failed keep their previous configuration and stay Ready, the others run
the new one, and the apply status metric shows the split. `nginx -t` is
deterministic for one image and one set of facts, so a partial failure points
at differing images or facts, and the Event says so.

**Two apply profiles.** The agent library is used by the legacy binary from
PR 4 on (8.1), and some of the split behaviour above is not today's. The
library therefore has two profiles, chosen by the mode, never by the agent:

| | `legacy` profile (in-process, legacy mode) | `split` profile (data plane agent) |
| --- | --- | --- |
| Rendered state advances | on the in-process agent's successful apply, exactly where `runningConfig = pcfg` is today (`controller.go` ~:279); there is one agent | at render time (above) |
| Retry of a failed apply | none in the agent; the apply error returns synchronously, `runningConfig` stays, and the next sync retries, as today | the agent's own timer (1 s to 30 s), as above |
| `NGINX_TEST_FAILED` | re-tested on every later sync, as today | re-tested on the next snapshot |
| Stale-file sweep | off: files stay until the pod restarts, as today | on (below) |
| Persisted state in `/tmp/nginx/applied/` and restore on start | off | on (3.9) |
| Checksum line and `reload_key` | today's line | deterministic (above) |

So legacy output does not change in PR 4: the same steps produce the same
calls in the same order. The split profile's differences are documented
changes of split mode, listed in its release notes, and tested in PR 4 with
a fake clock (9.1).

Agent-side files are managed files: in the `split` profile, after a successful apply the agent removes
files under its managed roots that the snapshot no longer lists. Today stale
PEM and auth files stay on disk until the pod restarts. This is a deliberate
change: no golden records deletions, and it removes old Secret material
sooner.

Managed roots (snapshot writes elsewhere are refused, as defense in depth):

- `/etc/nginx/nginx.conf` and `/etc/nginx/lua/cfg.json`;
- `/etc/ingress-controller/ssl`, `/etc/ingress-controller/auth` and
  `/etc/ingress-controller/telemetry`;
- `/etc/ingress-controller/tickets.key`;
- `$TMPDIR/nginx/nginx-cfg*` (the `nginx -t` temp files).

The stale-file sweep runs only over these paths. The rest of
`$TMPDIR/nginx` holds runtime files that no snapshot lists and that the sweep
leaves alone: `nginx.pid`, `agent.pid`, `prometheus-nginx.socket` and the
persisted state in `applied/` (3.9).

### 4.7 Versioning and skew

- `protocol_version` is a major number. The control plane serves the current
  and previous major and refuses others with `FailedPrecondition`.
- The template (control plane image) and the Lua tree and NGINX modules (data
  plane image) must match. Supported skew: the control plane may be **one
  minor release newer** than the agents, so the upgrade order is control
  plane first. A template change that needs new Lua or a new module is gated
  on `agent_version`. The control plane keeps rendering the old form for older
  agents during that one-minor window. If gating is not possible, the release
  notes require same-version upgrades.
- Any agent version may report `agent_version`. The control plane exposes the
  versions it sees as a metric, so operators can find laggards.

### 4.8 Limits

These are per stream, with defaults:

- **Snapshots.** The total size has no fixed cap, because blobs are chunked;
  a warning metric fires above 64 MiB.
- **`GetBlobs`.** At most 4 concurrent calls per agent; a blob is only served
  if it belongs to a snapshot sent on that agent's stream.
- **Validation.** One request at a time per validator.
- **Render keys.** At most 4 distinct facts hashes per IngressController at
  a time (zones are not capped: they come from Node labels, not from the
  agent), and at most one `FactsUpdate` per agent per 10 s.
- **Re-authentication.** TokenReviews for an identity are rate-limited to 10
  per second.
- **Unauthenticated streams.** At most 20 per source address at a time, and
  authentication must finish within 5 s; nothing but the metadata is read
  before it does.

## 5. Data plane agent

### 5.1 Responsibilities

The agent's work comes from today's process plus the protocol above:

- start NGINX and supervise it (exit when the master dies, as
  `process.IsRespawnIfRequired` does today), and shut it down gracefully on
  SIGTERM (`--shutdown-grace-period`, `--post-shutdown-grace-period`,
  `nginx -s quit`, waiting for the process);
- apply snapshots (4.6): atomic writes, `nginx -t`, reload, Lua POSTs on
  localhost, and the stream socket protocol with its `"\r\n"` terminator;
- run the SSL passthrough listener (`setupSSLProxy` and `tcpproxy`, today in
  the controller process) when `runtime.ssl_passthrough` is set. That code
  handles client traffic, so it belongs in the data plane;
- run the GeoIP download when configured, and report which databases are
  present (6.4);
- in the chroot image, run the syslog relay (`cmd/nginx/logger.go`) and report
  `chroot: true`;
- serve the probes and `/metrics` on the health port (10254 by default,
  unchanged):
  - **`/healthz` (readiness)**: today's `checker.go` check (NGINX master
    alive, `/is-dynamic-lb-initialized` answers 200) plus "a snapshot,
    received or restored (3.9), has been applied at least once". The path is
    unchanged, so existing `readinessProbe` values keep working;
  - **`/livez` (liveness, new)**: the NGINX master is alive and the agent's
    main loop is responsive. It does not depend on a snapshot or on the
    control plane. Today's chart points `livenessProbe` at `/healthz` too,
    which after the split would restart every new pod in a loop while the
    control plane is down; in split mode the chart points `livenessProbe` at
    `/livez`, and a user-supplied `livenessProbe` on `/healthz` gets a NOTES
    warning. Today the same probe restarts a controller that cannot sync
    (no `/is-dynamic-lb-initialized` with the image's minimal config); that
    case becomes "not Ready" instead of "restarted";
- report the apply result for every snapshot.

### 5.2 What the agent must not have

- No Kubernetes API client. The agent's Go package must not import
  `k8s.io/client-go`, and a lint rule (`depguard`) enforces it.
- No token other than the projected agent token, and no ServiceAccount RBAC.
- No knowledge of other IngressControllers. Nothing the agent receives names
  them.
- No listener reachable from outside the pod other than NGINX's ports, the
  passthrough listener and the health/metrics port. The Lua configuration
  ports stay on `127.0.0.1`, as today.

### 5.3 Image

- **Data plane image**: today's controller image (`rootfs/Dockerfile`: NGINX
  1.31.9 with the OpenResty patch set from `images/nginx`, Lua, modules) with
  the agent binary in place of the controller binary, at the same path. The template is
  not needed and can be dropped. There is also a chroot variant
  (`rootfs/Dockerfile-chroot`).
- **Control plane image**: distroless static, holding only the control plane
  binary and `nginx.tmpl`.
- **Shell-less goal.** The control plane image is shell-less from day one.
  For the data plane image it is a goal, not part of this proposal, because
  the Alpine base and `dumb-init` are kept. The agent itself must not need a
  shell: `awaitWorkersReload`'s `sh -c pgrep` moves to `/proc`, and the
  `diff` exec in `OnUpdate` (`nginx.go` ~:724, used at `-v=2`) moves to the
  control plane as an in-process Go diff between the last and the new
  rendering, and `/wait-shutdown` stops calling `bash -c pkill` (8.2). This
  keeps the image change open for later.
- **Entrypoint path.** The agent binary is installed at
  `/nginx-ingress-controller` in the data plane image, so the chart's args,
  the preStop hook and tooling that looks for that path keep working. It
  keeps the binary's `cap_net_bind_service` file capability, which the SSL
  passthrough listener needs.

### 5.4 Process and file layout inside the data plane container

The paths stay those of today, so `nginx.conf` does not change:

```text
/etc/nginx/nginx.conf             written by the agent (rename)
/etc/nginx/lua/cfg.json           written by the agent
/etc/nginx/lua/**/*.lua           image
/etc/ingress-controller/          one emptyDir for everything below except geoip/
/etc/ingress-controller/ssl/      PEM, CA, CRL, dhparam
/etc/ingress-controller/auth/     htpasswd / auth-map files
/etc/ingress-controller/telemetry opentelemetry.toml
/etc/ingress-controller/geoip/    GeoIP databases (volume mounted over it, or download into the emptyDir)
/etc/ingress-controller/tickets.key  ssl-session-ticket-key (template path, unchanged)
/tmp/nginx/                       nginx.pid, agent.pid, nginx -t temp files, prometheus-nginx.socket
/tmp/nginx/applied/               last applied manifest, nginx.conf and Lua bodies (3.9)
/var/run/secrets/ingress-nginx/agent/token   projected token (read-only)
/var/run/secrets/ingress-nginx/tls/          agent client cert + CA (read-only)
```

### 5.5 Metrics

Prometheus keeps scraping the data plane pods on the same port and path, so
existing ServiceMonitors, dashboards and alerts keep working:

| Metric family | Today | After |
| --- | --- | --- |
| Lua monitor socket (`nginx_ingress_controller_requests`, `..._request_duration_seconds`, ...) — `SocketCollector` (`socket.go` ~:103) | controller | agent (the socket is local to NGINX) |
| `nginx_ingress_controller_nginx_process_*`, stub_status (`process.go`, `nginx_status.go`) | controller | agent |
| `..._config_last_reload_successful`, `..._config_last_reload_successful_timestamp_seconds`, `..._config_hash`, `..._success`/`..._errors` (reload counts) | controller | **agent only** (it reloads); the control plane keeps no reload counter |
| `..._ssl_expire_time_seconds`, `..._ssl_certificate_info` | controller, `ssl_expire_time_seconds` from the **leader only** (`metric/main.go` ~:172-175) | agent, from `Metadata.certificates` plus the PEM it names in the servers body, on **every** data plane pod (see below) |
| `..._admission_*` | controller | control plane |
| `..._leader_election_status` | controller | control plane |
| orphan ingress metrics | controller | control plane |
| new: per-IngressController apply status, agents connected, agent versions, TokenReview outcomes, snapshot sizes, validator results | — | control plane, metric prefix `ingress_nginx_control_plane_` |

The labels stay what they are today. `controller_class` comes from
`Metadata.controller_class`; `controller_namespace` and `controller_pod` come
from the agent's own pod (Downward API, as today).

One owner for reload accounting: the agent counts reloads and failures and
exports them; the control plane only exports the per-IngressController apply
status (`ingress_nginx_control_plane_apply_status`). Kubernetes Events need
the API, so the control plane emits them **on behalf of the agent**: a
Normal `RELOAD` Event for every `ApplyResult` with `reloaded: true` and a
Warning `RELOAD` Event for a failure, with the reporting data plane pod as
the involved object (today the controller pod, which is the same pod).

These are API writes driven by agents, so they are bounded:

- an Event is emitted only for an `ApplyResult` whose (snapshot id, result,
  phase) differs from the last one emitted for that pod on that stream; an
  agent that repeats a result produces nothing more;
- the recorder is client-go's `record.NewBroadcaster()`, as today
  (`nginx.go` ~:77), whose spam filter allows a burst of 25 Events per
  source and involved object and then one per five minutes; every Event of
  an agent has its own pod as the involved object, so one agent cannot use
  up another pod's budget. Today's controller pod has the same per-pod
  budget, so `WaitForReload` sees the same counts.

**A restore reload while the control plane is down** (3.9) emits no Event
when it happens, because the agent has no API access. The agent marks it in
`AppliedState` (`restored: true`, with the time), and the replica that
accepts its first stream afterwards emits one Normal `RELOAD` Event on the
pod ("restored the persisted configuration after a container restart").
Reload counters are the agent's and count it at once.

**Change in SSL expiry metrics.** Today `ssl_expire_time_seconds` is exported
only by the leader, so with N replicas there is one series per certificate.
After the split every data plane pod exports it, so there are N series per
certificate, differing in the scrape target labels (`pod`, `instance`);
these two families carry no `controller_pod` label today
(`collectors/controller.go`), and the agent adds none.

The servers body alone is not enough to build them: it maps every hostname,
including aliases and redirect sources, to a certificate uid and holds the
PEM, but has no Secret name or namespace. The control plane therefore sends
`Metadata.certificates`, one entry per primary server with a certificate,
exactly the servers `SetSSLInfo`/`SetSSLExpireTime` iterate today. The agent
parses the PEM that `certificate_uid` points to for the expiry, issuer,
serial and key algorithm, and takes `host`, `secret_name` and `namespace`
from the entry, so the labels are today's. Alerts that use `min` or `max`
by `host` keep working; alerts or dashboards that use `count` or `sum` over
the family change, and the release notes say so. The alternative, exporting
it from the control plane leader, would move it out of the data plane
ServiceMonitor and change its scrape target labels, which breaks more.

`RemoveMetrics(ingresses, certificates)` and `SetHosts` are computed by the
agent, from the difference between the applied and the new `Metadata`
(`ingresses`, `hosts`, and the `identifier`s of `certificates`).
`--metrics-per-host`,
`--metrics-per-undefined-host`, `--report-status-classes`, the buckets flags
and `--exclude-socket-metrics` become agent flags.

The control plane exposes its own `/metrics` on its health port. The chart
adds a second ServiceMonitor for it.

## 6. Secrets and files

### 6.1 What leaves the control plane

Only material referenced by the IngressController's own view leaves the
control plane:

- the TLS Secrets of its Ingresses (`tls.crt`/`tls.key`, plus `ca.crt` when
  present). They appear as PEM files (`StoreSSLCertOnDisk`, `ssl.go` ~:180)
  and as PEM strings in the servers body (`configureCertificates`);
- CA and CRL material for `auth-tls-*` and `proxy-ssl-*` (`ConfigureCACert`
  ~:248, `ConfigureCRL` ~:216);
- htpasswd and auth-map files for `auth-type: basic|digest`
  (`dumpSecretAuthFile`, `dumpSecretAuthMap` in `annotations/auth/main.go`);
- ConfigMap-referenced material: `ssl-dh-param`
  (`AddOrUpdateDHParam`, `ssl.go` ~:332, read in `generateTemplate` ~:576) and
  `ssl-session-ticket-key` (`writeSSLSessionTicketKey`, `store.go` ~:1169);
- `--default-ssl-certificate` and the fake certificate (3.7);
- not Secret material, but tenant-visible data from other objects: the
  `Data` of ConfigMaps named by `proxy-set-headers` and `add-headers` (in the
  controller ConfigMap, rendered into `nginx.conf`, `nginx.go` ~:557-570), by
  the `custom-headers` and `auth-proxy-set-headers` annotations and by the
  FastCGI params annotation; Service and EndpointSlice data for backends and
  TCP/UDP services.

The paths and modes are those of today (`files.txt` in the goldens), so
`nginx.conf` references them unchanged.

### 6.2 Scope enforcement: never another tenant's objects

The rule is enforced **in the per-view getters**, not per annotation. Every
lookup a view makes into the shared caches goes through one of
`GetSecret`, `GetConfigMap`, `GetService`, `GetServiceEndpointsSlices` and
the SSL store (`store.go` ~:1130-1150; today `GetConfigMap` is a plain
`listers.ConfigMap.ByKey`). In a registry entry's view these getters answer
"not found" for any key whose namespace is outside the entry's scope. A
reference added later by a new annotation or ConfigMap key is covered without
touching its parser.

- For **registry entries**, the namespace scope is a hard boundary for every
  object kind.
  - An Ingress outside the scope is not part of the view, whatever class it
    names.
  - A Secret reference (TLS `secretName`, `auth-secret`, `auth-tls-secret`,
    `proxy-ssl-secret`, `ssl-dh-param`) that resolves outside the scope is
    a missing Secret: the location is denied, or the server falls back to
    the default certificate, as today for a missing Secret.
  - A ConfigMap reference that resolves outside the scope is a missing
    ConfigMap, with today's handling of a missing one:
    - `proxy-set-headers` and `add-headers` in the controller ConfigMap
      (`nginx.go` ~:557-570): logged and rendered with no extra headers;
    - the `custom-headers` annotation (`customheaders/main.go` ~:109, which
      today has no namespace check at all), `auth-proxy-set-headers`
      (`authreq/main.go` ~:449-460) and the FastCGI params annotation
      (`fastcgi/main.go` ~:135): the location is denied.
  - A Service reference outside the scope (a cross-namespace backend, or a
    Service in the TCP/UDP ConfigMaps read by `getStreamServices`,
    `controller.go` ~:467) resolves to no endpoints, so other tenants'
    endpoint IPs stay out of the backends and stream bodies.
  - Every such denial emits a Warning Event on the Ingress (on the
    controller ConfigMap, for its own keys) naming the reference and the
    scope.
  - `allow-cross-namespace-resources` (`config.go` ~:100, checked in
    `objectRefAnnotationNsKey`, `store.go` ~:1014, and in the annotation
    parsers) still works, but only **within** the scope.
- **Exceptions** are only the objects the administrator writes into the
  registry entry: the controller ConfigMap itself, the TCP/UDP ConfigMaps,
  `defaultSSLCertificate` and `defaultBackendService`. They are resolved by
  the control plane outside the per-view getters. References *inside* those
  objects (for example `proxy-set-headers` in the controller ConfigMap, or a
  Service named in the TCP ConfigMap) are tenant-authored in topology B and go
  through the scoped getters like any other reference.
- Without this rule, tenant A could write `proxy-set-headers:
  team-b/app-config` into the controller ConfigMap they own, or set
  `allow-cross-namespace-resources: "true"` and reference
  `auth-tls-secret: team-b/tls`, and the control plane would ship team-b's
  data to A's data plane.
- For the **implicit single entry** (flags only), the scope is what the flags
  say (`--watch-namespace` / `--watch-namespace-selector`, cluster-wide by
  default), and the getters are unscoped as today. Behaviour is unchanged:
  one IngressController cannot leak to another, because there is no other.

The admission webhook's isolated rendering for untrusted callers (7.4) does
not use these getters at all: every reference of the candidate becomes a
placeholder without a lookup. The scoped getters apply to the trusted
(full) rendering, as to every snapshot.

The tests in section 9 check this per blob: a fixture with two
IngressControllers asserts that no blob of A contains any byte sequence of
B's Secrets or of the data of B's ConfigMaps, with one cross-scope reference
of each kind above (Secret annotation, `custom-headers`,
`auth-proxy-set-headers`, FastCGI params, `proxy-set-headers` and
`add-headers` in A's controller ConfigMap, a TCP ConfigMap Service).

### 6.3 htpasswd and auth files

These files are written while annotations are parsed (`auth/main.go` ~:255,
~:274), and their `FileSHA` (`file.SHA1(passFilePath)`) goes into the
location config. In the control plane, parsing writes into a per-view
**file sink** instead of the real filesystem. The sink is an in-memory map
from path to content and mode, and it serves `SHA1` reads. A local
implementation keeps today's behaviour for the transitional build (PR 2).

The sink replaces every direct `os.WriteFile` on these paths:

- `ssl.go` ~:183, ~:212, ~:235, ~:253 and the dhparam write;
- `auth/main.go` ~:255, ~:274;
- `store.go` ~:1187;
- `nginx.go` ~:745 (`nginx.conf`), ~:1088 (`opentelemetry.toml`) and ~:1114
  (`cfg.json`).

The snapshot's `files` list is the sink's content. `files.txt` in the goldens
is exactly that list.

### 6.4 GeoIP

Rendering depends on **which database files exist on the rendering host**,
not only on the edition list. `GeoLite2DBExists` (`maxmind.go` ~:69) checks
`/etc/ingress-controller/geoip/<edition>.mmdb` for every edition and fills
`MaxmindEditionFiles`, which the template reads; `store.setConfig` turns
`use-geoip2` off with a warning when any is missing (`store.go` ~:1229).
The control plane has no files, so evaluating that check there would
silently disable GeoIP2; dropping the check would send `geoip2` directives to
a data plane without the files (failed download, volume not mounted), and its
`nginx -t` would fail.

So file presence is a host fact (3.6): the agent reports the edition files it
finds in `geoip_databases`, and the control plane evaluates today's check
against that list, per render key, in place of `GeoLite2DBExists`. The check
moves from `store.setConfig` into rendering for that (3.6). A pod
whose download has not finished renders without GeoIP2, exactly as a
controller does today when its databases are missing at ConfigMap load.

**When the files change.** Today a file watcher on the GeoIP directory only
enqueues a sync (`nginx.go` ~:204-213). Nothing re-runs `GeoLite2DBExists`
there, and `syncIngress` returns early when the configuration is equal, so a
database appearing or being replaced does not reload NGINX today; the change
takes effect with the next reload for any other reason (or the next
controller ConfigMap change, which re-runs the check). After the split:

- when the **set** of present files changes (a download finished, a volume
  was mounted later), the agent sends a `FactsUpdate`. The control plane
  re-renders for the new fact set; if that turns `use-geoip2` on, the
  snapshot carries a new `reload_key`, and the pod reloads through the normal
  flow (4.6). This is a deliberate improvement: today such a pod stays
  without GeoIP2 until the ConfigMap changes;
- when only the **content** of present files changes (a periodic update),
  nothing is sent and nothing reloads, as today. The agent starts no reload
  outside the snapshot flow.

The edition list (`--maxmind-edition-ids`, per registry entry) still drives
rendering. The databases are large (tens of MB) and not tenant-specific, so
they are **not** shipped over gRPC. Two supported ways to provide them:

- **Volume (recommended for multi-tenant installs).** The databases are
  mounted at `/etc/ingress-controller/geoip/`, for example from an init
  container or image volume the platform maintains. No license key reaches
  tenant pods.
- **Agent download (compatible with today).** `--maxmind-license-key`,
  `--maxmind-mirror` and `--maxmind-retries-*` become agent flags with
  today's behaviour (`DownloadGeoLite2DB`, `maxmind.go` ~:86).
  `DownloadGeoLite2DB` downloads exactly the editions in
  `nginx.MaxmindEditionIDs`, so `--maxmind-edition-ids` is **both** a control
  plane flag (rendering) and an agent flag (download). The chart has no
  value for it today (it comes through `controller.extraArgs`), so the
  `extraArgs` routing of 8.2 passes it to both sides; a tenant-only
  release sets it to its registry entry's `maxmindEditionIDs`. When an
  entry's list names an edition that an agent's `geoip_databases` fact
  lacks, the control plane renders that agent's key without it, as today's
  `store.setConfig` does for missing files, and emits a Warning Event on the
  pod naming the missing editions, so a mismatch is visible instead of
  silently turning GeoIP off. The license key
  then lives in the data plane pod, from a Secret mounted as an environment
  variable by the chart. Today it is already in the pod next to NGINX, so
  this is no regression. It is a credential with value outside the cluster,
  so the documentation recommends the volume.

The goldens gain a GeoIP fixture with the `geoip_databases` fact set and
unset, asserting today's two renderings.

### 6.5 Sizes

A Secret is at most 1 MiB. The backends and servers bodies grow with the
number of backends, endpoints and certificates; the servers body carries
every certificate's PEM. Blob chunking (4.2) removes the 4 MiB message limit.
Content addressing means a certificate shared by many hosts travels once, and
a certificate renewal re-sends the servers body and one PEM file.

## 7. Admission webhook and `nginx -t`

### 7.1 Today

`CheckIngress` (`controller.go` ~:331) runs in the controller pod:

1. It parses the candidate Ingress against the store.
2. It builds the configuration (`getConfiguration`), with only the candidate
   if `--disable-full-test` is set.
3. It checks for overlaps.
4. It renders the template.

**It does not run `nginx -t`.** The call to `testTemplate` is commented out
(`controller.go` ~:445, "Deactivated to mitigate CVE-2025-1974"). Today's
webhook is therefore a render-only dry run. The golden README's "Not covered"
line about `CheckIngress` running `nginx -t` predates that.

Spec 3 in `split_plane.go` expects an Ingress with an invalid
`configuration-snippet` to be rejected with `[emerg]`, so this section is
about **re-enabling** `nginx -t` somewhere safe, not about moving it.

### 7.2 What matters for the choice

- **What runs the candidate.** The candidate configuration is
  attacker-controlled, and it is rendered and tested before anyone has
  accepted it. IngressNightmare showed that whatever runs `nginx -t` on it
  can be code-executed. Worse, the webhook endpoint was reachable from the pod
  network, so an AdmissionReview could be sent directly, without creating
  anything.
- **Where it runs.** Two questions:
  - Which Secret material and which tokens are next to it?
  - Which live traffic is next to it? A shared network namespace gives access
    to `127.0.0.1:10246`, i.e. the live Lua configuration endpoints.
- **Webhook timeout.** The webhook has 10 s by default, and `nginx -t` of a
  large configuration takes seconds.
- **Availability.** What happens when the validating side is down.
- **Testability.** The deferred note from PR #2 asks to pin *where* validation
  ran, not to prove it by elimination.

### 7.3 Options

| | (a) Validator pool without token | (b) The target data plane's agent | (c) Render-only dry run |
| --- | --- | --- | --- |
| Where `nginx -t` runs | dedicated validator pods (data plane image, `--role=validator`) | a serving pod of the Ingress's IngressController | nowhere |
| API token next to it | none | none | n/a |
| Secret material next to it | none (placeholders, 7.4) | that tenant's live material | n/a |
| Live traffic next to it | none | yes: same network namespace, so the live Lua endpoints are reachable | n/a |
| Blast radius of an `nginx -t` exploit | the one request in one validator pod: for an unauthenticated caller only the caller's own candidate with every reference as a placeholder; for the API server the configuration of the IngressController whose scope holds the candidate, which the author can already reach through that data plane's reload; no Secrets, no token, no client key; killed before the next request (7.4) | **the target tenant's live data plane**. With a direct AdmissionReview the attacker chooses the target, so any tenant | n/a |
| Catches `[emerg]` errors | yes | yes | no |
| Extra pods | 1-2 per pool | none | none |
| Down → | fallback (7.5) | admission depends on the tenant's data plane | always available |

(b) is rejected: it turns an admission request into code execution next to
another tenant's live traffic. (c) is today's state and stays the fallback.

**Decision: (a).**

### 7.4 The validator

- **Deployment.** A Deployment `ingress-nginx-validator` of the data plane
  image, run as `--role=validator`. The token layout is that of a data plane
  pod (no API token, one projected agent token), the security context is the
  two-uid one below, and there is no Service on 80/443 and no GeoIP or TLS
  volume beyond the agent client certificate.
- **Connection.** It connects to the control plane like an agent. The
  registry lists its ServiceAccount in a validator pool, and a validator
  identity never receives snapshots.
- **Which facts the candidate is rendered with.** `nginx.conf` depends on the
  host facts of 3.6, and the replica that handles the webhook may hold no
  stream of the target IngressController, so it may not know the target's
  facts. The candidate is therefore rendered with **the facts of the
  validator it is sent to** (reported in that validator's `Hello`), so the
  configuration is one the validator can test. Facts change numbers (worker
  count, `worker_rlimit_nofile`, `backlog`), the resolver list, the listen
  address families and GeoIP presence; none of them changes what an
  annotation or snippet can break, with two exceptions:
  - **chroot** changes paths, so a validator pool has a `chroot` field in
    the registry, a validator whose `Hello` disagrees is refused into it,
    and an entry whose data plane uses the chroot image names a chroot pool
    (how a chroot validator runs `nginx -t` is under "Chroot pools" below);
  - **GeoIP**: if the validator has no databases, GeoIP directives are not
    rendered and not tested.

  What this can miss (GeoIP directives, anything that depends on the
  target's exact facts) is caught by the target agent's own `nginx -t`,
  which keeps the old configuration and reports the error (4.6). That is
  safe, but the user learns it from an Event instead of an admission error.
- **What the validator receives.** The sender of an AdmissionReview picks
  the class and the namespace of the candidate, and the `nginx -t` output
  goes back to it. Placeholders (below) cover only Secret files; everything
  rendered inline (hosts, paths, snippets, `auth-url`s, allowlists, the data
  of header and FastCGI ConfigMaps) would reach the validator and, through a
  compromised `nginx -t`, the sender. So before rendering, the webhook
  decides two things:
  1. **Scope.** It finds the entry for the candidate's class (8.4) and
     requires the candidate's namespace to be inside that entry's `scope`:
     listed in `scope.namespaces`, or an existing Namespace in the informer
     cache whose labels match `scope.namespaceSelector`. Outside the scope it
     accepts without checks and with an admission warning, as today's
     `CheckIngress` does for a namespace other than `--watch-namespace`
     (`controller.go` ~:356): that IngressController would not serve the
     Ingress anyway. This closes the path through the API server (tenant A
     creating an Ingress with tenant B's class in A's namespace). It does not
     close a direct AdmissionReview, whose namespace is forged as easily as
     its class.
  2. **Caller.** The control plane itself checks who sent the request, on
     the webhook's TLS connection: a client certificate signed by
     `--admission-client-ca-file`, or a source address inside
     `--admission-trusted-source-cidrs`. A chart NetworkPolicy alone is not
     evidence, because not every CNI enforces it. A source address is
     weaker than a certificate: every host-network process on a node in
     those CIDRs is trusted too, including a `hostNetwork` data plane, which
     could then forge a namespace and get another IngressController's full
     rendering. The trusted CIDRs must therefore not cover nodes that run
     host-network data planes or tenant workloads; where they would, only
     `--admission-client-ca-file` marks a trusted caller, and the chart
     refuses `allowedSourceCIDRs` together with `controller.hostNetwork`.
     - **Trusted caller** (the API server, proven as above): the full
       rendering, as today's `CheckIngress` (every Ingress of the entry plus
       the candidate, or only the candidate with `--disable-full-test`), with
       Secret files replaced by placeholders. The candidate's namespace is
       real and in scope, so the author can already run code in that
       IngressController's data plane through the reload path (end of this
       section); the validator sees nothing that author could not reach.
     - **Any other caller** (the default, because the chart cannot know where
       the API server's requests come from, 7.5): an **isolated rendering**.
       Only the candidate is rendered, against the built-in defaults of the
       controller ConfigMap (`config.NewDefault()`), not the entry's
       ConfigMap, so no `*-snippet`, `global-auth-*`, header map or allowlist
       of the entry is included. Every object the candidate references
       (Secrets, header and FastCGI ConfigMaps, `auth-proxy-set-headers`,
       Services, the default certificate and default backend) resolves to a
       placeholder **without a lookup**, so the result also does not reveal
       whether an object exists. The entry's parser settings
       (`allow-snippet-annotations`, `annotations-risk-level`, the word
       blocklist) still apply, because they run in the control plane and are
       not sent. So do the two checks of today's `CheckIngress` that are not
       rendering: `strict-validate-path-type` (`controller.go` ~:375) is
       read from the entry's ConfigMap, not from `config.NewDefault()`
       (whose value is `true`), so an install that turned it off does not
       start rejecting paths; and `checkOverlap` (~:428) runs in the control
       plane against the entry's real Ingresses, so duplicate host/path
       Ingresses are still rejected on a default install (the overlap case of
       `test/e2e/admission/admission.go`). For an untrusted caller the
       overlap error names only the host and path the caller sent, not the
       other Ingress's namespace and name. What remains is one bit per probe
       (is this host/path taken in this entry), which the same caller could
       mostly learn by sending traffic to the host. It is not rate-limited,
       because on a default install the API server itself is an untrusted
       caller and a limit would fail bulk applies; installs that need to
       close it configure a trusted caller and restrict the webhook port
       (7.5). The validator then holds what the caller sent plus these
       items, none of them tenant configuration: the validator's own facts;
       the entry's listen ports, SSL passthrough and metrics switches from
       the registry (they shape the `listen` and Lua lines); the control
       plane's template, which may be a custom one (8.2); and one bit per
       request of the entry's parser settings, since a snippet is either
       accepted or refused. A custom template that hard-codes secrets would
       expose them; the chart documentation says templates are not a place
       for secrets.
  3. `ValidateResult.nginx_output` is returned to the caller, capped at
     4 KiB. With the two rules above it can only contain what the caller sent,
     the built-in defaults and placeholders, or, for a trusted caller,
     configuration of an IngressController the author is served by.

  **Cost of the isolated rendering.** An error that appears only in
  combination with the entry's ConfigMap (an `http-snippet` that conflicts
  with the candidate's snippet, for example) passes admission and is caught
  by the target agent's own `nginx -t`, which keeps the old configuration and
  reports it (4.6), as for facts above. The candidate's own errors, which is
  what spec 3 checks (an invalid `configuration-snippet`), are still
  rejected with `[emerg]`. Installs that configure a trusted caller get
  today's full test.
- **Webhook flow.**
  1. `CheckIngress` finds the entry and applies the scope and caller rules
     above, picks a connected validator of the entry's pool and renders
     (full or isolated: `nginx.conf`, `cfg.json`, files) with that
     validator's facts into a throwaway file sink.
  2. It sends the `ValidateRequest` to that validator.
  3. It waits for `ValidateResult` within the webhook budget (default 8 s,
     below the 10 s webhook timeout).
  4. A failing result rejects the Ingress with the `nginx -t` output, which
     contains `[emerg]`.
- **Placeholders.** Files flagged `secret` are replaced before sending:
  - each certificate and key pair becomes a placeholder pair of the same key
    type, generated once per control plane process;
  - CA files become a placeholder CA;
  - CRLs become an empty CRL signed by the placeholder CA;
  - htpasswd and auth-map files become empty files;
  - `tickets.key` becomes random bytes of the same length (written into the
    validator's `/etc/ingress-controller` `emptyDir`, like every managed
    root, so the read-only root filesystem does not get in the way);
  - dhparam becomes a fixed, well-known group.

  Paths stay the same, so `nginx.conf` is the one that would be applied. The
  validator never sees Secret material.
- **Assumption to verify in PR 9:** `nginx -t` with placeholder material
  rejects and accepts the same configurations as with the real material. It
  checks parseability and key/certificate match, but not chain or name
  validity. A configuration that fails only with the real material would pass
  admission and then fail the agent's own `nginx -t`. That is safe: the agent
  keeps the old configuration and reports the error, as today's reload path
  does.
- **One validation at a time per pod.** The configuration uses absolute
  paths (`/etc/ingress-controller/ssl/...`, `/etc/nginx/lua/cfg.json`, which
  `init_by_lua` reads during `nginx -t`). So the validator writes the files at
  their real paths, runs `nginx -c <tmp> -t` with a timeout and rlimits, then
  wipes the managed roots. Concurrency comes from replicas (HPA on the
  control plane's validator queue metric). This needs no extra privileges,
  unlike a mount namespace per request.
- **Lifetime after a hostile candidate.** Wiping files does not remove a
  compromised process, so every validation ends with a clean-up, and the
  validator is built so that a compromised `nginx -t` cannot outlive its
  request, change later answers or take the validator's credentials. A
  clean-up run by a process of the same uid as `nginx -t` cannot promise
  that: the child could `SIGSTOP` the agent (non-dumpable stops `ptrace`,
  not signals) and read the token and client key. The validator therefore
  separates the two by uid:
  - **Two uids.** The agent runs as uid 0 with `capabilities.drop: [ALL]`
    and `add: [SETUID, SETGID, KILL, NET_BIND_SERVICE, CHOWN, DAC_OVERRIDE,
    FOWNER]` (and `SYS_CHROOT` in a chroot pool, below),
    `allowPrivilegeEscalation: false` and no `fsGroup`. Without
    `DAC_OVERRIDE` uid 0 is held to ordinary permission checks, so each
    added capability has one job: `CHOWN` to hand the per-request writable
    directories to uid 101, `DAC_OVERRIDE` and `FOWNER` to walk and delete
    whatever the child left there, including `0700` directories that
    `nginx -t` creates (`client-body`, the auth cache path) and files a
    hostile child `chmod`s to `0000`. It starts
    `nginx -t` with `SysProcAttr.Credential` set to uid 101 / gid 82 (the
    image's `www-data`, as today) in its own process group, and with
    `NET_BIND_SERVICE` as the child's only (ambient) capability, so
    `nginx -t` can do whatever today's NGINX does with low ports; the
    nginx binary's file capability does not apply under `no_new_privs`.
    The change from uid 0 to 101 drops every other capability, and
    `no_new_privs` (from `allowPrivilegeEscalation: false`) keeps the
    child from regaining any through `execve`. The uid-101 child cannot
    signal, `ptrace` or read `/proc/<pid>/environ` of the uid-0 agent or
    of PID 1.
  - **Credentials unreadable by the child.** The projected token and the
    client TLS Secret are mounted with `defaultMode: 0400`; with no
    `fsGroup` they are owned by uid 0, so the child cannot open them. The
    agent also marks itself non-dumpable (`prctl(PR_SET_DUMPABLE, 0)`) as
    defense in depth.
  - **Candidate files** are written by the agent, readable by gid 82 and
    not writable by the child; the managed roots are owned by uid 0. What
    `nginx -t` itself must write is created by the agent for each request,
    owned by uid 101, inside the wiped area: `/tmp/nginx` (the
    `nginx-cfg*` file, the `*_temp_path` directories and the auth cache
    path of `nginx.tmpl`) and `/var/log/nginx` (log files that
    `nginx -t` opens). The child can create files only there.
  - **Reliable clean-up.** After `nginx -t` returns or times out, the agent
    sends `SIGKILL` to every process of uid 101 (it holds `CAP_KILL`, and
    the child cannot stop it), checks `/proc` that none is left, and wipes
    the managed roots, `/tmp` and `/var/log/nginx`. The wipe works on
    directory file descriptors (`openat`/`unlinkat` with `O_NOFOLLOW`) and
    does not cross mount points, so a symlink the child planted cannot turn
    the agent's `DAC_OVERRIDE` against files outside the wiped area. If any
    uid-101 process survives or a path cannot be removed, the agent sets
    `cleanup_ok: false`. If any uid-101
    process survives, the agent reports the failure and exits; the
    container restarts, which ends every process of the container.
  - **Liveness probe, mandatory.** The validator pod has a liveness probe
    on `/livez` with `periodSeconds: 5` and `failureThreshold: 2`, and the
    chart does not let it be disabled for validators. It is not what
    bounds a hostile child (the uid split is); it bounds an agent that
    hangs for any other reason, so a stuck validator does not keep a slot
    in the pool for long.
  - **The control plane side.** A validator stream carries at most one
    request at a time. The control plane sends the next request on a stream
    only after the previous `ValidateResult`, which carries the agent's
    clean-up status; a missing result within the budget closes the stream,
    and the validator must reconnect before it gets another request.
  - the root filesystem is read-only (`readOnlyRootFilesystem: true`);
  - a NetworkPolicy allows the validator egress only to the control plane
    Service and DNS. That does not stop a slow leak through DNS queries,
    which cluster DNS policy would have to address and this design does
    not.

  **Cost.** The validator does not meet the Pod Security `restricted`
  profile: it runs as uid 0 with added capabilities. `SETUID`, `SETGID`,
  `KILL`, `NET_BIND_SERVICE`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER` and
  `SYS_CHROOT` are all in the `baseline` profile's allowed list, so the
  validator's namespace needs `baseline`, also for a chroot pool (no
  `SYS_ADMIN`, no privilege escalation, see "Chroot pools" below). The
  platform namespace holds it, not a tenant namespace. A cluster that
  allows only `restricted` everywhere runs with
  `--admission-validation=disabled` (render-only, today's behaviour).
  A second container with its own uid was considered and rejected: a
  process that persists in that container would see every later
  candidate, and only a container restart removes it, which the kubelet's
  restart backoff makes unusable as a per-request step.

  What this bounds: a compromised `nginx -t` sees one request (its own
  candidate, as sent under 7.4 "What the validator receives"), cannot take
  the validator's token or client key, and is gone before the next request
  is accepted. It does decide its own result: it can make its own candidate
  pass admission. That candidate then reaches the target's agent, whose own
  `nginx -t` and reload run it in the target's data plane, the tenant whose
  Ingress it is. That is today's reload-path risk, limited to one
  IngressController by the split, and not something the validator can
  remove. A kernel-level escape is out of scope (1.3).
- **Chroot pools.** Today's chroot image starts NGINX through
  `/usr/bin/nginx`, a shell wrapper (`rootfs/nginx-chroot-wrapper.sh`) that
  writes `/chroot/etc/resolv.conf` and runs `unshare -S 101 -R /chroot
  nginx`. That `unshare` relies on its file capability (`cap_sys_chroot`,
  `rootfs/Dockerfile-chroot`), which `no_new_privs` disables, and the chart
  pays for it with `allowPrivilegeEscalation: true` and, under a seccomp
  profile, `SYS_ADMIN` (`_helpers.tpl`); the wrapper's write also needs a
  writable `/chroot/etc`. None of that fits the validator, so a chroot
  validator does not use the wrapper:
  - the agent, which holds `SYS_CHROOT` in a chroot pool, starts
    `/usr/local/nginx/sbin/nginx -t` itself with `SysProcAttr.Chroot:
    /chroot`, the same uid 101 / gid 82 credential and the same ambient
    `NET_BIND_SERVICE` as above. The chroot happens in the child before the
    uid change, so the child never holds `SYS_CHROOT`;
    `allowPrivilegeEscalation` stays `false`, and `SYS_ADMIN` is not needed;
  - the chroot image turns `/chroot/etc/resolv.conf` into a relative
    symlink to `../run/resolv/resolv.conf`, which resolves to the same file
    inside and outside the chroot. The validator mounts an `emptyDir` at
    `/chroot/run/resolv` and the agent copies the pod's `/etc/resolv.conf`
    there at start, so the root filesystem stays read-only. The writable
    paths of the two-uid rules above are the `/chroot` targets of the
    image's symlinks (`/chroot/tmp/nginx`, `/chroot/var/log/nginx`,
    `/chroot/etc/ingress-controller`), each an `emptyDir`;
  - the data plane in chroot mode keeps today's wrapper and today's chart
    security context; the wrapper writes through the same symlink, so the
    data plane mounts the same `emptyDir`. Hardening the chroot data plane
    the same way is possible later and not part of this proposal.

  PR 9 runs the validator e2e in a chroot pool as well.
- **Isolation between tenants.** A compromised `nginx -t` in a shared pool
  sees only its own request (the rules of "What the validator receives"),
  cannot take the validator's credentials and does not outlive the request
  (two uids and the clean-up above), so it does not see later candidates of
  other tenants. Rendered configurations of trusted requests can still hold
  credentials in snippets (for example a hard-coded
  `proxy_set_header Authorization`), and the uid separation is the barrier
  for them, so the registry also lets each IngressController name its own
  validator pool, as defense in depth against a kernel-level escape. The
  default is open question 2.

### 7.5 Fallback and failure policy

- **No validator connected, or no answer within the budget.** The webhook falls
  back to the render-only check (today's behaviour), adds an admission
  warning (`validated without nginx -t: no validator available`) and
  increments a metric. For a caller that is not trusted (7.4) the render-only
  check uses the isolated rendering too, without lookups, so the fallback
  does not turn into an oracle for which objects exist in other tenants'
  namespaces.
- **Strict mode.** `--admission-validation=required` rejects instead. The
  default is open question 3.
- `--disable-full-test` keeps its meaning: only the candidate is rendered and
  tested.
- **Webhook exposure.** With `nginx -t` back, a direct AdmissionReview to
  the webhook port (the IngressNightmare path) reaches a validator. The
  chart cannot know where the API server's requests come from (managed
  control planes, konnectivity agents and node addresses differ), so it
  cannot ship a correct restrictive NetworkPolicy by default, and nothing
  in-band authenticates the API server to a webhook unless the cluster is
  configured for it. The design therefore does not rely on the network for
  this: a caller the control plane cannot authenticate gets the isolated
  rendering of 7.4, so a direct AdmissionReview gets at most one `nginx -t`
  of its own candidate, with every reference a placeholder, in a validator
  pod with no readable token, no Secrets, no live traffic, no egress beyond
  the control plane, killed after the request. Two optional settings mark
  the API server as a trusted caller and give it today's full test:
  - `controlPlane.admissionWebhooks.allowedSourceCIDRs`: sets
    `--admission-trusted-source-cidrs`, checked by the control plane on the
    connection's source address, and also renders a NetworkPolicy that
    admits the webhook port only from those CIDRs where the CNI enforces it;
  - `--admission-client-ca-file`: a request whose TLS client certificate
    chains to this CA is trusted, for clusters whose admission
    configuration provides one (self-managed control planes).

  Requests from other sources are still answered, with the isolated
  rendering. Whether `nginx -t` should run by default when neither is set is
  open question 9.
- **Agent port exposure.** The chart's NetworkPolicy admits the agent port
  from every namespace, because data plane namespaces are not known to the
  control plane's release in advance. The pre-authentication surface (TLS
  handshake, gRPC framing, the TokenReview call) is therefore reachable by
  every holder of the shared client certificate, that is, every tenant.
  The control plane reads nothing from a stream but its metadata until
  authentication succeeds, gives authentication 5 s, and rate-limits
  unauthenticated streams per source address (4.8).

### 7.6 How this satisfies spec 3 and pins where validation ran

- **No nginx in the control plane pod.** The control plane image is
  distroless, without nginx, and the control plane pod has a single
  container.
- **The validating side has no API token.** The validator pod passes
  `assertNoKubernetesAPICredentials` like a data plane pod.
- **`[emerg]` on a default install.** The spec's invalid
  `configuration-snippet` belongs to the candidate itself, so the isolated
  rendering of an untrusted request (7.4) still contains it and `nginx -t`
  still rejects it. The split e2e column therefore needs no trusted-caller
  setting for spec 3; a second run with
  `--admission-trusted-source-cidrs` set to the kind node subnet covers the
  full rendering.
- **Where it ran.** Every validation is recorded with the validator identity
  the **control plane authenticated** (pod name and UID from the TokenReview),
  not one the validator reports about itself:
  - in the metric
    `ingress_nginx_control_plane_validations_total{ingress_controller,validator_namespace,validator_pod,result}`;
  - at `-v=2`, in a log line.

  The spec reads the counter before and after the rejected Ingress, requires
  the increment on a validator pod, and runs the no-credentials check on
  exactly that pod. A validator in a third pod that holds a token would then
  fail the spec instead of passing it by elimination.

## 8. Compatibility and migration

### 8.1 Modes

| Mode | What runs | Purpose |
| --- | --- | --- |
| `legacy` (default until release N+1, PR 11) | today's single process. After PR 4 it is the control plane and the agent library in one process, wired by the in-process transport, with the agent's `legacy` profile (4.6) | no behaviour change, proven by the shared goldens; it is how the refactor is proven |
| `split` | control plane pods + data plane pods + validator pods | target |

No transitional two-container mode, with the control plane and the agent in
one pod over localhost, is proposed (open question 4):

- It cannot pass spec 1: that spec requires `automountServiceAccountToken:
  false` on the pod and allows exactly one projected token, the agent one,
  while the control plane container needs an API token.
- It ties control plane replicas to data plane replicas, which brings back
  N informer caches.
- It adds a third mode to test.

Upstream's 2023 proposal (`docs/enhancements/20231001-split-containers.md`)
took that route; section 11 covers it.

### 8.2 Chart

Values keep their paths where the meaning is unchanged:

- **`controller.*`** keeps describing the pods that serve traffic: image,
  ports, Service, resources, affinity, probes, HPA/KEDA, `config` (the
  controller ConfigMap), `ingressClassResource`, `ingressClass`,
  `allowSnippetAnnotations`, `metrics`, `tcp`/`udp`, `hostNetwork`/`hostPort`
  and `kind` (Deployment/DaemonSet). In split mode these pods are the data
  plane. Their labels stay `app.kubernetes.io/component: controller`, so the
  LoadBalancer Service, PDB and NetworkPolicy selectors are unchanged.
- **`controlPlane.enabled`** and **`controller.split.enabled`** (both
  default `false`) switch modes in two steps (8.5): the first adds the
  control plane next to the legacy pods, the second turns the controller
  pods into data plane pods.
- **`controlPlane.*`** (new): replicas, resources, image, PDB, nodeSelector,
  `service.agentPort` (default 9443, never the webhook port, 8.3),
  `agentTLS` (self-generated or cert-manager) and `registry` (inline entries
  for topology B).
- **`validator.*`** (new): `enabled`, replicas, HPA and resources.
- **`dataPlane.controlPlaneAddress`** (new) points a tenant-only release at a
  control plane installed elsewhere. With it, the release renders only the
  data plane, its ServiceAccount, the `data`-less agent TLS Secret with its Role,
  and the controller ConfigMap.

Values that move to the control plane in split mode, with paths unchanged
and the chart routing them:

- `controller.admissionWebhooks.*`;
- `controller.electionID` and `controller.electionTTL`;
- `controller.publishService`;
- `controller.scope.*` and `controller.configMapNamespace`;
- `controller.watchIngressWithoutClass` and `controller.ingressClassByName`;
- `controller.enableTopologyAwareRouting`;
- `controller.reportNodeInternalIp`.

`controller.extraArgs`: the chart routes known flags to the side that owns
them, using the table in 8.3 (a flag listed for both sides, such as
`--maxmind-edition-ids`, goes to both), and passes unknown flags to the
control plane with a NOTES warning.

`controller.maxmindLicenseKey` goes to the agent (6.4).

**Values that put things into pods.** This is where the token goal is
decided for real installs:

- **`controller.customTemplate`** mounts a ConfigMap at
  `/etc/nginx/template`. Rendering moves, so in split mode the chart mounts
  it into the **control plane** pod, whose template file watcher re-renders
  on change as today (`nginx.go` ~:180). Left on the data plane it would be
  silently ignored; the data plane image does not read a template. One
  control plane has one template for every IngressController; per-entry
  templates in topology B are open question 7.
- **`controller.extraContainers`, `extraInitContainers`, `extraVolumes`,
  `extraVolumeMounts`, `extraEnvs`, `extraModules` and `opentelemetry`**
  stay on the data plane pods: they add modules, sidecars and files where
  NGINX runs. New `controlPlane.extraVolumes`, `extraVolumeMounts`,
  `extraEnvs` and `extraContainers` cover the control plane. These values
  are also the user's way to put a token back next to NGINX (a sidecar with
  automount, an env from a Secret, a token volume). Spec 1 checks every
  container, init container, env and volume of the pod; the chart's
  defaults must pass it, and user additions are documented as the user's
  responsibility. The chart forces `automountServiceAccountToken: false` on
  the data plane pod, which also covers added containers, but not explicit
  token volumes.
- **`controller.lifecycle.preStop`** defaults to `/wait-shutdown`, which
  today runs `bash -c "pkill -SIGTERM -f nginx-ingress-controller"`
  (`cmd/waitshutdown/main.go` ~:29). In the data plane image the agent keeps
  the entrypoint path `/nginx-ingress-controller` (5.3), so the default keeps
  working, but `/wait-shutdown` is changed not to need a shell: it reads the
  agent's pid file (`/tmp/nginx/agent.pid`), sends SIGTERM and waits for
  NGINX to exit, as today. User-defined `preStop` hooks that use a shell
  keep working only while the image has one (5.3).

`serviceAccount.automountServiceAccountToken` is ignored for data plane pods
in split mode: the chart forces `false`. The data plane's ServiceAccount gets
no Role. The control plane has its own ServiceAccount (8.5).

**Control plane RBAC, complete.** Everything beyond today's ClusterRole and
Role is marked new. The only writes are status, Events, the Lease and a
fixed set of named Secrets, which is what "read-mostly" means here.

| Resource | Verbs | Where | Why |
| --- | --- | --- | --- |
| configmaps, endpoints, nodes, pods, secrets, namespaces | list, watch | cluster (or the scopes' namespaces) | informers, as today |
| services, ingresses, ingressclasses, endpointslices | get, list, watch | cluster | informers, as today |
| ingresses/status | update | cluster | status, as today |
| events (core) | create, patch | cluster | Events, as today, now also on data plane pods |
| nodes | get | cluster | as today; also the zone of a data plane pod (3.6) |
| pods | get | cluster, or the data plane namespaces | **new:** bound pod check (4.4); `list` for status addresses (3.9) is already granted |
| tokenreviews (`authentication.k8s.io`) | create | cluster | **new:** agent authentication (4.4) |
| leases (`coordination.k8s.io`) | list, watch (cluster); get, update on the status Lease and (**new**) the control plane Lease, create (control plane namespace) | as listed | leader election (3.9) |
| namespaces | get | the scoped namespace only (`controller.scope` installs, ClusterRole with `resourceNames`) and the release namespace (Role) | as today; cluster-wide namespaces need only the `list`/`watch` of the first row |
| secrets `ingress-nginx-control-plane-pki`, `-control-plane-tls`, `-fake-certificates` | get, watch, update, patch (`resourceNames`) | control plane namespace | **new:** renewal, rotation, per-entry fake certificates (3.7, 4.5) |
| secrets `ingress-nginx-agent-tls` | get, watch, update, patch (`resourceNames`) | each data plane namespace (Role from the data plane chart) | **new:** client Secret distribution (4.5) |

No `create` on Secrets at run time and no write to any Secret it did not get
by name. The bootstrap Job has its own short-lived ServiceAccount with
`secrets` `create`/`get` in the control plane and release namespaces, and
`deployments`/`daemonsets` `get` in the release namespace for the upgrade
guard of 8.5, deleted with the hook, as the webhook's certgen Job has today.

**`rbac.scope: true` installs.** Today they get no ClusterRole at all
(`templates/clusterrole.yaml`), but `tokenreviews` exist only at cluster
scope, so a split control plane cannot authenticate any agent without one.
In split mode with `rbac.scope: true` the chart therefore renders a minimal
ClusterRole holding only `tokenreviews` `create` (no read of any object, so
the install's data access stays namespaced), or, with
`controlPlane.rbac.tokenReviewClusterRole: false`, renders a ClusterRoleBinding
to the built-in `system:auth-delegator` instead; if the release may not
create cluster RBAC at all, the administrator creates that binding and
the chart's NOTES name it. The chart fails rendering when `rbac.scope: true`,
split mode and neither option are set together, rather than install a
control plane that refuses every agent. The default flip of 8.5 does not
apply to `rbac.scope: true` installs: they keep `controlPlane.enabled=false`
until set explicitly.

**One control plane per namespace.** The control plane's Service name is
part of the token audience and the server certificate name (4.4), and the
PKI Secrets, the fake-certificate Secret and the validator Deployment have
fixed names (4.5, 3.7, 7.4) that the control plane's flags default to. A
second release with `controlPlane.enabled` in the same namespace would
therefore collide with the first. The chart checks this at render time
(`lookup` of `Service/ingress-nginx-control-plane` owned by another
release) and fails with a message, and the bootstrap Job repeats the check
for renderers without cluster access. A second IngressController in the
same namespace is a registry entry of the existing control plane, installed
as a tenant-only release with `dataPlane.controlPlaneAddress` (8.2), or a
legacy release; several legacy releases in one namespace keep working as
today, since legacy mode creates none of these objects. The default flip of
8.5 skips a release whose namespace already has another release's control
plane.

### 8.3 Flags

Control plane (unchanged meaning):

- class and IngressClass: `--controller-class`, `--ingress-class`,
  `--watch-ingress-without-class`, `--ingress-class-by-name`;
- scope and objects: `--watch-namespace`, `--watch-namespace-selector`,
  `--configmap`, `--tcp-services-configmap`, `--udp-services-configmap`,
  `--default-ssl-certificate`, `--default-backend-service`;
- status: `--publish-service`, `--publish-status-address`, `--update-status`,
  `--update-status-on-shutdown`, `--report-node-internal-ip-address`;
- leader election: `--election-id`, `--election-ttl`,
  `--disable-leader-election`;
- admission: `--validating-webhook*`, `--disable-full-test`, `--deep-inspect`;
- syncing: `--sync-rate-limit`, `--dynamic-configuration-retries`,
  `--disable-sync-events`;
- rendering: `--enable-ssl-passthrough`, `--enable-metrics` (the Lua monitor
  part), `--monitor-max-batch-size`, `--maxmind-edition-ids`, the listen port
  flags, `--disable-catch-all`, `--disable-svc-external-name`,
  `--enable-topology-aware-routing` (same meaning, but the zone is now that
  of each data plane pod's node, derived by the control plane, 3.6; before
  the split it was the controller pod's node, which is the same pod);
- API access: `--kubeconfig`, `--apiserver-host`.

In split mode the class, scope, object, status, rendering and port flags
define the implicit registry entry.

New on the control plane:

- `--data-plane-registry` (namespace/name of the ConfigMap);
- `--data-plane-service-account` (the implicit entry's identity);
- `--agent-listen-address` (default `:9443`). It must differ from the
  webhook port, which moves to the same process and is `:8443` in the
  chart (`controller.admissionWebhooks.port`); the control plane refuses to
  start when the two collide, and the chart fails rendering when
  `controlPlane.service.agentPort` equals `controller.admissionWebhooks.port`;
- `--agent-tls-{ca,cert,key}-file`;
- `--fake-certificate-secret`;
- `--agent-ca-rotation-id` (8.5);
- `--admission-validation=best-effort|required|disabled`;
- `--admission-client-ca-file` and `--admission-trusted-source-cidrs`
  (optional; requests that pass either get the full rendering, all others
  the isolated one, 7.4, 7.5);
- `--template-env`.

Agent:

- connection: `--control-plane-address` (default
  `ingress-nginx-control-plane.<POD_NAMESPACE's control plane>.svc:9443`;
  the chart sets it), `--tls-{ca,cert,key}-file`, `--token-file`,
  `--role=agent|validator`;
- local: `--status-port`, `--stream-port`, `--healthz-port`,
  `--health-check-path`;
- shutdown: `--shutdown-grace-period`, `--post-shutdown-grace-period`;
- metrics: `--metrics-per-host`, `--metrics-per-undefined-host`,
  `--report-status-classes`, `--time-buckets` and the other bucket flags,
  `--exclude-socket-metrics`;
- GeoIP: `--maxmind-license-key`, `--maxmind-mirror`,
  `--maxmind-retries-count`, `--maxmind-retries-timeout`, and
  `--maxmind-edition-ids` (also a control plane flag: which editions to
  download, 6.4);
- other: `--profiling`, `--profiler-port`, `--internal-logger-address`
  (the agent starts the relay on it and reports it as the
  `internal_logger_address` fact, so the control plane renders the same
  address, 3.6).

The agent refuses API and watch flags with a clear error, so a copied
argument list fails loudly instead of being ignored.

Flags not listed above:

- control plane: `--annotations-prefix` and `--enable-annotation-validation`
  (parser globals, control-plane-wide, 3.5), `--enable-ssl-chain-completion`
  (builds certificate content; see below), `--sync-period` (informer resync),
  `--status-update-interval`, `--certificate-authority` (API client);
- agent: `--health-check-timeout` (its probes);
- both, each for its own listener: `--healthz-host`, `--profiler-address`.

`--enable-ssl-chain-completion` is the one exception to "the control plane is
feeds it only Kubernetes objects" (1.3): `fullChainCert` calls
`certUtil.FetchCertificateChain` (`ssl.go` ~:446-462), which follows the AIA
issuer URL of a tenant's leaf certificate, so the pod with the cluster-wide
token would make HTTP requests to tenant-chosen URLs and parse the answers.
Today the same request leaves the controller pod, which also holds a token,
so for the implicit entry (one install, one IngressController) it is not
worse than today; the flag stays off by default, and when it is set the
chart's control plane NetworkPolicy must allow egress to the internet, which
the release notes state. With registry entries other than the implicit one,
the control plane refuses to start with the flag set: a tenant would steer
requests of the platform's most privileged pod.

Deprecated in split mode and removed with legacy mode: none of the
user-facing flags. Only `NGINX_BINARY` and the hidden test flags move to the
agent.

### 8.4 `--watch-namespace`, selectors and IngressClass in the new layout

- In the implicit entry the semantics are unchanged.
- In registry entries `scope` replaces both flags. It is also the boundary
  for every Secret, ConfigMap, Service and EndpointSlice lookup (6.2), which
  is new.
- Class matching is per entry and uses today's code
  (`store.GetIngressClass`, `ingressclass.Configuration`).
- An Ingress matched by two entries cannot happen: the class rules of 3.4
  make every way of matching (`ingressClassName`, the annotation,
  `byName`, `watchWithoutClass`) point to at most one entry.
- The webhook (`CheckIngress`) first finds the entry for the candidate's
  class by evaluating every entry, not by stopping at the first match; if
  more than one matches anyway (a registry bug), it rejects the Ingress with
  an error instead of picking one, so a wrong entry's scope check can never
  wave a candidate through. If none matches, it accepts without checks, as today for a class the
  controller does not own. It then requires the candidate's namespace to be
  inside that entry's `scope` (both `namespaces` and `namespaceSelector`) and
  accepts without checks otherwise, as today's `--watch-namespace` check
  does; only then does it render (7.4).

### 8.5 Upgrade path for an existing install

A single `helm upgrade` that rebinds RBAC, flips the webhook and rolls the
pods at once is not safe: Helm applies the RBAC change immediately, while the
legacy pods still serve and roll, so they lose their watches and the Lease and
serve a frozen configuration until replaced; the webhook Service would point
at control plane pods that may not be Ready, and with `failurePolicy: Fail`
that blocks every Ingress write. The migration is therefore two steps, and
no binding moves:

- **Bindings are only added, never moved.** The control plane gets its own
  ServiceAccount (`<fullname>-control-plane`), bound to today's ClusterRole
  and Role plus a new ClusterRole/Role with the new rules of 8.2. The data
  plane gets a **new** ServiceAccount (`<fullname>-data-plane`) with no
  RBAC. Today's ServiceAccount keeps today's bindings, and nothing more, for
  as long as legacy pods may run on it. So the legacy pods, which run NGINX,
  never hold `tokenreviews` or the named-Secret writes.
- **Shared status Lease, separate control plane Lease.** The control plane
  uses the same `--election-id` in the same namespace as the legacy
  controller for status, so while both run there is exactly one status
  writer among all of them. Its other leader duties (PKI renewal, client
  Secret distribution, fake certificates) use the control plane Lease
  (3.9), which legacy pods do not know, so they run even while a legacy pod
  holds the status Lease and tenants' agents can start during step 2. One
  visible effect: today `ssl_expire_time_seconds` comes from the status
  leader only (5.5), so while a control plane replica holds the status
  Lease in step 2, no legacy pod exports it. It comes back from every data
  plane pod in step 3; the release notes say so.

Steps:

1. Upgrade to a release with split support. Legacy mode is the default, so
   nothing changes.
2. **Add the control plane:** `controlPlane.enabled=true`. The bootstrap Job
   creates the PKI (4.5); the chart adds the control plane Deployment and
   Service, the validator Deployment and the new RBAC rules. The legacy pods
   keep their ServiceAccount, RBAC, webhook and traffic. Wait until the
   control plane is Ready (the chart's NOTES print the command).
3. **Switch the data plane:** `controller.split.enabled=true`. The controller
   pods roll into data plane pods (same name, labels and Service, new
   ServiceAccount). Each new pod becomes Ready only after its first
   snapshot, from a control plane that is already Ready, so the rolling
   update does not drop traffic. Reloads: one per new pod, as on any
   rollout today. The webhook Service now selects the control plane pods,
   which have been Ready since step 2.
4. **Rollback** of step 3 rolls the data plane pods back into legacy pods
   with the original ServiceAccount, whose bindings never moved; the webhook
   returns to them. Rollback of step 2 removes the control plane.
5. **Clean up** once the migration is final: `rbac.legacyServiceAccount=false`
   deletes today's ServiceAccount and its bindings. PR 12 (removal of legacy
   mode) makes that the only layout.

A fresh install sets both values at once; nothing is migrated, and the data
plane pods wait for the control plane.

**Guard against skipping step 2.** Once `controller.split.enabled` becomes
the default (PR 11), a plain `helm upgrade` of an existing legacy install
would otherwise be the single unsafe step above: the webhook Service would
move to control plane pods that are not Ready, and the data plane would roll
before any snapshot exists. Two things prevent it:

- **The defaults flip in two releases.** PR 11 makes
  `controlPlane.enabled=true` the default in release N, which is step 2 on
  its own and safe. `controller.split.enabled=true` becomes the default only
  in release N+1, so following the releases runs steps 2 and 3 in order.
  Two kinds of install are left out of the flip and stay legacy until set
  explicitly (8.2): `rbac.scope: true`, which needs the `tokenreviews`
  decision first, and a second release in a namespace that already has a
  control plane.
- **The bootstrap Job refuses step 3 without step 2.** When
  `controller.split.enabled` is true, the pre-install/pre-upgrade hook Job
  (4.5) also checks the cluster: if the release's controller Deployment or
  DaemonSet still runs under the legacy ServiceAccount (a legacy install
  about to be switched) and the control plane Deployment does not exist or
  is not `Available`, the Job fails with a message naming step 2. A failed
  pre-upgrade hook stops the upgrade before anything is applied. A fresh
  install has no legacy controller and passes; a correct step 3 finds the
  control plane `Available` and passes. The check reads the cluster at hook
  time, not at render time, so it works for renderers without cluster
  access that run Helm hooks (they run the Job as a pre-sync hook). A tool
  that skips hooks gets no guard and relies on the release notes, as it
  already does for the PKI bootstrap.

During step 2 the legacy pods can still read the new PKI Secrets with
today's `secrets` `list` (as they can read every Secret today), though not
write them. The release notes recommend one agent CA rotation after step 3.
Rotation is the leader's action, not the bootstrap Job's (the Job never
overwrites and has only `create`/`get`): setting
`controlPlane.agentTLS.rotationID` to a new value passes
`--agent-ca-rotation-id` to the control plane, and the control plane leader
rotates both CAs once, with the overlap of 4.5, when that value differs from
the one it recorded in an annotation of `ingress-nginx-control-plane-pki`.

**Static manifests.** `deploy/static/provider/*` are generated from the chart
(`hack/generate-deploy-scripts.sh`). Each provider gains a `split/`
directory with two files that map to steps 2 and 3: `control-plane.yaml`
(bootstrap Job as a plain Job, control plane, validator, RBAC) and
`data-plane.yaml` (the data plane Deployment, its ServiceAccount, the Role
on `ingress-nginx-agent-tls`, the webhook Service change). They are applied in that
order, with the same wait in between.

**DaemonSet installs** (`controller.kind=DaemonSet`) roll node by node with
the DaemonSet's `maxUnavailable`; each new pod waits for its first snapshot
as above.

**`hostNetwork` installs.** The data plane pod shares the node's network
namespace, so the Lua ports on `127.0.0.1` are reachable from the node, as
today. The chart's `controller.dnsPolicy` defaults to `ClusterFirst`, which
for a host-network pod means the node's resolver, and that cannot resolve the
control plane Service. In split mode with `hostNetwork` the chart therefore
requires one of: `controller.dnsPolicy: ClusterFirstWithHostNet` (which
also changes the resolvers NGINX gets as a host fact, 3.6, so the release
notes call it out), or `dataPlane.controlPlaneAddress` set to an address the
node resolves or a fixed `controlPlane.service.clusterIP`. The agent always
verifies the server certificate against the Service DNS name, whatever
address it dials. NetworkPolicy does not select host-network sources by
namespace, so with `controller.hostNetwork` the chart admits the agent port
from any source (or from `controlPlane.networkPolicy.agentSourceCIDRs` when
set); mTLS and the token still apply.

The release notes must say:

- the data plane runs under a new ServiceAccount without RBAC, and the
  control plane under another new one, so tooling that uses the controller
  pod's token breaks, and bindings users added to today's ServiceAccount
  must be re-created for the one that needs them;
- `kubectl exec` into the controller container still works, and `/dbg`
  keeps working there: it only calls the local Lua status endpoints
  (`cmd/dbg/main.go`, `nginx.NewGetStatusRequest`). The `kubectl
  ingress-nginx` plugin's `backends`, `certs`, `conf` and `general` commands
  use `/dbg` and keep working; its `logs` command shows the agent's log, and
  sync and rendering messages are now in the control plane pod's log; its
  `lint` check for `/nginx-ingress-controller` keeps matching, because the
  data plane image keeps the entrypoint path (5.3);
- the controller's own `/metrics` families split between the data plane pod
  and the control plane pod (5.5), and `ssl_expire_time_seconds` is exported
  by every data plane pod;
- `livenessProbe` moves to `/livez` (5.1);
- custom templates calling `getenv` need `--template-env`.

## 9. Testing

### 9.1 Golden tests: the proof that the split changes nothing

`TestGoldenDataPlane` (`golden_test.go`) feeds fixtures through the real store
and `syncIngress` and records what reaches NGINX. The split reuses the same
fixtures and the same `golden/` directories:

1. **Close the gaps first** (PR 1). These items from "Not covered" become
   fixtures or steps:
   - a certificate-only Secret update (servers POST only, plus the new PEM
     file);
   - an Ingress change that needs a reload;
   - a failing `nginx -t` (stub exits 1; `calls.txt` shows no reload, and
     a resync step re-tests because `runningConfig` is not advanced);
   - a failing Lua POST (retries; a resync step shows the body posted again);
   - `--enable-ssl-passthrough` (passthrough backends recorded);
   - `ssl-session-ticket-key` and `ssl-dh-param`.

   The admission path gets its own golden: the render-only result and the
   rendered `nginx.conf` for a candidate. PR 9 adds a second one for the
   isolated rendering of the same candidate (7.4), which is new output and
   has no legacy counterpart.
2. **Parameterise the transport.** The test runs every fixture once per data
   plane implementation and compares against the **same** golden files:
   - `local`: today's code path behind the `DataPlane` interface (PR 3);
   - `inproc`: snapshot encoded to protobuf and decoded by the agent library
     in the same process; the agent writes the files, runs the stub nginx and
     POSTs to the recorder (PR 4);
   - `grpc`: the same over `bufconn` with real mTLS (test CA), the
     interceptor, and a fake TokenReview returning bound pod claims (PR 6).

   `local` and `inproc` (with the `legacy` profile) share every golden file,
   including the two failure fixtures above. `grpc` uses the `split` profile
   and shares every file except the steps of those two fixtures that follow
   the failure: there the record is made with a fake clock that fires the
   agent's retry timer once (failing POST: the body posted again without a
   resync; failing `nginx -t`: a resync without a change sends nothing, and
   the next change re-tests). These `split-` step files are the only records
   that differ between transports, and the README lists them. The `inproc`
   transport also runs the `split` profile in a unit test, so PR 4 covers the
   retry timer, the sweep and the restore before gRPC exists.

   `local` is not shipped after PR 4: the legacy binary uses `inproc`.
   It stays as a test-only reference implementation, so a golden diff can be
   attributed to the model or to the agent, and is removed with legacy mode
   in PR 12.

   Because the agent uses the same temp file pattern and paths, the existing
   normalisations apply unchanged. The `nginx -t` content equals the written
   `nginx.conf` check also moves with `testTemplate` into the agent.
3. **Snapshot-level assertions** (new, `grpc` and `inproc` only):
   - two control plane instances built from the same objects produce the
     same `Snapshot.id` and `reload_key` (the fake certificate and
     checksum-line cases from 3.7 and 4.6);
   - a reconnect with a matching `AppliedState` sends nothing, so
     `calls.txt` records `# nothing sent to NGINX`;
   - topology-aware routing: a Service with `trafficDistribution:
     PreferClose`, endpoints in two zones and two agents on nodes in those
     zones. Each agent's backends body equals the legacy body recorded with
     the controller on a node of that zone; `nginx.conf` and `reload_key`
     are identical for both;
   - a container restart with the persisted state of 3.9 and the control
     plane unreachable: `calls.txt` records the same first apply as a fresh
     pod (`nginx -t`, reload, the three bodies) from the persisted snapshot;
     when the control plane then sends the same snapshot, nothing is sent
     to NGINX;
   - a persisted state with a corrupted body is ignored, and the pod waits
     for the control plane.
4. **Two IngressControllers.** A new fixture with two registry entries in
   different namespaces:
   - each entry's artefacts must equal a single-controller run of only its
     own objects;
   - no blob of one entry may contain a byte sequence of the other entry's
     Secret data or ConfigMap data;
   - a cross-scope reference of each kind listed at the end of 6.2 (Secret
     annotation, `custom-headers`, `auth-proxy-set-headers`, FastCGI params,
     `proxy-set-headers` / `add-headers`, TCP ConfigMap Service) is denied
     and produces a Warning Event.

The README in `testdata/golden/` is updated in the same PRs: transports,
"Not covered" and the admission path.

### 9.2 Unit tests for the protocol and identity

The interceptor gets a table test of the spec-2 cases:

- no client certificate, or one from another CA: the handshake fails;
- the server leaf presented as a client certificate: the handshake fails
  (wrong CA, no `clientAuth`);
- an agent connecting to a server that presents the agent client
  certificate (a fake control plane holding a tenant's client key): the
  agent refuses the handshake (wrong CA, no `serverAuth`), and sends neither
  its token nor its `Hello`;
- a valid certificate with, in the order the checks run (4.4):
  - a token for the wrong audience: `Unauthenticated`;
  - a token without bound pod claims: `Unauthenticated`;
  - a pod UID or ServiceAccount mismatch: `Unauthenticated`;
  - a token bound to a pod that has been deleted: `Unauthenticated`;
  - a pod-bound token of a ServiceAccount with no registry entry:
    `PermissionDenied`, no snapshot;
  - its own pod-bound token: exactly its own snapshot.

The webhook gets a table test of 7.4's input rules: a trusted request for a
candidate outside the entry's scope (listed namespaces and selector) is
accepted without rendering; an untrusted request with a forged namespace and
class gets the isolated rendering, and the `ValidateRequest` contains no
byte of the entry's ConfigMap data, of any other Ingress, or of any object
the candidate references; a reference to a missing object and to an
existing one produce the same request and response.

A validator identity sending `ApplyResult` is refused. An agent identity
sending `ValidateResult` is refused. Path traversal in a manifest
(`../`, outside the managed roots) is refused by the agent.

### 9.3 Enabling the pending security specs, and the deferred notes from PR #2

The specs switch from `PDescribe` to `framework.IngressNginxDescribe` in
PRs 8 and 9, for the split CI column only (section 10, spec gating); spec
2's cross-IngressController half lands in PR 10.

Framework changes:

- the framework deploys the control plane, validator and data plane
  separately;
- `f.ControllerPod()` returns the control plane pod and `f.NginxPod()` a data
  plane pod;
- the control plane log dump (removed in PR #2 until the pods differ) comes
  back;
- spec 2 gets a small test client in `test/e2e/framework` that speaks the
  agent protocol with the shared client certificate. It runs in the e2e
  runner, not in a pod; 4.4 does not bind a stream to the pod's address, so
  every refusal it sees comes from the token checks or the registry, and it
  does not disturb the real agent's stream. The spec already mints
  its tokens with `CreateToken`, but without `BoundObjectRef`, so they carry
  no pod claims and 4.4 refuses all of them. PR 8 changes the spec: the own
  token is bound to the nginx pod (`BoundObjectRef` kind Pod); the other
  ServiceAccount's token is bound to a pod of that ServiceAccount the spec
  starts, so it fails at the registry lookup (`PermissionDenied`) rather than
  at the claims check; the wrong-audience token stays bound to the nginx pod,
  so only the audience differs. The spec's comment already accepts
  `Unauthenticated` or `PermissionDenied`;
- spec 3's last step (`assertNoKubernetesAPICredentials(f, f.NginxPod())`)
  changes to the validator pod that ran the check (7.6), since `nginx -t` no
  longer runs in the nginx pod.

The six notes deferred in PR #2:

1. **"The specs assume `sh`, `find`, `grep` and `wget` in every
   container."** The checks run from an ephemeral debug container
   (`pods/ephemeralcontainers`) with the e2e `test-runner` image, targeting
   the container under test (`targetContainerName`). It inspects that
   container through `/proc/<pid>/root` and `/proc/<pid>/environ`. The
   distroless control plane needs this from day one.
2. **"With `find`/`grep` missing, `2>/dev/null; true` passes without
   searching."** The checker image asserts `command -v find grep wget`
   first and fails otherwise. Searches run without `2>/dev/null` on the
   root, and errors other than permission denied fail the spec.
3. **"`nginx -t` without an API token is proven by elimination."** It is
   pinned by the authenticated validator identity in
   `ingress_nginx_control_plane_validations_total` (7.6). The spec also
   asserts that the webhook Service's endpoints are control plane pods only.
4. **"The nginx binary check is by name only."** For the control plane pod,
   the spec asserts that the container's filesystem holds no executable
   other than an allowlist (the control plane binary). This is cheap with
   distroless and catches `openresty` or any rename. The name check stays as
   a fast first assertion.
5. **"A second or `subPath` mount of the token volume is not handled."** The
   mount collection keys on (container, mount path) and handles `subPath` by
   joining it to the projected path. Every mount of the token volume counts
   as a known agent token location, and there is still exactly one projected
   source.
6. **"The 401 check repeats per container on the same token."** One API
   request per distinct projected source, made from one container.
   Per-container checks keep only the "no other token" search.

### 9.4 Other e2e changes

- **Today's suites run against `split` mode** in a new CI matrix column,
  first as non-blocking, then as blocking before the default flips in PR 11.
  Specs that read controller logs already use the controller accessors
  (PR #2), and reload log lines come from the control plane with the data
  plane pod named. Call sites that read reloads or metrics from
  `f.ControllerPod()` / `f.GetControllerPodIP()`, which becomes the control
  plane pod, move to the data plane pod (a new `f.GetNginxPodIP()`) in PR 8:
  - `framework.go` `WaitForReload` / `getReloadCount` (~:503-535): counts
    Normal `RELOAD` Events on the pod, which are now emitted on the data
    plane pod (5.5);
  - `test/e2e/lua/dynamic_certificates.go` (~:76, ~:102, ~:158, ~:183,
    ~:200, ~:215): `nginx_ingress_controller_success`;
  - `test/e2e/metrics/metrics.go` (~:68, ~:90, ~:112, ~:136): request
    metrics from the Lua socket;
  - `test/e2e/gracefulshutdown/grace_period.go` (~:60).

  In legacy mode both accessors return the same pod, so the change is a
  no-op there.
- **New specs:**
  - control plane down: the data plane keeps serving, the readiness of
    running pods holds, a new data plane pod stays not Ready and is not
    restarted by its liveness probe, and a data plane container killed in
    place comes back Ready from its persisted state (3.9);
  - control plane rollout: no reload on any data plane pod (the `reload_key`
    case);
  - a certificate rotation reaches Lua without a reload, with the existing
    `dynamic_certificates` specs in split mode;
  - two IngressControllers in two namespaces: traffic, isolation and status
    per class.
- **`[Setting] Geoip2`** runs in split mode with the agent download path. Its
  dependency on `github.com` (noted in PR #2) is a separate change.

### 9.5 Performance checks

These are added as CI jobs that report, not gate, until they have a baseline.
The budgets are proposals to confirm on the first baseline:

- **Dynamic update latency.** Time from an EndpointSlice update in the fake
  client to the backends POST at the recorder, at 1k Ingresses and 5k
  endpoints, for `local` and `grpc`. Budget: p99 within +20 ms of `local`.
- **Reload path.** Time from an Ingress change to `nginx -s reload` with the
  stub. Budget: within +50 ms of `local`, mostly blob transfer.
- **Reload count.** Identical to today; this is asserted, not measured: the
  goldens' `calls.txt` and the e2e reload-count specs.
- **Control plane memory** with N = 1, 10 and 50 IngressControllers over the
  same objects, against N legacy controllers (expectation in 3.5).
- **Load.** `test/k6` load tests against a split install, for data plane
  throughput sanity. The data path is unchanged, so no difference is
  expected.

## 10. Implementation plan

Each PR is reviewable on its own, keeps the goldens identical, and keeps CI
green. The default stays `legacy` until PR 11.

| # | PR | Main content | Proof |
| --- | --- | --- | --- |
| 1 | goldens: close the gaps | fixtures and steps from 9.1 item 1; admission golden; README | goldens recorded on today's code |
| 2 | file sink | `FileSink` interface; replace direct writes in `ssl`, `auth`, `store`, `nginx.go` (6.3); local implementation | goldens unchanged |
| 3 | `DataPlane` interface | split `NGINXController` into model/render (`syncIngress` builds a `Snapshot` value) and `DataPlane.Apply` (local implementation holding `testTemplate`, the reload, `configureDynamically` IO, the stream send); host facts and the zone behind an interface, rendered state as maps keyed by render key with the render-on-new-key path, the GeoIP check moved from `store.setConfig` into rendering (3.6); the deterministic checksum line and `reload_key` as a render option, **off** in legacy mode | goldens unchanged (`local`); the two checksum tests of 4.6 with the option on |
| 4 | agent library + in-process transport | `pkg/apis/dataplane/v1` proto, `internal/dataplane/agent` (apply algorithm 4.6 with start order, the `legacy` and `split` profiles, retries and persisted state, managed roots, metrics computation); legacy binary wired through it with the `legacy` profile | goldens for `local` and `inproc` identical; `split` profile with a fake clock; snapshot assertions with the checksum option on and the goldens' static fake certificate injected into both instances |
| 5 | move data-path code | SSL passthrough listener, socket/process/status collectors, healthz, chroot logger, GeoIP download, `/proc`-based worker wait → agent package; legacy binary still one process | goldens; e2e unchanged |
| 6 | gRPC transport + identity | server (mTLS, TokenReview, bound claims, implicit registry entry, token expiry, blob service), client; the `certs` subcommand with the profile of 4.5; per-entry fake certificates from a Secret (3.7), split mode only; `cmd/dataplane` becomes the agent binary | goldens `grpc`; interceptor and certificate table tests (9.2) |
| 7 | images | distroless control plane image; data plane image with the agent; chroot variant | image build CI; e2e still legacy |
| 8 | chart + e2e framework, split mode (opt-in) | values from 8.2 (two-step switch, routing of `customTemplate` and `extra*`), bootstrap Job, RBAC of 8.2 bound only to the control plane, NetworkPolicies, agent TLS Secret + Role, `/livez`, shell-less `/wait-shutdown`, split static manifests; framework deploys split and moves the call sites of 9.4; specs 1 and 2 enabled for the split column only; deferred notes 1, 2, 5, 6 | e2e split column (non-blocking); legacy column unchanged |
| 9 | admission | validator role, pool, placeholders, scope check and isolated rendering for untrusted callers (7.4), trusted-caller flags, two-uid validator and clean-up (7.4), mandatory `/livez` probe, `ValidateRequest`, fallback, metric; re-enable `nginx -t`; spec 3 enabled for the split column only; notes 3, 4 | spec 3; admission golden |
| 10 | many IngressControllers | registry ConfigMap, shared informers + per-entry views (3.5), scoped getters (6.2), per-entry status/events, per-entry fake certificates; the "nothing of another IngressController" half of spec 2 | two-entry golden fixture; two-tenant e2e; memory check |
| 11 | default flip | in release N `controlPlane.enabled=true` by default, in release N+1 `controller.split.enabled=true` (8.5); the bootstrap Job's upgrade guard; e2e split column blocking; docs | full e2e; an upgrade test from a legacy install with only N+1 defaults fails at the hook, and one through N succeeds |
| 12 | remove legacy mode (next major) | delete the in-process wiring from `cmd/nginx`; legacy flags removed | — |

PRs 2 and 5 are pure refactors under `legacy`. PR 3 adds split-only code
paths that are off in legacy mode (the checksum option). PR 4 runs the legacy
binary through the agent library, but with the `legacy` profile, which keeps
today's retry, re-test and file behaviour (4.6). So legacy output and legacy
RBAC do not change: in particular the persisted fake certificate and its Secret
write permission arrive with the control plane (PRs 6 and 8) and are never
granted to a pod that runs NGINX. The riskiest PR (10) comes only after a
single IngressController works end to end.

**Spec gating.** The split specs carry the `[Split]` tag already. When PRs 8
and 9 switch them from `PDescribe` to `framework.IngressNginxDescribe`, the
legacy CI column runs with a ginkgo skip on `[Split]` (they fail there by
design: the legacy pod holds a token and runs nginx next to it), and the
split column runs them. The skip stays until legacy mode is removed (PR 12).

**What spec 2 proves when.** Before PR 10 there is only the implicit entry.
PR 8 lands: no or wrong client certificate fails the handshake; the
wrong-audience token is refused; a pod-bound token of a ServiceAccount
without an entry gets `PermissionDenied`; the own pod-bound token gets its
own snapshot. PR 10 adds a second entry and the assertion that the own
token's snapshot holds nothing of the other IngressController (no other
Secret bytes, ConfigMap data or endpoints).

## 11. Alternatives considered

**Narrowing RBAC; namespace-scoped informers; a secret namespace filter.**
These approaches limit what the token can read: watch only the namespaces
selected by `--watch-namespace-selector`, or only Secrets in a list of
namespaces. They fail for three reasons:

- Namespaces appear dynamically, so the controller needs cluster-scoped
  Namespace and IngressClass reads.
- A per-namespace informer set needs a Role in every namespace, created ahead
  of time.
- Most importantly, whatever the token can read is still next to NGINX. Even
  "Secrets in my namespace" is every Secret of that namespace, not only those
  an Ingress references: database passwords, cloud credentials.

Kubernetes cannot grant "read only the Secrets an Ingress references". The
split removes the token instead of shrinking it.

**Per-tenant full controllers with namespaced RBAC.** Each tenant runs
today's controller with a Role in their namespace. The token next to NGINX
still reads every Secret of the tenant's namespace and writes Ingress status
and Events. It also costs one informer set and one leader election per
tenant, keeps cluster-scoped reads (IngressClass), and gives the platform no
central admission. It is strictly weaker than the split and more expensive
at scale.

**Moving tenants to Gateway API / NGINX Gateway Fabric.** NGF already has this
architecture, and we borrow from it. But it changes the user API: Ingress
objects, about 100 annotations and the ConfigMap keys would all need
migration. It also drops the Lua dynamic configuration (endpoint changes
without reloads in NGINX OSS) and the ingress-nginx template that custom
templates and snippets rely on. It is a fine target for new tenants, not a fix
for existing ones (non-goal).

**Reusing nginx-agent v3 and its management protocol (as NGF does).** The
agent and its protocol do not know the Lua endpoints or the stream socket. It
manages NGINX with its own process and file model, and it brings a larger
binary and configuration surface into every data plane pod. The parts that
fit (file overview with hashes, chunked fetch, agent dials out, apply status)
are borrowed as ideas. The ingress-nginx protocol is small enough to own.

**Upstream's split-containers proposal**
(`docs/enhancements/20231001-split-containers.md`). It proposed two containers
in one pod, with the ServiceAccount mounted only in the controller container,
and an HTTP listener in the NGINX container on port 3333 for test and reload.
It keeps one pod per IngressController with cluster-wide informers in every
replica. The pod still holds an API token, so spec 1 fails. Its control
endpoint has no authentication. It does not address multi-tenancy. Its
inventory of files and modules was useful input for 5.4.

**Rendering in the agent, i.e. shipping the parsed model.** The control plane
would send `ingress.Configuration` and the backend configuration, and the
agent would render the template locally. That removes template/Lua skew,
because both would live in one image. But it ships the full parsed model,
including fields the template never uses. It moves host-dependent rendering
into a place with no API context, so features like `ProxySetHeaders`
ConfigMaps or dhparam would need more fields shipped. And the agreed split
puts rendering in the control plane. Skew is handled by the one-minor rule
instead (4.7).

**NGF's identity details as-is.** NGF sets
`automountServiceAccountToken: false` on the ServiceAccount but `true` on the
pod template (`objects.go` ~:486 and ~:1858), so its data plane pods carry a
default API token of a ServiceAccount without RBAC. That token still
authenticates against the API server (discovery, self-subject reviews).
Spec 1 here requires `false` on the pod and no API-audience token at all.
NGF also falls back to "a running pod with this app label" when the bound pod
claims are missing; this design refuses instead (4.4).

## 12. Open questions for the owner

1. **Registry as a ConfigMap now, CRD later?** Recommendation: ConfigMap
   (`ingress-nginx-data-planes`) in v1. Revisit a cluster-scoped
   `IngressController` CRD only if tenants need to see status there.
2. **Validator pool default for multi-tenant installs: shared, or one per
   IngressController?** Recommendation: one shared pool in the platform
   namespace by default, with per-IngressController pools as an option.
   A hostile candidate sees only its own request (isolated rendering for
   untrusted callers, scope check for the API server), cannot read the
   validator's credentials and is killed by a process it cannot stop (two
   uids, 7.4). Per-entry pools remain for defense in depth against a
   kernel-level escape; they cost one pod per entry and need `baseline` Pod
   Security in each tenant namespace that hosts one.
3. **Admission when no validator answers: render-only with a warning, or
   reject?** Recommendation: render-only with a warning and a metric
   (`--admission-validation=best-effort`), which is today's behaviour, with
   `required` as an opt-in.
4. **A transitional two-container, one-pod mode?** Recommendation: no. It
   cannot pass spec 1, and `legacy` already covers "no change" during
   migration.
5. **Agent client certificate distribution without a provisioner.**
   Recommendation: a hook Job bootstraps the PKI (separate server and client
   CAs, EKU-restricted leaves); the control plane leader fills a
   chart-created, `data`-less Secret through a `resourceNames`-scoped Role in
   each data plane namespace and refills it when it is replaced;
   cert-manager as an option. No Secret `create` for the control plane at
   run time.
6. **Version skew.** Recommendation: the control plane may be one minor
   release newer than the agents. Upgrade the control plane first, and gate
   template changes that need new Lua or modules on `agent_version`.
7. **Custom templates per IngressController in topology B?** One control
   plane has one `nginx.tmpl` (8.2). Recommendation: no per-entry templates
   in v1; `controller.customTemplate` applies to every entry of that control
   plane. A tenant that needs its own template gets its own control plane.
   Revisit with a registry field naming a template ConfigMap in the control
   plane namespace if that becomes common.
8. **Container restart while the control plane is down: restore, or wait?**
   Recommendation: restore the persisted last snapshot from the pod's
   `emptyDir` and serve (3.9). It holds nothing the `emptyDir` does not
   already hold, and the alternative makes every data plane container
   restart depend on the control plane. A new pod still waits.
9. **`nginx -t` in admission when the webhook port is not restricted.** The
   chart cannot restrict it correctly by default (7.5). Recommendation: run
   `nginx -t` by default (`best-effort`), with the isolated rendering for
   every caller the control plane cannot authenticate (7.4), so a direct
   AdmissionReview tests only its own candidate with placeholders and leaks
   nothing of any IngressController; NOTES recommend
   `controlPlane.admissionWebhooks.allowedSourceCIDRs` (or
   `--admission-client-ca-file`) to get today's full test for the API
   server. The stricter alternative is `--admission-validation=disabled`
   unless one of them is set, which keeps today's render-only webhook on
   default installs; it is not needed for confidentiality any more, only if
   the owner wants no `nginx -t` at all on unauthenticated input.
10. **`--annotations-prefix` and `--enable-annotation-validation` per
    IngressController?** Recommendation: control-plane-wide in v1 (3.5);
    they are parser globals, and entries that need a different prefix are
    rare enough to get their own control plane.
11. **Where `ssl_expire_time_seconds` is exported.** Recommendation: every
    data plane pod (5.5), with a release note for alerts that use `count` or
    `sum`; exporting it from the control plane leader would change its
    labels and its scrape target instead. During step 2 of a migration it
    is missing while a control plane replica holds the status Lease (8.5).
12. **Validator privileges.** The validator's agent runs as uid 0 with only
    `SETUID`, `SETGID`, `KILL`, `NET_BIND_SERVICE`, `CHOWN`, `DAC_OVERRIDE`
    and `FOWNER` (plus `SYS_CHROOT` in a chroot pool), and runs `nginx -t`
    as uid 101 (7.4), so
    its namespace needs Pod Security `baseline`. Recommendation: accept it
    for the platform namespace; clusters that allow only `restricted` run
    `--admission-validation=disabled` (today's render-only webhook). The
    alternatives (same uid, or a second container) do not bound a hostile
    `nginx -t` to one request.
13. **`--enable-ssl-chain-completion` in multi-tenant installs.**
    Recommendation: refuse it when the registry has entries other than the
    implicit one (8.3); keep it for single-IngressController installs, where
    it is not worse than today.
14. **Default rollout of split mode.** Recommendation: two releases (8.5):
    `controlPlane.enabled` default in release N, `controller.split.enabled`
    in N+1, with the bootstrap Job refusing step 3 on a legacy install whose
    control plane is not `Available`. The alternative, one release with the
    guard only, makes every user who upgrades by defaults hit the guard.

## Assumptions not verified in code

- Bound pod claims (`authentication.kubernetes.io/pod-name`, `pod-uid`) are
  present in TokenReview results on every Kubernetes version the fork
  supports.
- `nginx -t` with placeholder TLS, CA, CRL and auth material accepts and
  rejects the same configurations as with the real material (7.4).
- The deterministic checksum line covers every reload-relevant field that
  `Configuration.Equal` compares, and no byte of `nginx.conf` depends on
  anything `IsDynamicConfigurationEnough` clears (backends, L4 endpoints,
  server certificates; `buildProxyPass` reads `Backends`) (4.6); PR 3
  proves both with tests.
- A `data`-less Secret manifest applied by Helm, client-side apply and
  server-side apply (and the common GitOps tools in self-heal mode) leaves
  the `data` written by the control plane alone (4.5); PR 8 tests it.
- In the validator, a uid-101 child started by a uid-0 agent that holds only
  the capabilities of 7.4 ends up with only the
  ambient `NET_BIND_SERVICE`, can run `nginx -t` on a full rendering with the
  writable paths of 7.4 (no bind or mkdir `[emerg]`), cannot signal
  or `ptrace` the agent or PID 1, cannot open the 0400 root-owned token and
  client key, and is reliably killed by the agent's `SIGKILL` sweep (7.4);
  the agent can `chown` the per-request directories to uid 101 and remove
  everything the child left, including `0700` directories and `0000` files,
  without following planted symlinks.
  This follows from Linux permission rules and was not run here. PR 9
  tests it with a candidate that forks a background process which tries
  to `SIGSTOP` the agent, read the token and the client key, and dial the
  control plane, and asserts that every step fails and the process is gone
  before the next request.
- `nginx -t` on the isolated rendering of a candidate (7.4) rejects every
  error that lies in the candidate itself; errors that need the entry's
  ConfigMap are caught by the target agent. PR 9 compares both renderings
  over the admission golden and the e2e snippet cases.
- Every tool that renders the chart for an existing install either runs its
  Helm hooks (so the upgrade guard of 8.5 applies) or is used with the
  release notes; nothing else stops a skipped step 2.
- Nodes carry `topology.kubernetes.io/zone` where topology-aware routing is
  used, as today's code already assumes (3.6).
- Memory and latency figures in 3.5 and 9.5 are expectations and budgets,
  not measurements.
- The exact data plane volume layout for a writable `/etc/nginx/nginx.conf`
  and `cfg.json` next to the image's `/etc/nginx` tree is decided in PR 7.
