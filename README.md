# Kartal Gözü

**See and operate all of your Kubernetes clusters from one place.**

Kartal Gözü ("eagle eye" in Turkish) is a small self-hosted server with a web
UI, plus an agent that runs in each cluster. It is built for locked-down
networks: agents only make short outbound HTTPS requests (no WebSocket, no
tunnel), and the server works under any URL path without configuration.

![Kartal Gözü overview](docs/screenshot.png)

## Highlights

- **Every cluster in one place.** Nodes, workloads, pods, services, ingresses,
  volume claims, jobs, cron jobs, Helm releases, warning events and any custom
  resource.
- **Everything about an object in one panel.** Click any name: a side panel
  shows its summary (status, conditions, containers with images, ports,
  requests and limits, labels), its YAML, its own events, its pods, and for a
  Deployment its rollout history. When the object is deleted while the panel
  is open, the panel says so and keeps what it last showed, a pod's log lines
  too, with a link to the pods that took its place.
- **Logs that answer "why did it crash?".** When a container has restarted,
  the panel says so and shows the previous container's logs with one click.
  Search highlights every match and steps through them; you can keep only the
  matching lines, merge all containers in time order, follow, copy and
  download.
- **Change things safely.** Restart (from the workload or from any of its
  pods), scale, roll back to an earlier revision, delete a pod, cordon a
  node, run a CronJob now or suspend it. Edit any object as YAML: the API
  server's dry run shows the exact change as a diff before you can save,
  and a newer version of the object is never overwritten.
- **A pod console that goes through the proxy.** Run commands in a container
  over plain HTTP requests; the working directory is kept between commands.
- **Capacity at a glance.** Usage next to what pods have requested, for the
  cluster and for every node, and CPU and memory charts of the last 1 or 6
  hours for the cluster, each node and each pod, with requests and limits
  drawn in.
- **Alerts.** Crash loops, failing image pulls, OOM kills, nodes that are not
  ready, degraded workloads, failed jobs, unbound volume claims and silent
  agents are collected on one page and sent to Microsoft Teams, e-mail or any
  webhook, with a message when they are resolved. E-mail is set up right on
  that page, and tried before it is saved. A silence, or a maintenance
  window set ahead, keeps them quiet while a deploy or a fix is under way.
  Critical problems can go out sooner than the others and name the people
  on call in Teams, and a restart of the server neither forgets the alerts
  nor sends them again.
- **A log store of its own.** kartal-logship sends the lines of every pod,
  and of the files of servers outside the clusters, over HTTP or HTTPS to
  kartal-logs. Search them by text, phrase, regular expression or the fields
  of JSON and logfmt lines, by level and by namespace, workload, pod,
  container, node or host, each with its count and its errors; see their
  histogram by level, the patterns they fall into, the lines around one, and
  how many each pod wrote; follow them live.
- **Alerts from the logs.** A log rule counts the lines of an Elasticsearch
  that match a query, such as an application's database errors, and is an
  alert when there are more than it allows: what goes wrong while the pods
  keep running.
- **SLOs and error budgets.** Promise that so many of a service's requests go
  well, counted in Traefik's metrics or Elastic APM: see how much of the
  error budget is left, over time on a dashboard, and be alerted when it
  burns too fast.
- **Warnings before an outage.** Volumes that fill up, TLS certificates that
  are about to expire (in the cluster's Secrets and on any address), and URL
  checks that the server runs itself, with a 24-hour history for each.
- **The metrics your applications expose.** Open a pod to read what it
  exposes at `/metrics` (the Prometheus text format), searchable. Watch any of
  it, for one pod or every pod of a workload: requests per second from a
  counter, a queue's length, memory. The server reads it every 30 seconds,
  charts the last day, and raises an alert past a limit you set. Not sure
  what exposes metrics? One button asks a pod of every workload. No
  Prometheus needed.
- **A metric store of its own.** Choose workloads to collect, and every metric
  their pods expose is kept on the server's disk, compressed, with the
  cluster, namespace, pod and workload as labels: for as long as you like,
  until you delete a range of days. The **Explore** page charts it as
  Grafana does, in PromQL: many queries on one chart, a query builder,
  completion, any time range, zooming by dragging, a table and a CSV. No
  Prometheus needed for that either.
- **Your Prometheus and Elasticsearch too.** Explore also queries the
  Prometheus and Elasticsearch servers you connect, through a cluster's
  agent when only the cluster reaches them: PromQL next to the store, and
  documents counted or measured per step, or read as logs. And Grafana can
  read the store as a Prometheus. The metrics are for the admins of every
  cluster and namespace only.
- **Dashboards.** Save charts, numbers, tables, logs and notes on pages, for
  the admins of every cluster and namespace: one
  time range, variables to pick namespaces or pods, panels moved and resized
  by dragging. Add a chart from Explore in a click, import a Grafana
  dashboard's JSON, or change a dashboard's JSON in place.
- **What changed, and what runs where.** A timeline of what changed in each
  cluster (new images, scaling, restarts, nodes going away), with who did it
  when it was done through Kartal Gözü. The versions of every app side by
  side across clusters, with the differences marked, and any workload's
  settings next to its namesakes' in other namespaces and clusters. And,
  for any object, what was changed since the last `kubectl apply`.
- **Users, roles and an audit log.** Viewers look, operators act, admins also
  edit YAML and use the console, everywhere or only in the clusters and
  namespaces you choose. People sign in with a user name and password the
  server keeps itself, or with Active Directory or another LDAP directory,
  whose groups give them their roles. Every change is recorded with who made
  it.
- **An image registry of its own.** `docker push` and `docker pull` to
  projects, signed in with the same users, passwords and directory, or with
  robot accounts for CI and the nodes: multi-arch images, Helm charts,
  signatures and SBOMs, each artifact's layers and the steps that built
  them, and every push in the audit log. Optional, and a binary of its own.
- **PostgreSQL databases.** How each is doing (locks and who holds them up,
  long queries, the heaviest ones, replicas and an alert when one falls
  behind), scheduled `pg_dump` backups to an S3 bucket, and restores that
  prove the backups work. A module that admins switch on in the UI.
- **S3 buckets.** What each holds and how large it is, its files to browse,
  download and share by a link that ends, and the rules that delete old
  files, with a warning before one of them deletes a database's backups. The
  keys never leave the cluster, and nothing here deletes or writes a file. A
  module too.
- **AI assistants through MCP.** Claude, Copilot or any other MCP client can
  look into the clusters (lists, logs, events, any object, alerts, changes,
  metrics) and, with an operator's token, restart, scale or roll back: with
  the tokens, roles and audit log people have.
- **What is newer than what runs.** One page tells the changes made to
  Kartal Gözü since the server's version, which agents run another version
  than the server, whether each cluster's Kubernetes still gets patches and
  is on the newest of them, and its known vulnerabilities, with the version
  that fixes each. The browser asks GitHub and OSV.dev itself, so a server
  with no way out to the internet is no obstacle.
- **Fast to get around.** A namespace picker scopes every view. Every column
  sorts. Press <kbd>Ctrl</kbd>/<kbd>⌘</kbd>+<kbd>K</kbd> to jump anywhere. Star
  a namespace or any row to pin it to the top.
- **Any URL path, any namespace.** Serve it at the root of a host or below
  `/devops/kartal` or any other path, whether or not the proxy strips the
  prefix. No manifest hard-codes a namespace.
- **No long-lived connections.** Agents push snapshots and long-poll for
  commands for at most 25 seconds; the browser uses ordinary requests too.
  Load balancers that cut WebSockets or close connections after 30 seconds are
  not a problem.
- **No dependencies.** The server and agent use only the Go standard library,
  with a small Kubernetes client of their own. The web UI is plain HTML, CSS
  and JavaScript embedded in the server binary. There is no build step and no
  CDN, and it works air-gapped; only the Updates & security page asks two
  public services, from the browser, and that can be turned off.
- **Light on the network.** Every list carries an ETag computed from its
  content. A list that did not change answers the UI's 10-second refresh with
  an empty `304`, and the page is not redrawn. Larger responses are
  gzip-compressed.
- **Safe defaults.** Everything is read-only until you allow more, one kind of
  action at a time. Secret *values* never leave the cluster.

## Try it

```sh
go run ./cmd/kartal-demo
```

Then open http://127.0.0.1:8080/. The demo runs the real server and real
agents against simulated clusters, with every action allowed. One cluster has
no metrics-server and one never connects, so you can see how both look. The
charts start with six hours of invented history, and e-mail settings and URL
checks made in the UI last until the demo stops. There is something to find
on every page: a volume at 91%, a certificate that expires in twelve days, an
address that does not answer, release candidates in staging and, every two
minutes, a new build of one app in production. Options:

- `-ldap` signs people in against a small built-in directory: `ayse` is an
  admin, `mehmet` an operator in production's `team-0*` namespaces and all of
  staging, and `zeynep` a viewer of production. The password is `demo`.
- `-admin-token <token>` shows the sign-in page.
- `-namespaces 500` makes the main cluster big (1,500 pods) so you can check
  the speed.
- `-listen 127.0.0.1:9090` serves on another address.
- `-registry=false` leaves out the [image registry](#image-registry), which
  the demo otherwise runs with a public project of base images and a team's
  signed builds, and an old registry with two projects to move from. It
  prints the registry's address; `docker pull` works anonymously from the
  public project, and pushing needs `-admin-token` or `-ldap`.

## The web UI

The UI has two halves, each with a menu of its own: **Clusters**, the
objects of every cluster (workloads, nodes, logs, YAML, versions, changes),
and **Metrics**, what is watched over time (dashboards, Explore, the metrics
apps expose, alerts and URL checks, in an accent of their own). The address
`#/` asks which one to open; the top bar switches between them, each opening
where it was left. A server with a [log store](#logs) has a space for it,
**Logs**, and one with an [image registry](#image-registry) another,
**Images**.

- **Top bar:** the Clusters | Metrics switch, and each cluster with its
  status (online, offline or never connected) and a count of its problems.
  It also holds search
  (<kbd>Ctrl</kbd>/<kbd>⌘</kbd>+<kbd>K</kbd>), who you are signed in as, the
  language switch (English and Turkish), the switch between comfortable and
  compact rows, and the light/dark theme switch. Until it is pressed, and
  whenever it brings the system's theme back, the page follows the system's
  theme as it changes.
- **Sidebar**, from top to bottom:
  - **Namespace picker:** sets the scope of every view. Its searchable list
    puts pinned namespaces first. Each namespace has **Pods** and **Events**
    shortcuts, a red badge counting its unhealthy pods, and a count of its
    warning events.
  - **Pinned:** your starred namespaces (with the same shortcuts) and objects.
  - **Menu search:** type part of a view's name, in English or Turkish, to
    find it in either half; <kbd>Enter</kbd> opens the first match.
  - **Favorites:** the star that shows on an entry when the pointer is over
    it keeps the view at the top of the menu.
  - **Navigation by kind:** each entry has an icon and a count for the
    cluster or the selected namespace, and a tinted number when some need
    attention. The groups are open; a click on a group's heading closes it
    (remembered in this browser), and a closed group shows a dot when
    something inside needs attention. In Clusters:
    - Overview
    - Workloads: Pods, Deployments, StatefulSets, DaemonSets, Jobs, CronJobs
    - Networking: Network map, Services, Ingresses (with Traefik's
      IngressRoutes)
    - Configuration: ConfigMaps, Secrets, Certificates
    - Storage: volume claims, with how full each one is
    - Applications: Helm releases, Versions, Rollouts, Right-sizing, Probes
    - Cluster: Nodes, Namespaces, Events, Placement, Network check (for
      admins)
    - Operations: Changes, Audit log, Updates & security, Users (for admins)
    - All resources: a browser for every API type, including CRDs

    In Metrics: Dashboards, Explore, Metrics, Alerts, URL checks. In Logs:
    Search, Patterns, By pod, Sources.
- **Overview:** capacity, usage and requests, what needs attention, the
  cluster's usage over the last hour and recent warnings.
- **Changes:** what changed in the cluster (or the selected namespace), newest
  first: workloads created or deleted, new images, scaling, pod template
  changes such as restarts, schedule changes and suspensions of CronJobs, and
  nodes that were added, removed, cordoned or went not ready. A change made
  through Kartal Gözü says who made it (operators see that). The server keeps
  the last 5,000 changes in memory, from what the agents report; the first
  report after a start is only the baseline.
- **Versions:** every app's images in every cluster, side by side. Rows whose
  versions differ are marked, and "Only differences" keeps those and the apps
  missing from a cluster. A cell opens the app in that cluster.
- **Updates & security:** what runs, and what is newer.
  - **Kartal Gözü:** the server's version against its repository on GitHub
    (`KARTAL_UPDATE_REPO`): up to date, or how many commits came since, the
    newest of them listed with links. A version is a commit, `git describe`'s
    output or a release's tag, as `make image` sets it.
  - **Agents:** each cluster's agent version, marked when it is not the
    server's; an agent that stays so for 30 minutes is an alert.
  - **Kubernetes:** each cluster's versions, its API server's and its nodes'.
    For each, where it stands among Kubernetes' releases on GitHub: its
    minor version gets no more patches (the three newest do, and the fourth
    until the 28th of the 14th month after its .0's, as the project plans
    it), told with the oldest that still does; a newer patch of it is out;
    or it is the newest patch. Then its known vulnerabilities from
    [OSV.dev](https://osv.dev), the open source vulnerability database: how
    severe each is, its CVE and advisories, and the version that fixes it,
    or that none does yet.
    Packaged Kubernetes (EKS, GKE, k3s, RKE2...) is matched by the upstream
    release it stands for; its own bulletins have the last word.

  The browser asks GitHub and OSV.dev, not the server, which may have no way
  out to the internet. It sends them the repositories' names (Kartal Gözü's
  and Kubernetes') and the version numbers, nothing about the clusters, and
  keeps what they answer for six hours. The menu counts, for the cluster, an
  agent of another version, a Kubernetes release out of support or with a
  newer patch out, and each vulnerability a newer version fixes; for admins,
  a newer Kartal Gözü too. `KARTAL_VERSION_LOOKUPS=false` turns the asking off: the page then
  only compares the versions with each other.
- **Compare** (a tab of a Deployment, StatefulSet or DaemonSet): the
  workloads named the same in the other namespaces and clusters you may see,
  such as one app's test, staging and production, side by side, setting by
  setting: replicas, node selector, affinity, tolerations and spread, and
  each container's image, command, requests and limits, probes, ports,
  environment and mounts, then the volumes. Differences are kept, or every
  setting shown; in a long value such as `JAVA_OPTS` the words that differ
  are marked. Secrets' values are never read: a variable taken from one
  shows which Secret and key.
- **Rollouts:** each new version of a Deployment, StatefulSet or DaemonSet,
  from the snapshot that first shows it until every replica runs it and is
  ready: from which tag to which, how long it took, and who started it when
  it came from Kartal Gözü (a restart, a rollback, saved YAML). A rollout
  that is not done after 10 minutes is stuck, with what its pods say
  (`ImagePullBackOff`, `CrashLoopBackOff`...), and raises an alert; a newer
  version replaces one still under way. The server keeps the last 2,000 in
  memory.
- **Right-sizing:** what each workload's pods used, minute by minute, over
  up to a week, and the requests and limits that suggests: requests at the
  95th percentile plus 10% (CPU) or 15% (memory), a memory limit 30% above
  the highest use, and a CPU limit only where there is one. A memory limit is
  not lowered unless it is more than twice what is suggested, since short
  peaks fall between the samples, and one that killed a pod for memory
  (`OOMKilled`, in the last week) is raised by a quarter. Workloads at risk
  come first: killed for memory, near their memory limit, throttled near
  their CPU limit, using more than they request, or requesting nothing.
  Then those asking for at least twice what they use, with the CPU and
  memory they would give back. Each suggestion copies as a `resources:`
  block. A limit that only some of a pod's containers have is no limit of
  the pod. The usage is kept in `KARTAL_DATA_DIR` (`sizing.json`, written
  every ten minutes and on stopping), or in memory without it; a workload
  needs an hour of it before anything is suggested.
- **Probes:** each workload's containers and their readiness, liveness and
  startup probes. Without a readiness probe a pod gets traffic before it
  can answer, as it does in every deploy; without a liveness probe a pod
  that hangs is not restarted. "Problems only" keeps the workloads lacking
  either. An agent older than this page does not report probes; its
  workloads are counted, not listed.
- **Placement:** where the pods run, by a label of the nodes (such as
  `env=test` and `env=prod`; the page offers the labels that split the
  nodes). A namespace whose pods run in more than one group of nodes is
  marked mixed, and so is each workload with pods outside its namespace's
  group. So are the workloads that ask for no group in their node selector or
  required node affinity: when the nodes have no taints, nothing keeps the
  scheduler from putting them anywhere. DaemonSets are left out, as they
  belong on every node.
- **Network check** (for admins of the whole cluster): tries TCP connections
  to up to 32 `host:port` addresses (a database, another service, something
  behind a firewall) from the agent's pod and from a short-lived pod on each
  node chosen, and shows the results side by side: connected, with how long
  it took; timeout (nothing answered, usually a firewall dropping it); refused
  (the host answered, but nothing listens on the port); or the name not
  found. Only a connection is opened and closed; nothing is sent. The results
  copy as text, for a message to the network team. The agent needs
  `KARTAL_NETWORK_CHECKS` and `rbac-network-checks.yaml`, and each check is
  written to the audit log.
- **Security scan** (for admins of the whole cluster): how the cluster's
  workloads are set up for security, and what they keep in the open; see
  [Security scans](#security-scans).
- **App scan** (for admins of the whole cluster): web apps of the cluster,
  or at an address, scanned from the outside as a browser would, with
  users' tokens if given; see [App scans](#app-scans).
- **Databases** (for admins of the whole cluster, when the module is on):
  PostgreSQL databases and their backups; see [Databases](#databases).
- **Buckets** (for admins of the whole cluster, when the module is on): S3
  buckets, their files and their rules; see [Buckets](#buckets).
- **Modules** (for admins of everything, under Admin): the image registry,
  the logs, the databases and the buckets, switched on and off; see
  [Modules](#modules).
- **Network map:** how traffic reaches the pods, left to right, a namespace
  at a time: where it comes in (Traefik's entry points with their ports,
  and the hostPort, host network, LoadBalancer or NodePort that opens them;
  NodePort and
  LoadBalancer Services of their own), the routes (Ingresses, and Traefik's
  IngressRoutes for HTTP, TCP and UDP, rule by rule with their
  middlewares), the Services and their ports, and what is behind each: the
  pods of a workload and how many are ready, or the addresses outside the
  cluster of an ExternalName Service or of one without a selector whose
  addresses were listed by hand. Pointing at a box, or clicking it, lights
  up its path. What is broken on the way is red and listed above the map:
  a route to a Service that is not there or to a port it does not have, a
  Service whose selector matches no pod or none of whose pods is ready.
  Amber is what gets through only in part, such as a Service with some of
  its pods ready, and what is likely amiss: an entry point no Traefik has,
  a namespace whose routes no Traefik takes (its
  `--providers.kubernetescrd.namespaces`). Ports of
  well-known databases are marked as such. Kubernetes does not record which
  pods connect to which database, so connections that go out of a pod are
  not shown; only what is declared is. The entry points are read from the
  arguments of the Traefik the cluster runs (`--entryPoints.<name>.address`,
  as its Helm chart sets them); a Traefik set up from a file shows them by
  name only. Whoever sees only some namespaces is not told that no Traefik
  serves a route, as theirs may be in a namespace they do not see. The agent
  reads EndpointSlices for it (in `rbac.yaml`); an older agent's map ends at
  the Services.
- **Ingresses** lists Traefik's IngressRoutes too (`traefik.io`, or
  `traefik.containo.us` before Traefik 3), with their hosts, entry points
  and services. **Certificates** adds the hosts served over TLS, by Ingress
  or IngressRoute, with the certificate that serves each as far as the
  cluster tells: the Secret named for it, or one whose names cover it (such
  as Traefik's default wildcard certificate). A certificate that comes from
  an ACME resolver or a load balancer is not in the cluster; one click adds a
  URL check of the host, which watches the certificate the host really
  serves.
- **Lists:** click a column header to sort (again to reverse, a third time for
  the natural order); the choice is remembered. "Problems only" keeps what
  needs attention. Starred objects come first, then everything in a starred
  namespace.
- **Detail panel:** opens beside the list, and can be widened by dragging its
  edge. Its tabs depend on the kind:

  | Tab | For |
  |---|---|
  | Summary | every kind; the built-in kinds get their own summary. An object applied with `kubectl apply` also shows what changed since: the fields the last apply set that differ now, which the next apply would set back |
  | Logs | pods, with init containers, previous containers and all containers merged |
  | Pods | Deployments, StatefulSets, DaemonSets, Jobs and nodes |
  | Jobs | CronJobs |
  | YAML | every kind: copy, download, and edit with a diff preview |
  | Events | every kind: the events about that object only |
  | Changes | Deployments, StatefulSets, DaemonSets, CronJobs and nodes: that object's timeline |
  | History | Deployments: revisions with images and change cause, and rollback |
  | Metrics | pods and nodes, 1 or 6 hours |
  | App metrics | pods, and Deployments, StatefulSets and DaemonSets through one of their running pods: the metrics they expose at a port and path (from the `prometheus.io/port` and `prometheus.io/path` annotations, or chosen), and Watch for any of them; for the admins of every cluster and namespace |
  | Console | pods, for admins |

  The panel follows the object while it is open. Buttons for actions you may
  not take are hidden; those the cluster's agent does not allow are shown
  disabled, with the setting that would allow them.

  ![A pod's CPU and memory over six hours, with its requests](docs/detail.png)
- **Keyboard:** <kbd>Ctrl</kbd>/<kbd>⌘</kbd>+<kbd>K</kbd> opens the palette,
  <kbd>/</kbd> jumps to the filter and <kbd>Esc</kbd> closes things. In the
  log search, <kbd>Enter</kbd> and <kbd>Shift</kbd>+<kbd>Enter</kbd> step
  through the matches.
- **Links:** every view and every open panel has its own URL, such as
  `#/c/production/pods?ns=payments&p=1` or
  `#/c/production/pods?o=core/v1/pods/payments/api-0&t=logs`, so you can
  bookmark or share it.

## How it works

```
   Cluster A                          Cluster B
 ┌────────────────┐                 ┌────────────────┐
 │  kartal-agent  │                 │  kartal-agent  │
 └──┬─────────▲───┘                 └──┬─────────▲───┘
    │snapshot │ commands               │         │
    │ (15 s)  │ (long-poll ≤ 25 s)     │         │
    ▼         │                        ▼         │
 ┌──────────────────────────────────────────────────┐
 │  kartal-server    https://example.org/<any/path>/ │
 │   …/              web UI                          │
 │   …/api/v1/*      management API (user tokens)    │
 │   …/agent/v1/*    agent endpoints (agent token)   │
 └──────────────────────────────────────────────────┘
```

- Every interval, the agent gzips a snapshot of its cluster and sends it. The
  server keeps each node's and pod's usage for six hours, one point a minute,
  and checks every snapshot for problems to alert on.
- When the UI needs something the snapshot does not have (logs, an object's
  YAML, events, history, a command in a container) or changes something, the
  server queues a command and wakes the agent's waiting long-poll at once. The
  agent runs the command and posts the result back.
- The server keeps state in memory. Agents resend a full snapshot every
  interval, so a restarted server has everything back within seconds; the
  charts' history, the change timeline, the URL checks' results, sign-in
  sessions and the audit log start over (the audit log is also written to the
  server's log). Settings made in the UI are kept, in a Secret or a file. For
  the same reason the server runs as a **single replica**.

## Installation

### 1. Image

```sh
make image IMAGE=registry.example.org/library/kartal-gozu:0.1.0
docker push registry.example.org/library/kartal-gozu:0.1.0
```

To use a private mirror, point the base images at it with
`--build-arg GO_IMAGE=...` and `--build-arg RUNTIME_IMAGE=...`. One image holds
all three programs. It starts `kartal-server` by default, the agent
deployment runs `kartal-agent`, and the registry's runs `kartal-registry`.

### 2. Server

Create one agent token per cluster, and a token for every user (or just one
admin token):

```sh
openssl rand -hex 24
```

```sh
NS=kartal-gozu   # any namespace you like
kubectl create namespace $NS
kubectl -n $NS create secret generic kartal-server \
  --from-literal=agent-tokens='staging=<token-1>,production=<token-2>' \
  --from-literal=admin-token='<admin-token>'
```

For named users, add a `users` key with one `name:grant:token` per line and
uncomment `KARTAL_USERS_FILE` in `deploy/server/deployment.yaml`; see
[Users and roles](#users-and-roles). To let people sign in with Active
Directory or LDAP, uncomment the `KARTAL_LDAP_*` variables there and put the
service account's password in the Secret as `ldap-password`; see
[Active Directory and LDAP](#active-directory-and-ldap). The manifests also create an empty
Secret, `kartal-server-settings`, where the server keeps the settings made in
the UI, and a Role that lets the server read and change that one Secret and
nothing else. The metric store lives on a 10 GiB volume claim
(`deploy/server/data.yaml`); set its size, and its `storageClassName` if the
cluster has no default one. Set `namespace` and `images` in
`deploy/server/kustomization.yaml`, then:

```sh
kubectl apply -k deploy/server
```

To publish it, see the Traefik example in
`deploy/examples/traefik-ingressroute.yaml`. Open its URL (with the sub-path,
if you use one) and sign in with your token.

### 3. Agent (in every cluster)

```sh
NS=kartal-gozu
kubectl create namespace $NS
kubectl -n $NS create secret generic kartal-agent --from-literal=token='<this cluster’s token>'
```

In `deploy/agent/deployment.yaml`, set `KARTAL_SERVER_URL`, including the
sub-path if there is one. You can limit the watched namespaces with
`KARTAL_NAMESPACES`. The agent reads only, until you allow more: for each
kind of action, set its variable to `"true"` and enable its RBAC file in
`kustomization.yaml`.

| File | Variable | Allows |
|---|---|---|
| `rbac.yaml` | — | Reading everything the UI shows, except Secrets (always included) |
| `rbac-browse.yaml` | `KARTAL_INCLUDE_SECRETS` for Secret names | Browsing every resource type, CRDs included; Helm releases, which Helm keeps in Secrets |
| `rbac-write.yaml` | `KARTAL_ALLOW_WRITE` | Restart, scale, rollback, deleting pods, cordoning nodes, running and suspending CronJobs |
| `rbac-exec.yaml` | `KARTAL_ALLOW_EXEC` | The pod console |
| `rbac-edit.yaml` | `KARTAL_ALLOW_EDIT` | Saving objects edited as YAML (common kinds; widen it in the file) |
| `rbac-volumes.yaml` | `KARTAL_VOLUME_STATS` | How full volume claims and the nodes' disks are, and how much disk each pod uses (ephemeral storage: writable layers, logs, `emptyDir`), asked from each node's kubelet once a minute |
| `rbac-certificates.yaml` | `KARTAL_TLS_SECRETS` | When the certificates of `kubernetes.io/tls` Secrets expire, read every five minutes |
| `rbac-pod-metrics.yaml` | `KARTAL_POD_METRICS` | The metrics that pods expose, read through the API server: a pod's page on request, the watched metrics every 30 seconds, and the collected workloads |
| `rbac-network-checks.yaml` | `KARTAL_NETWORK_CHECKS` | Network checks: starting short-lived pods from the agent's own image in its namespace, on the nodes chosen, reading their logs and removing them |
| `rbac-security.yaml` | `KARTAL_SECURITY_SCAN` | The roles and bindings of the whole cluster, for the [security scan](#security-scans)'s checks of who may do what (roles hold no secrets). The scan runs without it, knowing only the built-in `cluster-admin`, `admin` and `edit` by name |
| `rbac-databases.yaml` | `KARTAL_DATABASES`, `KARTAL_DATABASE_BACKUPS` | The CronJobs and Jobs that back [databases](#databases) up and try restores. The agent must also be allowed to read the Secrets with the databases' passwords, which the file says how to |
| *(a Role you write)* | `KARTAL_BUCKETS`, `KARTAL_BUCKET_FILES`, `KARTAL_BUCKET_RULES` | [Buckets](#buckets) need no RBAC but reading the Secrets with their keys: the Role at the end of `rbac-databases.yaml` is one for it |

Three of these grant more than their feature needs, because Kubernetes
cannot grant less: `rbac-volumes.yaml` gives `get` on `nodes/proxy`, which
reaches every read-only kubelet endpoint; `rbac-pod-metrics.yaml` gives `get`
on `pods/proxy`, which reaches every pod's HTTP endpoints; and
`rbac-certificates.yaml` lets the agent list all Secrets. The agent itself
reads only disk and volume statistics; only pages in the Prometheus text format, whose
metrics are all it passes on (never another page, nor an error page a pod
answers with); and only the `tls.crt` of TLS Secrets, never their keys.

```sh
kubectl apply -k deploy/agent
```

Within a few seconds the cluster shows up as online.

## Users and roles

Every request to the UI and the management API carries a token, and each
token belongs to a user with one of three roles:

| Role | May |
|---|---|
| `viewer` | See everything: lists, details, YAML, logs, events, charts of CPU and memory, alerts, changes, versions, URL checks |
| `operator` | Also restart, scale, roll back, delete pods, cordon nodes, run and suspend CronJobs, read the audit log, and see who made a change |
| `admin` | Also edit YAML, use the pod console, set up e-mail and URL checks, and send test notifications |

The metrics are for the admins of every cluster and namespace only: the
dashboards, Explore, the metric store, the data sources, the store's
Prometheus API, the metrics pods expose and the watched ones. Viewers,
operators and the admins of some clusters or namespaces see none of them;
their Metrics space opens on its alerts. CPU and memory on the pages of
pods, nodes and the cluster stay with everyone who sees them.

### Where a role applies

A role applies everywhere, or only where you say. A *grant* is written as
`role` (everywhere) or `role@scope+scope…`, where a scope is `cluster` (all
of it) or `cluster/namespace`. Either part may be `*` (any) or end in `*` (any
name that starts so):

| Grant | Means |
|---|---|
| `viewer` | viewer in every cluster and namespace |
| `operator@production/payments` | operator in one namespace |
| `operator@production/team-*+staging` | operator in production's `team-…` namespaces and in all of staging |
| `viewer@*/monitoring` | viewer of the `monitoring` namespace in every cluster |
| `operator@registry:team-a` | operator of the [image registry](#image-registry)'s project `team-a`, and of no cluster |

Someone with roles only in some namespaces sees only those namespaces, their
objects and their alerts; the clusters list counts only what they may see.
Nodes, the cluster's usage, cordoning and other cluster-wide things need a
role over a whole cluster (`cluster` or `cluster/*`). The audit log shows
each operator the entries of the places where they are operators. The
server's own settings (e-mail, URL checks, test notifications) need an admin
role everywhere.

A scope `registry:project` is a project of the image registry; it reaches
no cluster, and no cluster's scope reaches the registry. Someone with
roles in the registry alone sees only it.

### Tokens

Users are listed in `KARTAL_USERS` (or the file in `KARTAL_USERS_FILE`) as
`name:grant:token` entries, separated by commas or newlines:

```
# name:grant:token
ayse:admin:3f0c…
oncall:operator:9a1d…
payments:operator@production/payments+staging/payments:77b2…
```

`KARTAL_ADMIN_TOKEN` adds one more user, named `admin`. Tokens are at least
16 characters.

### Passwords

Someone may sign in with a user name and password instead: their entry ends
with the hash of the password rather than a token. `kartal-server
hash-password` makes it, reading the password from its input; for instance,
in the cluster, without the password reaching the screen or the shell's
history:

```sh
read -rs P; printf '%s\n' "$P" | kubectl -n kartal-gozu exec -i deploy/kartal-server -- \
  /usr/local/bin/kartal-server hash-password; unset P
```

```
# name:grant:hash
ali:operator@production/payments:pbkdf2-sha256$600000$…$…
```

Put the entries in the file of `KARTAL_USERS_FILE` (the Secret's `users`
key), where the `$` signs stay as they are. The sign-in page then asks for a
user name and password; tokens keep working next to them, for scripts.
Passwords are at least 10 characters, and hashed with PBKDF2-SHA256 (600,000
iterations, a random salt). Names match regardless of case. Sessions, the
limit on failed attempts and the audit log work as with a directory (below);
with a directory as well, these passwords are tried first. A changed list
takes effect when the server restarts.

### The admin page

Admins of everything manage who may do what in the **Admin** space, next
to Clusters, Metrics, Logs and Images in the top bar, without a restart. What
they change is kept with the other settings (`KARTAL_SETTINGS_SECRET` or
`KARTAL_SETTINGS_FILE`); without either, it lasts until the server stops.
Its pages:

| Page | Shows and does |
|---|---|
| Users | Add someone with a user name and a password, and optionally a full name and an e-mail address; give them grants of their own (a role, a cluster and a namespace each, where `*` and names ending in `*` work as above) and put them in groups. Change any of it later, disable an account (the person cannot sign in, and is told so, until it is turned back on) or remove it. The page also lists the users of `KARTAL_USERS` and the directory's rules, which it leaves alone |
| Groups | A group has grants and gives them to its members: the users named in it (users added here, users of `KARTAL_USERS` who sign in with a password, and directory users by their name) and the members of the directory groups mapped to it, by CN or whole DN. A directory group can so be given access here, next to the rules of `KARTAL_LDAP_GROUPS` |
| Robot accounts | The image registry's robot accounts (see [Image registry](#image-registry)); the registry's admins, who see only this page of the space |
| Access | Pick a cluster and a namespace, or none for the whole cluster, to see who may do what there, with which role and because of which grant: their own, a group's, a directory rule or `KARTAL_USERS`. With the image registry, pick a project of it instead to see its members (see [Image registry](#image-registry)). **Access** next to a user or group lists everywhere they may act |
| Sessions | Everyone signed in with a password or through the directory, with their grants, how they signed in and when the session ends; an admin can end any session |
| Admin log | The audit log, where every change made in the space is, never with a password |

A user's and a group's grants are in two parts: clusters and namespaces,
and the image registry's projects (`viewer` pulls, `operator` also pushes,
tags and deletes, `admin` runs the project and its members). A role in
every cluster and namespace (`*/*`) is a role everywhere, in the registry
too; a role in a project reaches no cluster. Links to the page of before
(`#/c/<cluster>/users/<tab>`) open its page here.

Someone has their own grants and those of all their groups. A change takes
effect at once and ends the open sessions of the people it touches (the
user, or everyone a group reaches), so that their new role applies right
away. Only a password's hash is kept, hashed as above. Names of users added
here cannot be those of `KARTAL_USERS` or `admin`, and no admin can disable
or remove their own account. Users of `KARTAL_USERS` with a token do not get
their groups' grants; those with a password do. Someone added here
changes their own password from their name in the top bar, giving the
current one. Once a first user is added, the sign-in page asks for a user
name and password; signing in tries `KARTAL_USERS`, then these users, then
the directory. The page is there whenever the server has a user (a token, a
password or a directory), not when it lets everyone in. It keeps up to 500
users and 200 groups, with up to 50 grants each.

### Active Directory and LDAP

With `KARTAL_LDAP_URL`, people sign in with their own user name and password,
and the groups they belong to give them their grants. A rule per line, in
`KARTAL_LDAP_GROUPS` (or the file in `KARTAL_LDAP_GROUPS_FILE`), reads
`group => grant`; the group is its CN or, when two groups share a CN, its
whole DN. Someone in several of the groups gets all of their grants, and
those of the groups on the [admin page](#the-admin-page) that name them or
one of their directory groups; someone left with no grant cannot sign in.
The rules may be left empty when the admin page's groups give the access.

```
Kartal-Admins => admin
Platform-Oncall => operator
Team-Payments => operator@production/payments-*+staging
CN=Developers,OU=Groups,DC=example,DC=org => viewer
```

The server looks a person up under `KARTAL_LDAP_USER_BASE` by
`sAMAccountName` (or `KARTAL_LDAP_USER_ATTR`, such as `uid`) and checks the
password by binding as them. To look people up it binds either as a service
account (`KARTAL_LDAP_BIND_DN` and `KARTAL_LDAP_BIND_PASSWORD` / `_FILE`) or,
in Active Directory, as the person themselves (`KARTAL_LDAP_UPN_DOMAIN`, such
as `example.org`, which makes `user@example.org`). Use `ldaps://`, or
`ldap://` with `KARTAL_LDAP_STARTTLS=true`; a private CA goes in
`KARTAL_LDAP_CA_FILE`. Groups come from `memberOf`, which lists the groups a
person is directly in. With `KARTAL_LDAP_NESTED_GROUPS=true`, Active
Directory is also asked for every group someone is in through other groups
(its `LDAP_MATCHING_RULE_IN_CHAIN`), under `KARTAL_LDAP_GROUP_BASE`, by
default the domain of `KARTAL_LDAP_USER_BASE`; a rule for a parent group
then covers the members of the groups inside it. Someone whose groups match
no rule is told which groups the directory gave (so is the audit log), for
whoever writes the rules.

People may write their name as `ayse`, `EXAMPLE\ayse` or, in Active
Directory, `ayse@example.org`; the audit log names them as the directory
does. Someone whose password has expired or must be changed, or whose
account is disabled or has expired, is told so (Active Directory says that
only after the right password); every other refusal reads "wrong user name
or password".

A sign-in gives a session that lasts `KARTAL_SESSION_TTL` (12 hours by
default), kept in the server's memory; signing out ends it at once. A user
has at most 100 at a time: one more ends the oldest. Tokens
from `KARTAL_USERS` keep working next to directory sign-in, for scripts. Five
failed attempts for a name within 15 minutes, or 30 within a minute in all,
make the server turn further attempts away for a while; every attempt is in
the audit log. The image registry's robot accounts, and a session's token
given to it as the password, are not limited: their secrets are random and
too long to guess, and someone guessing passwords cannot so stop CI's pushes
and the nodes' pulls. A restart of the server ends every session.

What a role allows is still limited by what each cluster's agent allows: a
button the agent would refuse is shown disabled.

Every change a user's role allows goes to the audit log with the user, the
object and whether it worked. The UI shows the last 1,000 entries to
operators and admins; the server's log keeps all of them.

## Notifications

The server watches every snapshot. A problem that lasts `KARTAL_ALERT_AFTER`
(two minutes by default) is sent to every configured channel. Problems that
start together, or end together, go out as one message per cluster, and
resolved problems are sent too. Problems that came due while no channel was
on are sent as soon as one is.

Critical problems, such as a node that is not ready or a workload with
nothing ready, can go out sooner: `KARTAL_ALERT_AFTER_CRITICAL` (for example
`30s`) is how long they must last. A problem people were told of as a
warning is sent once more when it becomes critical and stays so for that
long.

A notification that cannot be delivered is sent again after 5 and after 30
seconds before it is given up, so a relay or a webhook that is away for a
moment loses nothing; the Alerts page lists the last deliveries with what
went wrong.

With `KARTAL_DATA_DIR` set, the alerts are kept there (`alerts.json`): after
a restart a problem is still there since it began, and whoever was told of
it is not told again. What ended while the server was away is resolved by
the first report of its cluster; the URL checks, watched metrics and log
rules get five minutes to find their problems again before these count as
resolved. Without the directory a restart starts over, and sends every
problem that is still there once more.

| Problem | When |
|---|---|
| Agent offline | the agent has been silent longer than `KARTAL_STALE_AFTER` |
| Node not ready | a node is not ready |
| Node under pressure | a ready node reports `DiskPressure`, `MemoryPressure` or `PIDPressure`, and starts evicting pods |
| Pod failing | `CrashLoopBackOff`, `ImagePullBackOff`, `ErrImagePull`, `OOMKilled`, `Evicted` and similar, in init containers too; one that crashes again and again is told of once, and is over once it has not crashed for 10 minutes; a Job's finished pods are left to the Job, how a pod that runs once (`restartPolicy: Never`, as a CI job's) ended to who started it, and a failed pod that its Deployment, StatefulSet or DaemonSet already replaced is only counted as left behind |
| Workload degraded | fewer replicas are ready than wanted |
| Job failed | a Job gave up (its `Failed` condition); one still retrying is not a problem yet |
| Volume claim unbound | a claim is not bound |
| Volume filling up | a volume is 85% full (a warning) or 95% (critical), by space or by inodes; needs `KARTAL_VOLUME_STATS` on the agent |
| Node disk filling up | a node's root disk, or its images' disk when they have one of their own, is 80% full (a warning) or 90% (critical), by space or by inodes: before the kubelet starts evicting pods (85% for images, 90% for the root disk by default); needs `KARTAL_VOLUME_STATS` on the agent |
| Certificate expiring | a TLS Secret's certificate, or that of an address a URL check asks, expires within 14 days (a warning) or 3 days (critical), or has expired |
| Address not answering | a URL check fails: no answer, an error status, the wrong status or text, or a certificate that cannot be trusted |
| Metric past its limit | a watched metric's latest value is above or below the limit set for it |
| Log lines past their limit | more lines match a [log rule](#log-rules) than it allows |
| Error budget burning | an [SLO](#slos-and-error-budgets) uses up its error budget too fast |
| Rollout stuck | a new version is not out after 10 minutes: not every replica runs it and is ready. It says what its pods wait for, such as an image that does not pull, or nodes with too little memory left |
| Agent version differs | a cluster's agent has run another version than the server for 30 minutes, which may not report all the server asks of it; nothing is told while either was built without a version |
| Security finding | the latest [security scan](#security-scans) found something high or critical in an object (a privileged container, a password in a ConfigMap, a workload whose token can do everything; the level is `KARTAL_SECURITY_ALERT_SEVERITY`): one alert per object, a warning, until a scan no longer finds it, it is accepted or the object is gone. The cluster's own namespaces raise none |
| App scan finding | the latest [app scan](#app-scans) of an app found something high or critical (a `.env` or `.git` left open, a secret in a page, a token whose signature is not checked; the level is `KARTAL_SECURITY_ALERT_SEVERITY`): one alert per app, a warning, until a scan no longer finds it or it is accepted |
| Database backup failed | the last backup of a [database](#databases) failed, until one works |
| No recent database backup | the last good backup of a database backed up daily is more than 26 hours old (critical) |
| Database backup does not restore | the last tried restore failed (critical) |
| Database replica behind | a replica of a [database](#databases) is further behind than the limit set for it, until it is within half of that |
| Database replica missing | fewer replicas are connected than the database should have, at two looks in a row |
| Database cannot be watched | how a database's replicas are doing could not be asked three times in a row, its user may not see it, or its Service leads to a replica, which does not know how many there are |

The levels can be changed with `KARTAL_ALERT_VOLUME_WARNING` and
`KARTAL_ALERT_VOLUME_CRITICAL` (percent), `KARTAL_ALERT_NODE_DISK_WARNING`
and `KARTAL_ALERT_NODE_DISK_CRITICAL` (percent), and
`KARTAL_ALERT_CERT_WARNING_DAYS` and `KARTAL_ALERT_CERT_CRITICAL_DAYS`. The
lists in the UI mark volumes, nodes and certificates at the same levels.

Channels, any number of them together:

- **Microsoft Teams:** `KARTAL_ALERT_TEAMS_URL`, the URL of a Teams workflow
  ("Post to a channel when a webhook request is received"). Messages are
  Adaptive Cards. A post in a channel notifies nobody by itself: name the
  people to mention in `KARTAL_ALERT_TEAMS_MENTIONS`, by sign-in name or
  object ID, separated by commas and optionally with the name to show
  (`Ada Lovelace <ada@example.org>, grace@example.org`). They are mentioned
  when a critical problem starts, or when any does with
  `KARTAL_ALERT_TEAMS_MENTION_ON=all`; never for what was resolved.
- **E-mail:** set up on the Alerts page, by an admin (see below), or with
  `KARTAL_SMTP_ADDR` (`host:port`), `KARTAL_SMTP_FROM`, `KARTAL_SMTP_TO`
  (comma-separated), and optionally `KARTAL_SMTP_USERNAME` and
  `KARTAL_SMTP_PASSWORD` / `_FILE`. Port 465 uses TLS from the start; on
  other ports STARTTLS is used when the server offers it. A password is sent
  only over TLS, or to a relay on localhost.
- **Webhook:** `KARTAL_ALERT_WEBHOOK_URL` receives a JSON document.

### E-mail settings in the UI

On the Alerts page, **E-mail settings** (admins only) asks for the SMTP
server, the sender, the recipients and, if the server needs them, a user name
and password. **Send a test e-mail** tries the settings in the form before
anything is saved; **Save** keeps them and the channel starts at once, with no
restart.

- The settings are kept in the Secret named by `KARTAL_SETTINGS_SECRET`, in
  the server's own namespace (the manifests create `kartal-server-settings`),
  or in the file named by `KARTAL_SETTINGS_FILE` when the server runs outside
  Kubernetes. With neither, they last until the server restarts, and the form
  says so.
- The password is never sent back to the browser. Leave the field empty to
  keep the saved one; with another server it must be given again, as the
  saved one is not sent to a new address.
- When the `KARTAL_SMTP_*` variables are set, they win: the form shows them
  and cannot change them.
- Every save and every test goes to the audit log.

Set `KARTAL_PUBLIC_URL` to the UI's address so messages link to it. Outbound
requests honour `HTTPS_PROXY`. The Alerts page shows active and recent
problems, the channels and the last deliveries; admins can send a test.

### Silences and maintenance windows

A silence keeps alerts from being notified for a while: **Silence** next to
an active problem, for that one, or **Maintenance window**, for a cluster, a
namespace (`shop-*` covers the namespaces it starts), a kind of problem or an
object, now or later, for up to 31 days. The alerts it covers still show,
marked silenced; nobody is told of them while it lasts. Those still there
when it ends are notified then, and those that end within it never are; a
problem notified before the silence still gets its "resolved" message.

Operators set and end silences over what they operate: one namespace takes
an operator of it, a whole cluster or a pattern of namespaces an operator
of the cluster, and every cluster (the URL checks too) an operator
everywhere. Everyone sees the silences over what they see. They are kept
with the other settings, and every one set or ended goes to the audit log.

### Log rules

Some problems leave the pods running and show only in the logs: an
application that cannot reach its database, requests that time out. A log
rule counts, every minute, the lines of an
[Elasticsearch data source](#data-sources-prometheus-and-elasticsearch) that
match a query over the last while (1 minute to 24 hours), and is an alert
when there are more than it allows:

| | |
|---|---|
| Query | Lucene syntax, as in Explore: `log.level:ERROR AND kubernetes.namespace:shop` |
| Count over the last | 5 minutes by default |
| Alert above | this many lines; `0` alerts on any line |
| Severity | warning or critical |
| Index | another index pattern than the data source's, if need be |

**Log rule** on the Alerts page (admins only, as a rule counts in every
namespace's lines) makes one; **Count now** tells what it would find before
it is saved. The page lists the rules with their last count. The count is
exact, also above the ten thousand a search stops at. A rule that cannot be
counted, because the Elasticsearch does not answer or its data source is
gone, says so in the list and keeps its alert as it was: neither raised nor
resolved. At most 50 rules; they are kept with the other settings, and every
change goes to the audit log.

### SLOs and error budgets

An SLO (service level objective) promises that so many of a service's
requests go well over some days, such as 99.9% over 30 days. The rest is its
error budget: what may go wrong before the promise is broken. **SLO** on the
Alerts page makes one, and **Measure now** tells how it would be doing before
it is saved:

| | |
|---|---|
| Requests counted in | Traefik's metrics, in the server's own [metric store](#metric-store) or a Prometheus data source; Elastic APM, in an Elasticsearch data source; or a MinIO's own metrics, in the metric store |
| Service | as the source names it, picked from those it has. In Traefik's names `*` is anything between two dashes: an IngressRoute's service ends in a hash that changes with the route's rule, so `shop-web-*@kubernetescrd` goes on counting after a change. A MinIO goes by its namespace and workload, such as `storage/minio`, or `production/storage/minio` for that of one cluster only |
| Target | above 0 and below 100 percent: at 100 there is no error budget |
| Window | 1 to 90 days, 30 by default |

Requests are counted, not sampled:

- **Traefik**: `traefik_service_requests_total`; those answered with a 5xx
  are bad, all others good. Have the [metric store](#metric-store) collect
  Traefik's pods first.
- **Elastic APM**: `metrics-apm.transaction.1m-*`, by `event.outcome`:
  `success` is good, `failure` bad, and `unknown` is left out. Each document
  there stands for as many transactions as its `_doc_count` says. The traces
  are never counted, as they may be sampled. The data source's user needs to
  read that index, and nothing else.
- **MinIO**: `minio_s3_requests_total`; those answered with a 5xx are bad, as
  `minio_s3_requests_5xx_errors_total` counts them. Apps mostly ask a MinIO
  from within its cluster, past any Traefik; here those requests count too.
  Start the MinIO with `MINIO_PROMETHEUS_AUTH_TYPE=public` and have the metric
  store collect `/minio/v2/metrics/cluster` at its API port, 9000. Where
  several pods make up one MinIO, each tells of all of them: the shares stay
  right, and the numbers of requests are that many times too high. A MinIO
  that is down counts nothing, neither good nor bad: the SLO then says that it
  has no metrics, and the pod's own alert tells of the rest.

With the error rate being bad / (good + bad), and what is allowed 1 − target:

| | |
|---|---|
| SLI | 1 − error rate, over the window |
| Error budget left | 1 − error rate / allowed. 0% is used up; below that the promise is broken |
| Burn rate | error rate / allowed. At 1 the budget lasts exactly the window, at 2 half of it |

Each SLO is measured every minute, and alerts when its budget burns too fast
over a long and a short window at once: the long one says that it matters,
the short one that it still goes on, so the alert ends soon after the problem
does.

| Severity | Burn rate | Over |
|---|---|---|
| critical | above 14.4 (2% of 30 days' budget in an hour) | 1 hour and 5 minutes |
| warning | above 6 (5% of it in six hours) | 6 hours and 30 minutes |

When every request fails the burn rate is 1 / (1 − target), so a target below
about 93% never becomes critical and one below about 83% never alerts; the
form says so.

- Without traffic the list says *no data*, not 100%.
- A source that cannot be reached is an error, not a count of zero failures.
  The SLO's alert stays as it was: neither raised nor resolved.
- A service of the same name in several clusters, or in APM in several
  environments, is added up.
- When the source has less data than the window, as Traefik's metrics have in
  their first month, the list says how much there is.

The results are kept in the metric store as `kartal_slo_sli`,
`kartal_slo_budget_remaining` (both 0 to 1) and `kartal_slo_burn_rate`
(with a `window`: `5m`, `30m`, `1h` or `6h`), with the labels `slo` and
`service`. The first SLO brings a [dashboard](#dashboards) of them along, to
be changed like any other. Their history begins when the SLO is added, and
again when it gets another name.

As all metrics, SLOs are for the admins of every cluster and namespace; their
alerts are seen as those of the log rules are. At most 50; they are kept with
the other settings, and every change goes to the audit log.

## URL checks

The server can watch addresses itself: the sites your clusters serve, and
anything else that people depend on. Admins add them on the **URL checks**
page, where **Try now** asks the address once before the check is saved.
Each check has:

- the address (`http://` or `https://`) and a name;
- how often to ask it, from every 30 seconds to every hour, and how long to
  wait for an answer;
- what counts as up: by default any status below 400, after up to five
  redirects; optionally an exact status, and a text that the answer must
  contain;
- whether to skip verifying the certificate, for a private CA (its expiry is
  watched all the same).

The page shows each check's state and how long it has been in it, a bar for
each of the last 24 hours, the share of good answers, the response time and
when the certificate expires. A failing check raises *Address not answering*
and a certificate close to its end *Certificate expiring*; these alerts
belong to no cluster and go to the same channels. Every change to the checks
is in the audit log.

The checks are kept with the other settings (`KARTAL_SETTINGS_SECRET` or
`KARTAL_SETTINGS_FILE`); their results, 24 hours of them, in memory. Requests
come from the server, so the addresses must be reachable from where it runs;
they honour `HTTPS_PROXY` and `NO_PROXY`. At most 200 checks, and 20 requests
at a time.

## Logs

kartal-logs keeps the lines of every pod, and of servers outside the
clusters, and the **Logs** space searches them. kartal-logship sends them:
as a DaemonSet it follows the files the kubelet keeps under
`/var/log/pods` on each node, and on a server (Linux or Windows) the files
it is told to. Both run from the Kartal Gözü image (or the same binary
built for the server), and only the standard library is used.

```
 nodes: kartal-logship ──┐                ┌── kartal-server ── the UI
                         ├─ HTTP(S) :8088 ─┤   (searches :8089 for the user)
 servers: kartal-logship ┘   kartal-logs  ┘
```

- **Sources and tokens.** Each source sends with a token of its own:
  `KARTAL_LOGS_TOKENS` holds `source=token` entries, and the source is the
  token's, whatever a push says. Name a cluster's source as the cluster is
  named in the server: its lines are then seen as its objects are (all of
  them with a role over the whole cluster, those of the namespaces one has
  a role in otherwise). A source of servers outside the clusters is seen
  with a role over everything only.
- **What a line carries.** Its time (the runtime's, or one at the start of
  a server's line, in `KARTAL_LOGSHIP_TIMEZONE` when it names no zone), its
  level (a JSON line's level field, or the first level word near its start:
  ERROR, WARN, INFO, DEBUG and their kin), whether it went to stderr, and
  its labels: namespace, workload, pod, container and node in a cluster,
  host and file on a server. The lines of a stack trace (those that start
  with a space or a tab, `Caused by:`, `... 12 more`, `--- End of stack
  trace`) are one, though the other of stdout and stderr had lines in
  between, and so are the pieces of a line the runtime split;
  `KARTAL_LOGSHIP_MULTILINE_START` says what a message's first line looks
  like instead.
- **Nothing lost, nothing twice.** kartal-logship keeps how far it sent
  each file (`KARTAL_LOGSHIP_STATE`), follows files as they are rotated or
  cut, and sends a batch again, later and later, until kartal-logs takes
  it, reading nothing more meanwhile. kartal-logs writes a stream's lines
  to disk once they are 512 KiB or ten seconds old; a crash of kartal-logs
  loses at most those ten seconds.
- **Kept.** Lines are compressed in hourly segments on kartal-logs'
  volume for `KARTAL_LOGS_RETENTION_DAYS` (7), the oldest going first once
  they take more than `KARTAL_LOGS_MAX_GB`; lines older than the retention
  are not taken.

The pages:

- **Search:** the lines of a time (the last 5 minutes to 7 days, or a
  bar of the histogram), newest first, 300 at a time, with the histogram of
  their levels. Each level's button says how many lines it has, and the
  sidebar's filters, under the pages, how many lines (and errors) each
  source, namespace, workload, pod, container, node, host and file has, in
  a group each that opens by its name (a long one with a search of its
  own): ticking values narrows the search, on Patterns and By pod as well
  as here. A line opens on its fields
  (each one a search), its labels and the lines around it in its stream.
  **Live** adds the new lines every two seconds. The search is in the
  address: send it to someone. The text is words that must all be there,
  case aside, and:

  | Text | Finds |
  |---|---|
  | `timeout "connection refused"` | lines with both, the second as a phrase |
  | `-healthz` | lines without the word |
  | `/ORA-\d+/` | a regular expression (RE2) |
  | `status=500 user!=admin` | a field of a JSON or logfmt line (`http.status` for a nested one) |
  | `duration_ms>1000 code>=400` | fields compared as numbers; `1.5s` counts as 1.5 |
  | `path~^/api/` | a field matching an expression |

- **Patterns:** the lines that differ only in their numbers, IDs,
  addresses and quoted values counted together, the most common first,
  with their levels, the pods that wrote most of them and their newest line.
- **By pod:** how many lines, errors and warnings each container of each
  pod wrote (each file of each server), by workload.
- **Sources:** what each source sends a minute, when it last did, and, for
  admins, how much the store holds.

A pod's Logs tab opens its stored lines too, those of its earlier
containers included.

### Setting it up

```sh
NS=kartal-gozu
SECRET=$(openssl rand -hex 24)
CLUSTER_TOKEN=$(openssl rand -hex 24)
# The secret the server and the store share, and each source's token.
kubectl -n $NS patch secret kartal-server --type merge -p "{\"stringData\":{\"logs-secret\":\"$SECRET\",\"logs-tokens\":\"production=$CLUSTER_TOKEN\"}}"
kubectl -n $NS create secret generic kartal-logship --from-literal=token=$CLUSTER_TOKEN
kubectl apply -k deploy/logs
kubectl apply -k deploy/logship
```

Then give the server `KARTAL_LOGS_URL=http://kartal-logs:8089` and
`KARTAL_LOGS_SECRET_FILE=/etc/kartal/logs-secret` (commented out in
`deploy/server/deployment.yaml`).

A server outside the cluster sends over HTTPS: publish the push API
(`deploy/examples/traefik-logs.yaml`, which lets `/logs/v1/push` alone
through), add a source of its own to `logs-tokens`
(`production=…,legacy=…`), and run kartal-logship there:

```sh
KARTAL_LOGS_URL=https://logs.example.org \
KARTAL_LOGS_TOKEN_FILE=/etc/kartal-logship/token \
KARTAL_LOGSHIP_FILES=/opt/jboss/server/default/log/server.log,/var/log/nginx/*.log \
kartal-logship
```

With systemd, as a unit whose `ExecStart` is that; on Windows, as a
service with NSSM or as a scheduled task at start-up (it keeps its place in
`%ProgramData%\kartal-logship`). kartal-logs can speak HTTPS itself instead
(`KARTAL_LOGS_TLS_CERT_FILE`, `KARTAL_LOGS_TLS_KEY_FILE`).
`KARTAL_LOGSHIP_CA_FILE` trusts a CA of one's own.

| kartal-logs | Default | Meaning |
|---|---|---|
| `KARTAL_LOGS_SECRET` / `_FILE` | — | The secret shared with the server |
| `KARTAL_LOGS_TOKENS` / `_FILE` | — | `source=token` entries, separated by commas or lines |
| `KARTAL_LOGS_DATA_DIR` | `/var/lib/kartal-logs` | Where the lines are kept |
| `KARTAL_LOGS_RETENTION_DAYS` | `7` | How long |
| `KARTAL_LOGS_MAX_GB` | none | The most they may take; the oldest go first |
| `KARTAL_LOGS_LISTEN`, `_ADMIN_LISTEN` | `:8088`, `:8089` | The push API, and the search API for the server |
| `KARTAL_LOGS_TLS_CERT_FILE`, `_KEY_FILE` | — | HTTPS for the push API |

| kartal-logship | Default | Meaning |
|---|---|---|
| `KARTAL_LOGS_URL` | — | Where kartal-logs takes lines |
| `KARTAL_LOGS_TOKEN` / `_FILE` | — | The source's token |
| `NODE_NAME` (or `KARTAL_LOGSHIP_NODE`), `KARTAL_LOGSHIP_PODS_DIR` | —, `/var/log/pods` | On a node: its name, and the pods' logs |
| `KARTAL_LOGSHIP_EXCLUDE_NAMESPACES` | — | Namespaces whose lines are not sent |
| `KARTAL_LOGSHIP_FILES` | — | On a server: the files, as globs separated by commas |
| `KARTAL_LOGSHIP_HOST` | the host name | The host label of a server's lines |
| `KARTAL_LOGSHIP_START` | `beginning` for pods, `end` for files | Where the files there at the first start are read from |
| `KARTAL_LOGSHIP_STATE` | `/var/lib/kartal-logship/positions.json` | How far each file was sent |
| `KARTAL_LOGSHIP_MULTILINE_START` | — | An expression a message's first line matches |
| `KARTAL_LOGSHIP_TIMEZONE` | the server's | The zone of a file's own times |
| `KARTAL_LOGSHIP_CA_FILE`, `_INSECURE` | —, `false` | Trust a CA of one's own, or any |
| `KARTAL_LOGSHIP_LISTEN` | — | An address for `/`, a health check |

The push API is `POST /logs/v1/push` with the source's token as a bearer
token and, gzipped or not, `{"streams": [{"labels": {"namespace": …, "pod":
…}, "entries": [{"t": <Unix nanoseconds or RFC 3339>, "m": "text", "l":
"error", "e": true}]}]}`: anything that can send JSON over HTTP can send
lines. A push sent again, as its answer did not come, is not kept twice
when it has the same `Kartal-Batch` header, a name of its own of at most 64
characters. One refused with 400 or 413 will not be taken however often it
is sent; after any other error, send it again.

## Metric store

Besides watching single metrics, the server can keep every metric of chosen
workloads on its own disk, as a Prometheus server would, but read through
the agents like everything else. On a workload's **App metrics** tab,
**Collect always** starts collecting its running pods at the port and path
shown (or a single pod by itself); the sources found on the **Metrics** page
offer the same button. Regular expressions on the metric's name keep the
store small: only `http_.*|process_.*`, say, or everything but `go_gc_.*`.

Each round, every collected pod's whole page is read and stored with four
labels added: `cluster`, `namespace`, `pod` and `workload` (a label of the
pod's own with one of those names is kept as `exported_<name>`), and an `up`
series says whether the pod answered; one that is collected at several
addresses is up when any of them answered. **Collect always** is offered once
an address answered with metrics. The **Metrics** page lists the
collected workloads with how many pods answered, how many samples they gave
and any error. When the connection to a pod was dropped on the way
(`i/o timeout`, `context deadline exceeded`), the row offers to check the
NetworkPolicies of the pod's namespace: those that select the pod, their
rules and what each lets reach the port. The API server reads a pod's
metrics from the nodes' network, so a policy that lets in only pods (a
`namespaceSelector` or `podSelector`) keeps it out; for that case the page
writes a policy to apply that lets every source reach that port of the
workload's pods, next to the others.

Admins set how often to read (every 10 seconds to every hour, 30 seconds by
default) and how long to keep the data: by default until someone deletes it.
**Delete a range** removes every sample between two moments, of every
cluster; the page shows how much each stored day takes on disk.

The store is a directory, `KARTAL_DATA_DIR`, with a folder per day (UTC):
the series of the day and their samples, compressed the way Prometheus does
it, to 2 to 4 bytes a sample, and once the day is over an index of where
each series' samples are, so that a query over many days holds only what
it reads. Samples still in memory are written every minute and when the
server stops. Earlier versions cut every series' chunk at every one of
those writes, so that today's day held a little memory a minute for each
series, enough to fill the server's by the afternoon; on starting, the
server writes such days again in full chunks, in the background. Without
`KARTAL_DATA_DIR` there is no store. Collecting needs
`KARTAL_POD_METRICS` on the agent, as reading a pod's page does; one round
reads at most 100 pods of a workload and 20 000 samples of a pod, at most
200 workloads in all, two commands at a time for each cluster. A day keeps
at most 100 000 series, and none whose labels take more than 16 KiB, so
that an app that puts request IDs in its labels cannot fill the server's
memory; the collected workloads say when that happens.

### Explore

The **Explore** page charts the store the way Grafana's Explore does, in the
query language of Prometheus (PromQL): `sum by (pod)
(rate(http_requests_total{namespace="shop"}[$__rate_interval]))`. It has

- several queries on one chart, each with a legend such as `{{pod}}`, and a
  builder that writes a query from a metric, a function (rate, increase,
  the 50th to 99th percentile of a histogram...), an aggregation, labels to
  group by and filters on the cluster, namespace, workload and pod;
- completion of metric names, functions, label names and label values as
  you type;
- ranges from the last 5 minutes to the last 30 days, or any two moments;
  dragging across the chart zooms in, and **Back** and **Zoom out** go the
  other way; the queries can run again every few seconds;
- lines, areas or stacks, with units (bytes, seconds, percent, per second,
  or guessed from the metric's name); a legend with each series' mean,
  largest and last value, where a click shows only that series; a table of
  the values, and a CSV of every point;
- eight colours that stay apart for colour-blind eyes too, then the same
  with dashed and with dotted lines; past 24 series the rest are drawn in
  grey, named in the legend and under the pointer. A series keeps its colour
  while it is on the chart: hiding a query, running again or another series
  coming or going recolours none of the others.

`$__rate_interval` is a window that always holds a few samples (four
readings, or a step and a reading), `$__interval` the step and `$__range` the
whole range. The page's address keeps the queries and the range, to share
them. **Explore** buttons open it from a pod's metrics, a watched metric and
a collected workload.

The language covers selectors with `=`, `!=`, `=~` and `!~`, ranges and
`offset`; `sum`, `avg`, `min`, `max`, `count`, `group`, `stddev`, `stdvar`,
`topk`, `bottomk` and `quantile` with `by` and `without`; arithmetic,
comparisons (with `bool`) and `and`, `or`, `unless`, with `on`, `ignoring`,
`group_left` and `group_right`; and the functions `rate`, `irate`,
`increase`, `delta`, `idelta`, `deriv`, `predict_linear`, `resets`,
`changes`, the `*_over_time` family, `histogram_quantile`, `label_replace`,
`label_join`, `abs`, `ceil`, `floor`, `round`, `clamp`, `clamp_min`,
`clamp_max`, `exp`, `ln`, `log2`, `log10`, `sqrt`, `sgn`, `absent`,
`absent_over_time`, `scalar`, `vector`, `time` and the date functions. Not
supported: subqueries, `@` and native histograms. Like Prometheus, a series
counts at a moment if it has a sample in the 5 minutes before. A query
returns at most 11 000 steps and stops after 30 seconds.

### Data sources: Prometheus and Elasticsearch

Next to the store, Explore queries the Prometheus and Elasticsearch (or
OpenSearch) servers that admins set up with **Data sources** on that page.
Each query picks its source:

- a **Prometheus** is queried in PromQL as the store is, with completion of
  its own metrics and labels; `$__rate_interval` goes by its scrape interval;
- an **Elasticsearch** charts the documents that match a Lucene query
  (`log.level:ERROR AND kubernetes.namespace:shop`) per step: how many, or
  the average, sum, minimum, maximum, number of distinct values or a
  percentile of a field, for all of them or for each of the most common
  values of another field (`kubernetes.pod.name`); or lists the newest of
  them as **logs**, with how many match per step, each line opening into its
  document.

The server asks a source itself, through `HTTPS_PROXY` if one is set, or a
cluster's agent asks it, for a source that only the cluster reaches. The
agent then needs the source's address in `KARTAL_DATASOURCE_URLS` (base URLs
separated by commas): it reaches nothing outside that list, follows no
redirects, and sends no headers but authentication and content types.
Sources may sign in with a user name and password, a bearer token or an
Elasticsearch API key; these are kept with the other settings, and the UI
never gets them back. **Try** asks the source what it is before it is saved.

Like all metrics, the sources are queried by the admins of every cluster and
namespace only.

### The store as a Prometheus, for Grafana

Below `/prometheus`, the server answers as Prometheus's HTTP API does
(`query`, `query_range`, `labels`, `label/<name>/values`, `series`,
`metadata`), so Grafana, or anything else that reads Prometheus, can use the
store as a Prometheus data source: give it
`https://kartal.example.org/prometheus` (with your sub-path, if any) and the
token of an admin of every cluster and namespace as a bearer token, in a
custom `Authorization` header. Like all metrics, the store answers no one
else.

### Dashboards

The **Dashboards** page keeps pages of panels over the store and the data
sources, as Grafana's dashboards do:

- **Panels**: a graph (lines, areas or stacked), a number (the last, current,
  mean, largest, smallest or total value, colored by a warning and a critical
  threshold, with its trend), a table, Elasticsearch logs, or a text with
  headings, lists and links. Each has Explore's queries, and is laid out on
  twelve columns: drag it by its title to move it, by its corner to resize
  it.
- **Variables** offer the values of a label, of the store's or a
  Prometheus's series, such as the namespaces; the series may use the
  variables before them, so that `pod` can follow `namespace`. Queries use
  them as `$name`: in PromQL, several values (or All) become a regular
  expression for `=~`; in a Lucene query, an `OR` of phrases.
- **One range for all of it**, picked or zoomed into by dragging across a
  graph, and read again every so often if you like. The address keeps the
  range and the values picked, to share them.
- **From Explore and back**: *Add to dashboard* puts Explore's queries on a
  dashboard; a panel's ↗ opens it in Explore with the values picked, and
  *Edit the queries in Explore*, while editing, brings them back with
  *Apply to the panel*.
- **Import and export**: a dashboard downloads as JSON and comes back from
  it. A Grafana dashboard's JSON is taken over too: its PromQL panels in
  their order on the page (rows included), their sizes, units, thresholds
  and statistics, and its `label_values()` variables; their queries read the
  store or a Prometheus data source, as you choose. What it cannot take
  (Loki panels, interval variables) is listed.
- **As JSON, in place**: while editing, *JSON* shows the whole dashboard as
  Export gives it. Change it there, or paste another dashboard (a Grafana
  one too) in its place, and save: the dashboard keeps its address, and a
  change someone saved meanwhile is not overwritten. A panel's editor has
  *JSON* too, for that panel alone. What a dashboard does not hold is left
  out, and named.

Like all metrics, the dashboards are for the admins of every cluster and
namespace, who make, change and remove them. Saving a dashboard someone
else saved meanwhile is refused, and offered as a copy instead.
They are kept with the other settings (`KARTAL_SETTINGS_SECRET` or
`KARTAL_SETTINGS_FILE`), up to 100 dashboards and 600 KiB in all.

## Security scans

An agent with `KARTAL_SECURITY_SCAN=true` looks at how its cluster is set
up for security, from what the Kubernetes API holds. It runs nothing in the
containers and needs nothing installed in the cluster, so it works the same
on any distribution, for apps in any language; it knows Windows nodes and
their pods, to which Linux's settings do not apply. It checks:

- **What workloads may do to their nodes:** privileged containers, Windows
  HostProcess containers, the node's process IDs, IPC or network,
  directories of the node (`hostPath`: the container runtime's socket, `/`
  or the kubelet's files are critical, read-only ones less so), ports of the
  node, dangerous capabilities, an unmasked `/proc`, unsafe kernel settings;
  the containers `kubectl debug` added to a pod too.
- **Whom they run as, and how tightly:** root (`ContainerAdministrator` on
  Windows), privilege escalation, seccomp and AppArmor turned off or not
  set, capabilities not dropped, a writable root filesystem, images without
  a fixed version, and development or debug modes left on
  (`ASPNETCORE_ENVIRONMENT=Development`, `NODE_ENV`, Flask's and Django's
  debuggers and the like).
- **Secrets in the open:** passwords, tokens and keys in environment
  variables (in an option of a `JAVA_OPTS` too), command lines and
  ConfigMaps, whole files included (an `appsettings.json` with a connection
  string, a `.env`, a private key, the users' passwords of a Keycloak realm
  to import, a database script's `CREATE ROLE … PASSWORD '…'`,
  `IDENTIFIED BY '…'` or psql `\set`). A setting that names a Secret of the
  cluster (`KARTAL_SETTINGS_SECRET=kartal-server-settings`, when the agent
  may list Secrets, whose names alone it reads; by its name in the same
  namespace, or by `namespace/name` in any) or where
  to get one from (Argo CD Image Updater's `pullsecret:`, `env:` and
  `ext:`) is none, and so is a variable of psql (`PASSWORD :'app_password'`
  of an init script); a password the same as a Secret's name
  (`POSTGRES_PASSWORD=postgres`) is still one, and a weak one.
- **What is reachable from outside:** NodePort and LoadBalancer Services
  (and whether a load balancer admits only some addresses), Services with
  `externalIPs`, Ingress hosts without TLS, namespaces without a
  NetworkPolicy or a Pod Security level.
- **Who may do what:** roles given to anonymous users, `cluster-admin` given
  to people and service accounts (to everyone signed in, `system:authenticated`,
  or every service account, `system:serviceaccounts`, it is critical), and
  workloads whose service account token can read Secrets, start pods or run
  commands in them, impersonate, or give itself more, whether given to the
  account or to a group it is in. The roles of the whole cluster need
  `rbac-security.yaml`.

Only findings leave the cluster. A secret found is masked, its first
characters and its length, and fingerprinted with a key the agent keeps
(`KARTAL_SECURITY_KEY`, or else its token): the same value shows the same
fingerprint, so a password used in several places can be told, and nobody
who reads the report can try passwords against it.

The server scans each cluster whose agent allows it every
`KARTAL_SECURITY_SCAN_EVERY` (a day), one cluster at a time, and an admin of
the whole cluster can scan at once from the **Security scan** page. The page
shows the findings by severity and by check, what each check means and what
to do about it, and what the scan could not check and why. Findings in the
cluster's own namespaces (`kube-system` and the like, whose components often
need what apps should not have) are shown only when asked for. **CSV**
downloads the findings the filters leave, secrets masked as on the page. An
assistant asks for them with the `security_findings`
[MCP tool](#mcp-ai-assistants-and-agents), and scans with `security_scan`.

An admin can **accept** a finding, or every finding of its check on the
object, in its namespace or in the whole cluster, with a reason, and until
a date if wanted. An accepted finding stays in the list, marked, and raises
no alert; once the date passes, it raises its alert again. Acceptances are
kept with the UI's settings (`KARTAL_SETTINGS_SECRET` or
`KARTAL_SETTINGS_FILE`), and in memory without either. Scans, acceptances
and their removal are written to the audit log.

A high or critical finding (`KARTAL_SECURITY_ALERT_SEVERITY`) raises a
*Security finding* alert for its object (a warning), with all such findings of
the object in it, unless it is accepted or in the cluster's own namespaces;
the alert ends when a scan no longer finds it, or within seconds of the
object's own end (a CI job's pod). The latest report of each cluster is kept
in memory, and the server scans again soon after a restart. With
`KARTAL_SECURITY_SCAN_EVERY=off`, alerts restored from `alerts.json` stay
until an admin scans again.

## App scans

The cluster's agent can also look at a web app the way a browser, and a
careful attacker, would: from the outside, through its address. An admin of
the whole cluster adds the app on the **App scan** page, as a Service (`name`
and port, in its namespace), a Pod, or an address (`https://shop.example.org/`,
reached through the agent's proxy if it has one), and the cluster's agent
scans it, if it runs with `KARTAL_APP_SCAN=true`. It looks at:

- **How it is served:** plain HTTP, HTTP not sent on to HTTPS,
  Strict-Transport-Security, the certificate (expired, ending within 30
  days, not trusted, for another name) and TLS 1.0 or 1.1, for addresses;
  Content-Security-Policy, `nosniff`, framing by other sites, session
  cookies without `HttpOnly`, `Secure` or `SameSite`, and CORS that lets any
  site read its answers, with the user's cookies or without.
- **What it leaves in the open:** `.env` files, `.git`, configuration files
  (`appsettings.json`, but not a Blazor WebAssembly app's, which is the
  browser's, unless it holds a secret; `web.config`, `application.yml` …),
  backups and dumps, credentials (a private key, `.aws/credentials`,
  `.docker/config.json`, `.htpasswd` …), Spring Boot Actuator (its `env`,
  `httpexchanges`, and whether it offers a heap dump, which is never
  downloaded), debug and status pages (Werkzeug, H2, phpinfo, pprof,
  server-status …), error logs, directory listings, source maps, GraphQL
  introspection, the version of its software, error pages with their stack
  traces, and API descriptions.
- **What its pages and answers hold:** passwords, keys and tokens, found as
  the [security scan](#security-scans) finds them, masked and fingerprinted
  the same way; personal data (national ID numbers, card numbers, IBANs,
  e-mail addresses and phone numbers) shown to anyone; password forms over
  plain HTTP.
- **What it answers without signing in:** given up to five users' tokens
  (an `Authorization` header or a session cookie), the scan asks for what
  they are answered, then asks for the same addresses as anyone. An address
  that answers anyone the data a signed-in user got, while others beside it
  ask anyone to sign in (`/api/orders` beside `/api/me`), is a finding; files
  and what an app keeps apart (`/manifest.json`, `/public/…`) are not. Each
  user's token is tried where signing in is needed, and one the app refuses
  is told. Tokens that are JWTs are read too: unsigned, never expiring,
  valid for more than a day, or with a secret inside; and one the app still
  takes well after it expired is a finding.
- **Active checks**, only where an admin turns them on for the app: whether
  it takes a token whose signature was changed, or an unsigned one, or the
  token in the address (`?access_token=`, which then is in the app's logs),
  and whether a value sent to it comes back as markup, makes its database
  fail on a quote, or sends users to any address. The test values are
  harmless markers.

It starts from the app's address and the paths it is given (up to 100: an
API whose pages link nowhere is named path by path), follows links,
`robots.txt`, `sitemap.xml` and OpenAPI documents, the addresses its
scripts name (read to 5 MiB, as a bundle in one piece names its API after
its libraries) and the parts they load on demand (Vite's, and webpack's,
whose names its runtime makes as it loads them: Create React App, Next.js,
Angular), and stays on the app's host, under its path, and away from the paths it is told to leave alone (up
to 50), however their letters are cased. It asks with GET alone, never for an
address with words such as `logout`, `delete`, `reset`, `run` or `send` in
it, at most `perSecond` requests a second (5, up to 20) and `maxRequests`
requests in all (400, up to 3000), at up to 1000 addresses, for up to 12
minutes, and never follows redirects. An app that answers `429` is asked
more slowly from then on, and again for what it did not answer; the scan
says so. Use test
users: the scan sees what they may see, and the active checks send what
they send. Only the findings leave the cluster, secrets masked; the scan of
a Service or a Pod skips what only matters to an address (HTTPS,
certificates, metrics open to anyone).

The apps and their users' tokens are kept with the UI's settings
(`KARTAL_SETTINGS_SECRET`, or `KARTAL_SETTINGS_FILE`): put the settings in a
Secret. A token is never shown again, in the page, the API, the audit log or
to an assistant, but when a JWT ends is: the page tells of one that has
ended, or ends before the app's next scan, or within the hour. Changing the
app's address forgets its users' tokens, so that they are not sent to the
new one. An app can be scanned every few hours
(`everyHours`), one app of a cluster at a time, or when an admin asks. The
findings are accepted as the security scan's are, for the address, the app or
every app of the cluster (renaming the app keeps them), and a high or critical one (`KARTAL_SECURITY_ALERT_SEVERITY`)
raises an *App scan finding* alert for the app. The latest scan of each app
is kept in memory. An assistant reads the findings with the
`app_scan_findings` [MCP tool](#mcp-ai-assistants-and-agents) and scans with
`app_scan`. Adding, changing, removing and scanning apps are written to the
audit log.

The agent reaches the app as any client in the cluster does: a
NetworkPolicy that limits what reaches the app, or what the agent's
namespace may reach, must let it through.

## Modules

Four parts of Kartal Gözü can be switched off and on in the UI, under
**Admin → Modules**, by an admin of everything. The switches are kept with
the other settings, act at once, for everyone, and are in the audit log.

| Module | At first | Switched off |
|---|---|---|
| Image registry | on, where `KARTAL_REGISTRY_URL` sets it up | Its pages, API, MCP tools and alerts are gone. **Docker still signs in, pushes and pulls**, since nodes and CI rely on it, and jobs already scheduled run. To stop the registry itself, scale `kartal-registry` to 0 |
| Logs | on, where `KARTAL_LOGS_URL` sets it up | Its pages and API are gone. Lines are still collected and stored. To stop that, scale `kartal-logs` to 0 |
| Databases | off | Its pages, API, MCP tools and alerts are gone, and **the scheduled backups are paused** (their CronJobs are suspended). What was set up is kept, and so are the backups in the buckets |
| Buckets | off | Its pages, API and MCP tools are gone, downloads that wait to start too. What was set up is kept. **Links that were shared, and the rules set in the buckets, go on working**: those are the S3 service's |

## Databases

A module for the PostgreSQL databases (12 and newer) that run in the
clusters: how they are doing, their backups, and whether the backups
restore. It is for admins of the whole cluster. The cluster's agent connects
to the database; the server never does, and it never sees a password.

Every PostgreSQL server that runs in the clusters is on the page by itself,
as its pods show it: whether it is ready, its CPU, memory and disk. That
takes no password and nothing in the agent; one is told by its image and by
a Service to its port. To look inside one, or to back it up from here, add
it.

**Setting it up:**

1. Switch the module on under **Admin → Modules**.
2. In the cluster's agent, set `KARTAL_DATABASES` to `"true"`, and
   `KARTAL_DATABASE_BACKUPS` for backups and `KARTAL_DATABASE_CONSOLE` for
   the SQL console if you want them; include `rbac-databases.yaml`.
3. In PostgreSQL, make a user of its own, no superuser:

   ```sql
   CREATE ROLE kartal LOGIN PASSWORD '…';
   GRANT pg_monitor, pg_read_all_data, pg_signal_backend TO kartal;
   ```

   `pg_monitor` shows everyone's queries, `pg_read_all_data` lets `pg_dump`
   read every table, and `pg_signal_backend` lets admins end sessions: leave
   out what you do not want. For tables with row security `pg_dump` also
   needs `ALTER ROLE kartal BYPASSRLS`. PostgreSQL 13 and older have no
   `pg_read_all_data`: grant `USAGE` on the schemas and `SELECT` on all of
   their tables and sequences instead, and by default on new ones.
4. Put the password in a Secret of the database's own namespace, and the
   bucket's keys in one there too. The agent uses no Secret without its
   label, whoever asks, and a bucket's keys only for the S3 services that
   the Secret's annotation lists:

   ```sh
   kubectl -n shop create secret generic shop-db --from-literal=password='…'
   kubectl -n shop label secret shop-db kartal-gozu.io/database=true

   kubectl -n shop create secret generic backup-bucket --from-literal=accessKey='…' --from-literal=secretKey='…'
   kubectl -n shop label secret backup-bucket kartal-gozu.io/bucket=true
   kubectl -n shop annotate secret backup-bucket kartal-gozu.io/endpoints=https://s3.example.org
   ```

   A bucket behind a private CA has it in the key `ca.crt` of its Secret.
5. Add the database on the **Databases** page: its Service, the user, the
   Secrets' names, and when to back it up, for how long and to where.

**How it is doing** is asked live when the page is opened: connections
against the limit, sessions with what they run, who waits for whose lock,
the heaviest queries (with the extension `pg_stat_statements`), replicas and
how far behind they are, replication slots nobody reads, the largest tables
with their dead rows. A session's query can be cancelled, or the session
ended, if the agent has `KARTAL_ALLOW_WRITE`; both are in the audit log.
Queries that mention a password or a key are shown without their values.

**Replicas** are watched where the database's form says how many there
should be, or how many seconds they may be behind (0 of either: not
watched). The primary is asked every two minutes, and an alert says when a
replica is missing or behind. `pg_basebackup`, `pg_receivewal` (or
Barman) and logical subscribers are not taken for replicas. If the Service leads to a replica instead, that one
says how far behind it is; how many there are only the primary knows, so
leave their number at 0 there. The
page names the pods, and which of them is the primary. Kartal Gözü
does not send an app's queries to the replicas: that is a pooler's work, or
the driver's (`target_session_attrs`), and would put it between the app and
its data.

**The SQL console** needs `KARTAL_DATABASE_CONSOLE` in the agent and is
switched on for each database. It runs one statement at a time in a
transaction that cannot write, for 15 seconds at most, and shows up to 500
rows. It refuses to run as a superuser, or as a user that may reach the
server's files or run programs there; and, where the agent has no
`KARTAL_ALLOW_WRITE`, as one with `pg_signal_backend`. The audit log keeps
each statement, without its values.

**Backups** are CronJobs named `kartal-backup-<name>` in the database's
namespace, so they go on while Kartal Gözü is away. Each runs `pg_dump` of
the server's own major version, then uploads the file to
`<folder>/<cluster>/<name>/<time>.dump`. A cluster whose name has other
characters than letters, digits, `-` and `_` has them as `-` there, and a few
letters of its own at the end. Backups older than the days to keep
are deleted after a good one; the newest never is, nor are files of other
names. An alert says when a backup failed, when the last good one is
more than 26 hours old, and when the agent has not been able to look at
the backups for an hour.

- The pod needs room for the dump on its node (`emptyDir`), up to the limit
  set in the form.
- It runs `postgres:{major}-alpine` and Kartal Gözü's own image. For a
  mirror, or an image with what a restore needs and the small one lacks
  (extensions such as PostGIS, the system's collations), set
  `KARTAL_POSTGRES_IMAGE`. If the agent's own pod pulls its image
  with a pull secret, one of the same name must be in the database's
  namespace.
- One database is backed up, not the server's roles: keep the statements that
  make them (`pg_dumpall --roles-only`).
- This is a daily copy, not point-in-time recovery: what changed since the
  last backup is lost with the disk.

**Tried restores** show that a backup is worth something. Every so many days,
or on request, a Job downloads the latest backup, restores it into an empty
PostgreSQL of its own that ends with the pod, and counts the tables and rows
that came back. The database is then marked *restorable*; an alert says when
one did not restore. The real database is not touched.

To restore a backup for real, download it from the bucket and run, with a
`pg_restore` of the same major version or newer:

```sh
createdb -h HOST -U postgres shop_restored
pg_restore --no-owner --exit-on-error -h HOST -U postgres -d shop_restored 20261222T003000Z.dump
```

Look at the new database first, then point the app at it or rename it.

**Backups that something else takes**, such as a script in cron, are shown
beside the server when a metric tells of them. Have it end with writing this
to where Kartal Gözü [collects metrics](#metric-store) from:

```
kartal_backup_last_success_timestamp_seconds{database="shop/postgres",place="offsite"} 1798761600
kartal_backup_size_bytes{database="shop/postgres",place="offsite"} 432013312
```

`database` is `namespace/name` of the server's workload or Service, and
`place`, which may be left out, where that copy is: each has a line of its
own. The time is in Unix seconds, 0 when there was no good backup yet; one
older than 26 hours is shown as late. No alert comes of it by itself: a Watch
on the metric makes one.

## Buckets

A module for S3 buckets, of AWS or of any service that speaks S3 (MinIO,
Ceph, Garage and others): what is in them, how large it is, and which rules
delete old files. It is for admins of the whole cluster. The cluster's agent
asks the bucket, with keys that stay in the cluster.

**Setting it up:**

1. Switch the module on under **Admin → Modules**.
2. In the cluster's agent, set `KARTAL_BUCKETS` to `"true"`. With that alone
   it tells names and sizes. `KARTAL_BUCKET_FILES` also lets admins download
   and share files, and `KARTAL_BUCKET_RULES` lets them change the rules.
3. Put the keys in a Secret, label it, and say in its annotation which
   services they may be used with (several are separated by commas). Whoever
   may change the Secret decides that, not who types an address in the UI:

   ```sh
   kubectl -n shop create secret generic media-bucket --from-literal=accessKey='…' --from-literal=secretKey='…'
   kubectl -n shop label secret media-bucket kartal-gozu.io/bucket=true
   kubectl -n shop annotate secret media-bucket kartal-gozu.io/endpoints=https://s3.example.org
   ```

   `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` work as names too, and
   `ca.crt` holds a private CA. The agent must be allowed to read the Secret
   (see `rbac-databases.yaml`). Give the keys no more than they need:
   `s3:ListBucket`, `s3:GetLifecycleConfiguration`, `s3:GetObject` for
   downloads and links, `s3:PutLifecycleConfiguration` for rules.
4. Add the bucket on the **Buckets** page. The buckets that
   [databases](#databases) are backed up to are there without being added.
   MinIO, SeaweedFS, Garage, RustFS, VersityGW and Ceph's gateway are found
   by themselves where they run in a cluster: **Show its buckets** asks one
   for all it has, with the keys of one Secret, and adds those you pick. The
   Secret a MinIO is started with (`MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD`)
   works for that too, once labelled as above; keys of its own that may only
   read are safer.

**Its size** is counted by listing it, every six hours or on request: S3 has
no other way to ask. A count that takes too long goes on where it ended, and
the page says when it is not of every file. The directories and the files
that take the most room are listed. A MinIO keeps count itself: when listing
a bucket of one would take minutes, or its disk is too slow for it, what it
says is shown, which may be hours old and names no files.

**Downloads** go from the bucket through the agent and the server to the
browser, up to 2 GiB a file and two at a time for each cluster. **A link**
works without signing in, for a minute to seven days, and is made by the
agent for that one file. It cannot be taken back, short of changing the
keys. If people reach the service at another address than the cluster does,
set it as the bucket's address for links. Both are in the audit log; the
link itself is not.

**Rules** are the bucket's own lifecycle rules, which the S3 service carries
out while Kartal Gözü is away: files below a directory are deleted so many
days after they were written, and in a bucket with versions the old ones so
many days after. Rules of other kinds are shown and left as they are. A rule
that would delete a database's backups before the days they are to be kept
is refused, and one that is there already is pointed out. If someone else
changed the rules since you looked, yours is not saved, and you see theirs
first.

Kartal Gözü has nothing that writes or deletes a file of a bucket, other
than the backups' own CronJobs.

## Configuration

### Server

| Variable | Default | Meaning |
|---|---|---|
| `KARTAL_LISTEN` | `:8080` | Address to listen on |
| `KARTAL_AGENT_TOKENS` / `_FILE` | — | `cluster=token` entries, separated by commas or newlines; `#` starts a comment. Tokens are at least 16 characters |
| `KARTAL_USERS` / `_FILE` | — | `name:grant:token` entries, or `name:grant:hash` for a password; see [Users and roles](#users-and-roles) |
| `KARTAL_ADMIN_TOKEN` / `_FILE` | — | One more user, named `admin`, with the admin role |
| `KARTAL_LDAP_URL` | — | `ldaps://host:636` or `ldap://host:389`: sign in with a directory; see [Active Directory and LDAP](#active-directory-and-ldap) |
| `KARTAL_LDAP_USER_BASE` | — | Where people are looked up, such as `OU=People,DC=example,DC=org` |
| `KARTAL_LDAP_USER_ATTR` | `sAMAccountName` | The attribute that holds the user name |
| `KARTAL_LDAP_NESTED_GROUPS` | `false` | Also count the groups someone is in through other groups (Active Directory) |
| `KARTAL_LDAP_GROUP_BASE` | *(the domain of the user base)* | Where those groups are searched for |
| `KARTAL_LDAP_BIND_DN`, `KARTAL_LDAP_BIND_PASSWORD` / `_FILE` | — | A service account to look people up with |
| `KARTAL_LDAP_UPN_DOMAIN` | — | Active Directory without a service account: people bind as `user@domain` |
| `KARTAL_LDAP_GROUPS` / `_FILE` | — | `group => grant` rules, one per line |
| `KARTAL_LDAP_STARTTLS` | `false` | Upgrade an `ldap://` connection with StartTLS |
| `KARTAL_LDAP_CA_FILE` | — | The directory's CA, if it is private |
| `KARTAL_LDAP_INSECURE_SKIP_VERIFY` | `false` | Skip verifying the directory's certificate (testing only) |
| `KARTAL_SESSION_TTL` | `12h` | How long a sign-in lasts |
| `KARTAL_ALLOW_ANONYMOUS` | `false` | Run without any user (local testing only) |
| `KARTAL_STALE_AFTER` | `1m` | An agent silent for this long is shown as offline |
| `KARTAL_MAX_POLL_WAIT` | `25s` | Longest long-poll; keep it below any proxy or load balancer timeout |
| `KARTAL_COMMAND_TIMEOUT` | `20s` | How long a management call waits for the agent's answer |
| `KARTAL_PUBLIC_URL` | — | The UI's address, for links in notifications |
| `KARTAL_ALERT_AFTER` | `2m` | How long a problem lasts before it is notified |
| `KARTAL_ALERT_AFTER_CRITICAL` | as `KARTAL_ALERT_AFTER` | How long a critical problem lasts before it is notified |
| `KARTAL_ALERT_TEAMS_URL` | — | Microsoft Teams workflow URL |
| `KARTAL_ALERT_TEAMS_MENTIONS` | — | People the Teams cards mention: sign-in names or object IDs, separated by commas, optionally as `Name <id>` |
| `KARTAL_ALERT_TEAMS_MENTION_ON` | `critical` | `critical` mentions them when a critical problem starts, `all` when any does |
| `KARTAL_ALERT_WEBHOOK_URL` | — | Any URL that accepts a JSON POST |
| `KARTAL_ALERT_VOLUME_WARNING`, `_CRITICAL` | `85`, `95` | How full a volume may get, in percent |
| `KARTAL_ALERT_NODE_DISK_WARNING`, `_CRITICAL` | `80`, `90` | How full a node's disk may get, in percent |
| `KARTAL_ALERT_CERT_WARNING_DAYS`, `_CRITICAL_DAYS` | `14`, `3` | How close a certificate's expiry may come |
| `KARTAL_SMTP_ADDR`, `_FROM`, `_TO`, `_USERNAME`, `_PASSWORD` / `_PASSWORD_FILE` | — | E-mail notifications; when set, the UI cannot change them |
| `KARTAL_SETTINGS_SECRET` | — | Secret, in the server's namespace, that keeps the settings made in the UI (e-mail, URL checks) |
| `KARTAL_SETTINGS_FILE` | — | File that keeps them instead, outside Kubernetes |
| `KARTAL_DATA_DIR` | — | Directory of the [metric store](#metric-store), of the workloads' usage behind right-sizing (`sizing.json`) and of the alerts (`alerts.json`); without it there is no store, and the usage and the alerts are kept in memory |
| `KARTAL_VERSION_LOOKUPS` | `true` | Let the browser ask GitHub and OSV.dev what is newer than what runs, for the [Updates & security](#the-web-ui) page; the server asks nothing itself |
| `KARTAL_UPDATE_REPO` | `BerkeKartal/kartal-gozu` | The GitHub repository (`owner/name`) the server is built from, whose commits it is compared with |
| `KARTAL_REGISTRY_URL` | — | The [image registry](#image-registry)'s admin API, such as `http://kartal-registry:5001`; without it there is no registry |
| `KARTAL_REGISTRY_SECRET` / `_FILE` | — | The secret the server and the registry share, at least 16 characters |
| `KARTAL_REGISTRY_PUBLIC` | — | Where people push and pull, such as `registry.example.org`, shown in the UI's commands |
| `KARTAL_LOGS_URL` | — | The [log store](#logs)'s search API, such as `http://kartal-logs:8089`; without it there are no stored logs |
| `KARTAL_LOGS_SECRET` / `_FILE` | — | The secret the server and the log store share, at least 16 characters |
| `KARTAL_SECURITY_SCAN_EVERY` | `24h` | How often each cluster whose agent runs [security scans](#security-scans) is scanned, at least `10m`; `0` or `off` scans only when an admin asks |
| `KARTAL_SECURITY_ALERT_SEVERITY` | `HIGH` | The findings of security scans of that severity and worse raise alerts: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `off` for none |
| `KARTAL_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

### Agent

| Variable | Default | Meaning |
|---|---|---|
| `KARTAL_SERVER_URL` | — | Server address (root or sub-path) |
| `KARTAL_TOKEN` / `_FILE` | — | This cluster's agent token |
| `KARTAL_NAMESPACES` | *(empty = all)* | Comma-separated namespaces; commands are limited to them too |
| `KARTAL_INTERVAL` | `15s` | How often a snapshot is sent |
| `KARTAL_POLL_WAIT` | `25s` | Requested long-poll wait |
| `KARTAL_ALLOW_WRITE` | `false` | Allow changes (with `rbac-write.yaml`) |
| `KARTAL_ALLOW_EXEC` | `false` | Allow the pod console (with `rbac-exec.yaml`) |
| `KARTAL_ALLOW_EDIT` | `false` | Allow saving edited YAML (with `rbac-edit.yaml`) |
| `KARTAL_INCLUDE_SECRETS` | `false` | Add Secret names to the snapshot (values are never sent) |
| `KARTAL_VOLUME_STATS` | `false` | Report how full volume claims and node disks are, and the pods' disk use (with `rbac-volumes.yaml`) |
| `KARTAL_TLS_SECRETS` | `false` | Report when the certificates of TLS Secrets expire (with `rbac-certificates.yaml`) |
| `KARTAL_POD_METRICS` | `false` | Read the metrics that pods expose (with `rbac-pod-metrics.yaml`) |
| `KARTAL_NETWORK_CHECKS` | `false` | Allow network checks from the agent and from pods on the nodes (with `rbac-network-checks.yaml`) |
| `KARTAL_NETWORK_CHECK_IMAGE` | *(the agent's own)* | Image of the check pods; it must hold `/usr/local/bin/kartal-agent` |
| `KARTAL_SECURITY_SCAN` | `false` | Allow [security scans](#security-scans) (with `rbac-security.yaml` for the cluster's roles) |
| `KARTAL_SECURITY_KEY` / `_FILE` | *(the agent's token)* | Keys the fingerprints of the secrets a scan finds; the same key in several clusters makes a password used in more than one show the same fingerprint |
| `KARTAL_APP_SCAN` | `false` | Allow [app scans](#app-scans): the agent asks the apps admins add for their pages, from inside the cluster or, for an address, through its proxy |
| `KARTAL_DATABASES` | `false` | Look at the PostgreSQL [databases](#databases) admins add, with the passwords of Secrets labelled for it |
| `KARTAL_DATABASE_BACKUPS` | `false` | Also back them up with CronJobs and try restores (with `rbac-databases.yaml`) |
| `KARTAL_DATABASE_CONSOLE` | `false` | Also run the statements that admins type, which only read |
| `KARTAL_POSTGRES_IMAGE` | `postgres:{major}-alpine` | What runs `pg_dump` and the tried restores; `{major}` is the database's version |
| `KARTAL_BUCKETS` | `false` | Look at the S3 [buckets](#buckets) admins add and those of the backups: files' names and sizes, and rules |
| `KARTAL_BUCKET_FILES` | `false` | Also read the files, to download them and to make links to them |
| `KARTAL_BUCKET_RULES` | `false` | Also change the rules by which a bucket deletes old files |
| `KARTAL_DATASOURCE_URLS` | — | Base URLs of the Prometheus and Elasticsearch servers that Explore may query through this agent, separated by commas |
| `KARTAL_CA_FILE` | — | Extra CA file, if the server uses a private CA |
| `KARTAL_INSECURE_SKIP_VERIFY` | `false` | Skip TLS verification (testing only) |
| `KARTAL_HEALTH_LISTEN` | `:8081` | Liveness endpoint; `off` disables it |
| `KARTAL_KUBE_API`, `KARTAL_KUBE_TOKEN`, `KARTAL_KUBE_INSECURE` | — | Run from outside the cluster (development) |

CPU and memory usage need [metrics-server](https://github.com/kubernetes-sigs/metrics-server)
in the cluster. Without it, everything else still works.

## Image registry

`kartal-registry` is an image registry of Kartal Gözü's own, written from
the OCI Distribution specification with nothing but Go's standard library.
It holds images (multi-arch too), Helm charts and any OCI artifact, and the
signatures, attestations and SBOMs about them: those that name their image
(the referrers API), and those Cosign keeps by a tag of its digest
(`sha256-….sig`, `.att`, `.sbom`). The server says who
signs in to it, keeps its audit log and shows it in the UI, so it has the
users, passwords, directory and roles the rest has.

- **Projects.** Every repository is in a project, its name's first part:
  `team-a/web`. Grants give roles in projects: `viewer@registry:team-a`
  pulls, `operator@registry:team-a` also pushes, tags and deletes, and
  `admin@registry:team-a` changes the project. A public project lets anyone
  pull without signing in. The registry's admins (admin everywhere, or
  `admin@registry:*`) make projects and robot accounts.
- **Members.** A project's **Members** tab lists everyone and everything
  with a role in it and why, as Harbor's does: the UI's users and groups,
  the users of `KARTAL_USERS`, robot accounts and the directory's rules,
  with the registry scope that reaches the project (`registry:team-a`,
  `registry:*` or everywhere; never a grant's clusters). The project's
  admins, and the admins of everything, give the UI's users and groups a
  role there or take it away: a grant of that project alone
  (`operator@registry:team-a`), so no one gives a role anywhere else this
  way. The member's open sessions end, so the role applies at once, and
  the change is in the audit log with its project. What reaches the
  project otherwise is changed where it is set. The API:
  `GET`, `PUT` (`{"kind": "user", "name": "ayse", "role": "operator"}`) and
  `DELETE …/members/{kind}/{name}` on `/api/v1/registry/projects/{name}/members`.
- **Signing in.** `docker login registry.example.org` takes a user name and
  password (the server's own users, or the directory's), a user's token as
  the password, or a robot account.
- **Robot accounts**, `robot$name`, are for CI and for the nodes that pull:
  they sign in to the registry only, with grants of registry projects only.
  Their secret is shown once, when made or rotated, with the `docker login`
  and the `imagePullSecret` to use it; only its digest is kept. They can
  expire and be disabled.
- **Webhooks.** A project's events (pushes, pulls, deletes, scans, its
  quota, replications) go to ArgoCD Image Updater, a CI or a chat, in
  Harbor's format or another; see [Webhooks](#webhooks).
- **A project's rules.** Its *immutable tags*, patterns such as `v*` or
  `release-*`: such a tag, once pushed, is not moved to another artifact
  or taken off, and its artifact is not deleted; the project's admins set
  them. Its *quota*: how much it may hold, each blob counted once however
  many of its repositories have it; the registry's admins set it, and a
  push past it is refused.
- **In the UI**, the Images space lists the projects one may see; a
  project's repositories and what happened in it; a repository's artifacts,
  with their tags, platforms, size, pushes and pulls; and an artifact's
  manifest, labels (with a link to the commit it was built from, out of its
  `org.opencontainers.image.source` and `.revision` labels), layers and the
  steps that built them, and the signatures, attestations and SBOMs about
  it.
- **Storage** is a volume: blobs are kept once, by digest, however many
  repositories hold them; metadata is kept in memory and written to a log
  on the same volume before a change is answered. A push is never half
  there after a crash.
- **Retention.** A project's rules decide which artifacts stay, as in
  Harbor: each picks some (of repositories and tags matching its patterns,
  the untagged too if it says so) and keeps the latest pushed or pulled,
  or those pushed or pulled within some days, or all of them. In a
  repository's pattern `*` stays between slashes and `**` does not:
  `team/**` is all below `team`. An image pushed again, as by a build that
  changed nothing, counts as pushed then; its signatures, attestations and
  SBOMs stay and go with it. What a rule
  picks and none keeps is deleted; what no rule picks is left alone. A
  template keeps the 5 latest and what is newer than 180 days. Retention
  never deletes an image that runs, or may run, in a cluster: the agents
  report the images and digests of every pod, workload and CronJob, and a
  cluster whose agent says nothing at the moment, or could not list some of
  them, counts as it said last.
  Nor an artifact with an immutable tag. A project's admins set its rules,
  and try them in a dry run that lists what would go.
- **Jobs.** *Garbage collection* runs while the registry serves: it takes
  from each repository the blobs none of its artifacts uses, deletes the
  blobs no repository has, and the uploads left behind for a day. What is
  newer than two hours is spared, for the pushes under way, and a blob a
  push uses again is never taken. *The blob check* reads every blob again
  to see that it is still its digest, and finds what artifacts use that is
  gone. They and retention run on schedules, cron expressions read in
  `KARTAL_REGISTRY_TIMEZONE` (retention every night at 02:00, garbage at
  03:00, and the check on Sundays at 04:00, to begin with), or when an
  admin starts them on the Jobs page, which also has dry runs and keeps
  what each job did.
- **Replication.** *Sources* are the registries images are copied from:
  Harbor, Nexus (its Docker API below `/repository/<name>/`), or any of the
  Distribution API (Docker Hub, GitLab, another of these), with a user
  name and a password or token, a CA of their own if need be. The
  password is sealed with AES-GCM and never shown again, and has to be
  given again when the source's address changes. A *rule* copies
  what it picks of a source, repositories and tags by pattern (and those
  pushed within some days, where the source tells), into a project, by
  hand or on a schedule of its own. What is here already is left; the
  rest is copied from the bottom up, an index's images, then the blobs,
  each digest checked, and the tags last, so that a stopped run goes on
  where it stopped. Blobs the registry has are linked, not pulled again.
  A rule may keep some platforms of a multi-arch image (how they were built
  goes with them), copy the signatures, attestations and SBOMs, move tags here that point elsewhere (never an
  immutable one), and limit how many images it copies at once and its
  bandwidth. A dry run lists what would be copied; a run shows its
  progress and can be stopped.
- **Moving from Harbor or Nexus.** A source's *Move from here* lists its
  projects; those picked are made here (public as they are there, where
  the source tells, as Harbor does), and a rule for each copies all its
  repositories at once, and, if asked, every hour while people move
  over.
- **Vulnerability scanning.** With a scanner (`kartal-scanner`: Trivy and
  a small API around it), images are scanned for known vulnerabilities:
  each one pushed or copied into a project that scans on push, any one
  someone asks for (an operator of its project), and every image again
  each night after the scanner's databases are updated (the *Vulnerability
  scan* job). An index's images are scanned one by one; signatures,
  attestations and SBOMs are not scanned. Lists show how
  many critical, high, medium and low vulnerabilities each image has, an
  index the worst of its images; an image's page lists them, by severity,
  with the version that fixes each, to be narrowed by severity, by whether
  a fix is out and by words, and gives its SBOM (CycloneDX) to download.
  The scanner pulls each image with a password made for that scan, which
  pulls that one repository and ends with the scan; its pulls are not
  counted as people's, which retention goes by.
- **Secrets in images.** The same scans look for secrets left in the
  images' files, with Trivy's rules (cloud and service keys, private keys,
  tokens) and rules of Kartal Gözü for configuration files, of .NET apps
  above all: a connection string's `Password=`, an `appsettings.json`'s
  `"SmtpPassword"` or `"ClientSecret"`, a `web.config`'s `appSettings` and
  `machineKey`, a `.env`, an `application.properties` or a YAML file's
  `password:`, the users' passwords of a Keycloak realm to import and a
  database script's `CREATE ROLE … PASSWORD '…'` or `IDENTIFIED BY '…'`.
  Values filled in later (`${X}`, `#{X}#`, `__X__`,
  `%X%`), settings about a secret rather than holding one (`token-uri`,
  `password-encoder`, `secretName`), versions of packages, the keys Next.js
  makes for its preview mode, the system's `nsswitch.conf` and the files
  of third-party packages are left alone. An image's page lists what it
  found: the file and line,
  the line with the value masked (a line with a second secret is not
  shown; none leaves the scanner whole), and the build step that put the
  file there (only its instruction if the step holds a secret itself),
  since a secret a later step deleted is in the image all the same; lists
  show a 🔑 with how many, and *What runs* shows the images that run with
  secrets too.
- **Refusing vulnerable images.** A project's admins may have pulls
  refused of images with a vulnerability of some severity or worse
  (critical, high, medium or low), but for those its allowlist names, as
  the image's last scan found them: docker and the clusters get 412 and
  why. An image not scanned yet is let through, and so is pulling an
  index (its images are not). It is off by default: turned on, it stops
  the clusters pulling such images too. A vulnerability is allowed, or no
  longer, from an image's page.
- **Blob stores.** As Nexus has them: where projects keep their blobs. The
  registry's own (*default*, on its volume) is always there; its admins add
  others, a directory (a volume of its own) or a bucket of S3, MinIO or
  Ceph, each tried out (an object written, read and deleted) before it is
  kept, its secret key sealed as the sources' passwords are. A project is
  made on a store; an empty one may move to another at once, one with
  repositories with *Move to another store*: its blobs are copied, each
  digest checked, while it is pulled and pushed as ever; then it keeps its
  blobs in the new store, reading what that lacks from the old one until
  the move ends (what was pushed meanwhile is copied too). A move cut short
  leaves the project readable, and goes on when run again. Blobs go to the
  bucket laid out as on a disk (`<prefix>blobs/sha256/ab/<hex>`), so one
  can be copied into the other; uploads under way stay on the registry's
  volume until they are whole, then go in one request, or in parts when
  large, each part signed with its SHA-256, which S3 checks. Collecting
  garbage and checking the blobs go store by store: a blob is used in a
  store only by the projects there. A store's quota is soft: past 90% of
  it there is an alert, nothing is refused; a store that does not answer
  is an alert too.
- **What runs, and its vulnerabilities.** Kartal Gözü knows which of the
  registry's images the clusters run, by the digest each container was
  pulled by. *Vulnerable images that run* lists them by workload, with
  what their last scan found, the worst first, where the user may look in
  the clusters and of the projects they may see.
- **Alerts.** The server looks at the registry every minute and tells of
  its problems as of any other, on the Alerts page and through the
  notification channels: it cannot be reached, it cannot save its
  metadata, a job failed, the check found damaged or missing blobs, a
  project holds 90% of its quota or more, or an image that some workload
  runs has a critical vulnerability its project does not allow (one alert
  a repository, saying where its images run: a new build with the same
  vulnerabilities is not told of again; allowing the vulnerability, or a
  silence, ends it). A project's alerts are for its people, the others for
  the registry's admins.

To install it, add a `registry-secret` key (`openssl rand -hex 24`) to the
server's Secret, uncomment the `KARTAL_REGISTRY_*` variables in
`deploy/server/deployment.yaml`, and set `KARTAL_REGISTRY_PUBLIC_URL` in
`deploy/registry/deployment.yaml`:

```sh
kubectl -n $NS patch secret kartal-server -p '{"stringData":{"registry-secret":"<secret>"}}'
kubectl apply -k deploy/server
kubectl apply -k deploy/registry
```

A registry lives at the root of a host, and its layers are large: see
`deploy/examples/traefik-registry.yaml` for publishing it, with nothing
limiting a request's size or cutting a long upload. The images go on a
50 GiB volume claim (`deploy/registry/data.yaml`).

| Variable (`kartal-registry`) | Default | Meaning |
|---|---|---|
| `KARTAL_SERVER_URL` | — | The server, which says who signs in |
| `KARTAL_REGISTRY_SECRET` / `_FILE` | — | The secret it shares with the server |
| `KARTAL_REGISTRY_PUBLIC_URL` | *(from each request)* | Where clients reach it, such as `https://registry.example.org` |
| `KARTAL_REGISTRY_DATA_DIR` | `/var/lib/kartal-registry` | Its blobs and metadata |
| `KARTAL_REGISTRY_LISTEN` | `:5000` | docker's API and the sign-in |
| `KARTAL_REGISTRY_ADMIN_LISTEN` | `:5001` | The admin API, for the server only |
| `KARTAL_REGISTRY_TIMEZONE` | `Europe/Istanbul` | The time zone the jobs' schedules are read in |
| `KARTAL_REGISTRY_SOURCES_KEY` / `_FILE` | *(made of the shared secret)* | What the sources' passwords are sealed with; changing it means typing them again |
| `KARTAL_REGISTRY_SCANNER_URL` | — | The vulnerability scanner, such as `http://kartal-scanner:8090`; without it nothing is scanned |
| `KARTAL_REGISTRY_SCANNER_SECRET` / `_FILE` | — | The secret it shares with the scanner, at least 16 characters |
| `KARTAL_REGISTRY_SCAN_ADDRESS` | *(`KARTAL_REGISTRY_PUBLIC_URL`)* | Where the scanner pulls images from, such as `http://kartal-registry:5000` inside the cluster |
| `KARTAL_REGISTRY_SCAN_WORKERS` | `2` | How many images are scanned at once |
| `KARTAL_REGISTRY_ACCESS_LOG_DAYS` | `90` | How many days the access log (who pulled, pushed and deleted what) is kept |
| `KARTAL_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

S3 stores need no setting of their own: they are added on the *Blob
stores* page, and keep their uploads under way below
`KARTAL_REGISTRY_DATA_DIR/staging`. The registry reaches the bucket, and
pulls stream through it, so nodes need not reach the bucket themselves. A
directory store is a volume the registry's Deployment mounts, at the path
given.

### The vulnerability scanner

`kartal-scanner` is built on Trivy's own image (`Dockerfile.scanner`,
`make scanner-image`), pinned to a version: 0.69.3 by default. Trivy's
0.69.4, 0.69.5 and 0.69.6 were malicious builds, published when its
release process was broken into in March 2026; the scanner refuses to run
them. Pin the image by digest as well once you have checked it.

To install it, add a `scanner-secret` key to the server's Secret, apply
`deploy/scanner`, and give the registry `KARTAL_REGISTRY_SCANNER_URL`,
`KARTAL_REGISTRY_SCANNER_SECRET_FILE` (the same key) and
`KARTAL_REGISTRY_SCAN_ADDRESS`:

```sh
kubectl -n $NS patch secret kartal-server -p '{"stringData":{"scanner-secret":"<secret>"}}'
kubectl apply -k deploy/scanner
```

Trivy gets its vulnerability databases from `ghcr.io` by default. Where
the internet is out of reach, a replication rule elsewhere can copy
`aquasecurity/trivy-db` (tag `2`) and `aquasecurity/trivy-java-db` (tag
`1`) into a public project `trivy` of the registry, and the scanner reads
them there. Its cache (5 GiB, `deploy/scanner/cache.yaml`) keeps the
databases and what Trivy learned of each layer, so that a layer shared by
many images is read once.

| Variable (`kartal-scanner`) | Default | Meaning |
|---|---|---|
| `KARTAL_SCANNER_SECRET` / `_FILE` | — | The secret the registry calls it with |
| `KARTAL_SCANNER_LISTEN` | `:8090` | Its API, for the registry only |
| `KARTAL_SCANNER_CACHE_DIR` | `/var/cache/trivy` | Trivy's databases, and under `scans/` a cache of layers for each of the scans at once (one Trivy at a time may open one), with the databases linked |
| `KARTAL_SCANNER_WORKERS` | `2` | Scans at once; others wait their turn |
| `KARTAL_SCANNER_TIMEOUT` | `15m` | The longest a scan may take |
| `KARTAL_SCANNER_DB_REPOSITORY` | *(Trivy's, on ghcr.io)* | Where the vulnerability DB comes from, such as `registry.example.org/trivy/trivy-db:2` |
| `KARTAL_SCANNER_JAVA_DB_REPOSITORY` | *(Trivy's, on ghcr.io)* | Where the Java DB comes from, such as `registry.example.org/trivy/trivy-java-db:1` |
| `KARTAL_SCANNER_OFFLINE` | `false` | Asks the internet nothing while scanning (such as Maven Central about unknown jars) |
| `KARTAL_SCANNER_SECRETS` | `true` | Also looks for secrets in the images' files; `false` looks for vulnerabilities alone, which is quicker for big images |
| `KARTAL_SCANNER_TRIVY` | `trivy` | The trivy binary |

### Webhooks

The registry's admins give a project webhooks, on its **Webhooks** tab,
which the project's admins see too: each sends the project's events to
an address as they happen, in the format of what takes them.

| Format | For |
|---|---|
| `harbor` | Harbor's own: ArgoCD Image Updater (`/webhook?type=harbor`, its `HARBOR_WEBHOOK_SECRET` as an `Authorization` header), Keel, Jenkins, and the rest that take Harbor's |
| `cloudevents` | A CloudEvents 1.0 event, structured (`application/cloudevents+json`), of types `io.kartal.registry.image.pushed` and the like: ArgoCD Image Updater (`?type=cloudevents`), Knative, Argo Events |
| `distribution` | The Distribution registry's notifications (pushes, pulls and deletes only) |
| `kartal` | Plain JSON: event, repository, tag, digest, image, who, and a scan's or a job's result |
| `slack`, `discord`, `teams` | A message for people: Slack's (Mattermost, Rocket.Chat and Google Chat take it too), Discord's, and an Adaptive Card for a Teams Workflows webhook |

The events are Harbor's: `PUSH_ARTIFACT` (a tag pushed or added),
`PULL_ARTIFACT` (by tag, or by the digest of a tagged image; not the
scanner's), `DELETE_ARTIFACT`, `SCANNING_COMPLETED` and `SCANNING_FAILED`
(of a scan on a push, or asked for: the nightly scan of every image sends
none, and its job's alarm tells of what failed), `QUOTA_EXCEED` (a push
refused), `REPLICATION` and `TAG_RETENTION` (a run
that ended; not a dry run). Patterns of repositories (within the project:
`web, api-*, team/**`) and of tags (`v*`) narrow them.

- **Headers** go with each event (`Authorization`, `X-Webhook-Secret`...),
  and a **signing secret** signs each body as GitHub does:
  `X-Kartal-Signature-256: sha256=<HMAC-SHA256>`. Each request also says
  `X-Kartal-Event`, `X-Kartal-Delivery` and `X-Kartal-Webhook`.
- The address, the headers' values and the secret are kept sealed, with
  the key of the sources' passwords; the UI shows the address without its
  secrets (`https://hooks.slack.com/services/…`), and an error names only
  its host. When the address changes, the headers' values have to be given
  again: the saved ones are not sent to a new address. A webhook reaches
  whatever the registry reaches, the cluster's
  services too, and its deliveries show the start of what the address
  answered, which is why only the registry's admins set, change, test and
  delete them; a project's admins see them and their deliveries.
- **Deliveries** are retried while the address is down or answers 5xx, 408
  or 429: 4 tries, over about 6 minutes; an address that refuses one (4xx)
  is not tried again, and no redirect is followed. A webhook's last 50
  deliveries, with what was sent and the start of the answer, are kept
  while the registry runs, and an event waiting for its next try is lost
  if the registry stops; **Test** sends a made-up event of its first kind.

For ArgoCD Image Updater, whose webhook server is on (`webhook.enable`
in `argocd-image-updater-config`), its preset fills in all but the
secret: the address
`https://argocd-image-updater-webhook.argocd.svc:8080/webhook?type=cloudevents`
(its webhook server speaks TLS, with a certificate it makes itself, so
every certificate is trusted; plain `http://` only with its `DISABLE_TLS`),
the format `cloudevents`, the event `PUSH_ARTIFACT`, and an
`X-Webhook-Secret` header with its `webhook.cloudevents-secret` (in
`argocd-image-updater-secret`, read once it restarts). Without that secret
Image Updater takes a CloudEvent from anyone, and it takes every event of
an image (a pull, a deletion, a scan) as a push: give it pushes only. Its
other preset, Harbor-compatible, sends to `?type=harbor` with an
`Authorization` header of its `webhook.harbor-secret`. Either way it matches
an event to the images named `<the registry's host>/<project>/<repository>`
(the host of `KARTAL_REGISTRY_PUBLIC_URL`), and checks them at once instead
of at its next interval. A NetworkPolicy on Image Updater's pods (one that
lets only the ingress controller in, say) must let `kartal-registry` reach
its port 8080 too; without, a delivery waits until it times out.

```bash
kubectl -n argocd patch secret argocd-image-updater-secret --type merge \
  -p "{\"stringData\":{\"webhook.cloudevents-secret\":\"$(openssl rand -hex 32)\"}}"
kubectl -n argocd rollout restart deploy argocd-image-updater-controller
kubectl -n argocd get secret argocd-image-updater-secret \
  -o jsonpath='{.data.webhook\.cloudevents-secret}' | base64 -d   # for the header
```

The API: `GET` and `POST /api/v1/registry/projects/{name}/webhooks`,
`PUT` and `DELETE …/webhooks/{id}`, `POST …/{id}/test`, `GET
…/{id}/deliveries`; a value left out of a change (the address, a header's
value, the secret) stays as it was.

### Access log

The registry writes down who pulled, pushed, tagged and deleted which
image, when, from where and with what: the user (or robot, or nobody for
an anonymous pull), the image's repository, tag and digest, the address
the request came from and the one the ingress says it forwarded
(`X-Forwarded-For`), and the client (`containerd/2.0.4`,
`docker/27.3.1`…). A pull is of a manifest, by its tag or by the digest
of a tagged image, as containerd pulls after asking the tag's digest; an
index's parts come with it, and the scanner's pulls are not written. A
pull the project's policy refuses is written as refused. What the UI or
the API asks for is written as from Kartal Gözü; what retention and the
jobs delete, as theirs.

Pulls are many, so the log is kept apart from the metadata: a file of
JSON lines a day (UTC) under the data directory's `access/`, kept
`KARTAL_REGISTRY_ACCESS_LOG_DAYS` days. Each project has an **Access
log** tab, for its people; the registry's admins have the whole of it,
across projects, under **Access log**. Both narrow it by action, by
period and by text (a user, an image, an address, a client), newest
first, 200 at a time.

The API: `GET /api/v1/registry/access` with `project`, `repo`, `user`,
`action` (a list, of `pull`, `pull-denied`, `push`, `tag`, `untag`,
`delete`, `repository-delete`), `q`, `since` and `until` (RFC 3339) and
`limit` (at most 1000); it answers `{"entries": […], "more": true}`, the
next page being `until` the last entry's time. Without `project` it is
for the registry's admins.

## MCP: AI assistants and agents

AI assistants and agents (Claude, GitHub Copilot, Cursor and any other
[Model Context Protocol](https://modelcontextprotocol.io) client) use Kartal
Gözü through its MCP endpoint, `api/v1/mcp` below wherever the server is
published: Streamable HTTP, answered with JSON, without sessions. It takes
the tokens of the REST API, and each tool is a call of that API made for
the caller, so a tool sees and may do exactly what the token's user may, in
the clusters and namespaces granted. A viewer gets the tools that read, an
operator the actions as well, and an admin also the pod console and the
YAML editor, as in the UI. A save is a dry run unless the assistant asks
otherwise, so the person it works for sees the result first, and it must
keep the object's `resourceVersion`, so a newer version is never saved over.
Each action, every command run in a container among them, is in the audit
log under the token's user, marked as made through MCP, and every tool call
is in the server's log with the tool's name: as a warning when it fails.

Give the assistant a user of its own, with the least role it needs. With
Claude Code:

```sh
claude mcp add --transport http kartal https://panel.example.org/devops/kartal/api/v1/mcp \
  --header "Authorization: Bearer <token>"
```

Clients set up with JSON take the same address and header:

```json
{
  "mcpServers": {
    "kartal": {
      "type": "http",
      "url": "https://panel.example.org/devops/kartal/api/v1/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

| Tool | Role | What it does |
|---|---|---|
| `list_clusters` | viewer | The clusters: agent status, versions, capacity and usage, counts of objects and problems, the actions their agent allows, active alerts |
| `list_objects` | viewer | One kind (nodes, namespaces, workloads, pods, services, ingresses, routes (Traefik's IngressRoutes), configmaps, secrets by name, certificates, volumeclaims, jobs, cronjobs, events), optionally of a namespace and only what needs attention |
| `get_resource` | viewer | An object's full contents, or a list of any type (CRDs too), by kind (`Deployment`, `hpa`...) or by group/version/resource; Secrets without their values |
| `pod_logs` | viewer | A container's last lines, or those of the one before its last restart |
| `object_events` | viewer | Every event about one object |
| `rollout_history` | viewer | A Deployment's revisions |
| `list_alerts` | viewer | The active and recent problems, channels, silences and log rules, and to admins everywhere the SLOs |
| `list_changes` | viewer | What changed, newest first |
| `list_rollouts` | viewer | Each new version of a workload, and whether it is stuck |
| `app_versions` | viewer | Every workload's images in every cluster |
| `helm_releases` | viewer | A cluster's Helm releases, without their values |
| `resource_usage` | viewer | CPU and memory of a cluster, a node or a pod over the last hours |
| `right_sizing` | viewer | Each workload's use against its requests and limits, and what to set |
| `query_metrics` | admin everywhere | PromQL over the metric store, now or over the last minutes |
| `url_checks` | viewer | The URL checks and their last day |
| `versions` | viewer | The versions that run (see [Updates & security](#the-web-ui)); vulnerabilities are not looked up by the server |
| `security_findings` | admin | What the latest [security scan](#security-scans) of a cluster found, the most severe first, optionally of a severity and worse, a check or a namespace; without the cluster's own and the accepted unless asked. Needs the admin role of the whole cluster |
| `security_scan` | admin | Starts a security scan of a cluster, which changes nothing |
| `app_scan_findings` | admin | The apps set up for [app scans](#app-scans) in a cluster, with their ids, and what the latest scan of each found, the most severe first, optionally of one app, a severity and worse or a check; without the accepted unless asked. Needs the admin role of the whole cluster |
| `app_scan` | admin | Starts a scan of an app, by its id; it asks the app with GET alone, and sends test values only where the app's active checks are on |
| `list_databases` | admin | The [databases](#databases) set up, with their last backups and tried restores, while the module is on |
| `database_overview` | admin | How a database's server is doing now: connections, sessions and locks, the heaviest queries, replication, tables; without the values in the queries |
| `list_buckets` | admin | The S3 [buckets](#buckets), how many files each holds and how large they are, and which databases are backed up to it, while the module is on |
| `bucket_files` | admin | The names and sizes of the files in a directory of a bucket; not what is in them |
| `audit_log` | operator | The changes people (and assistants) made |
| `restart_workload`, `scale_workload`, `rollback_deployment`, `delete_pod`, `cordon_node`, `run_cronjob`, `suspend_cronjob` | operator | The actions of the UI, where the token's user is an operator and the cluster's agent allows changes |
| `exec_in_pod` | admin | Runs a command in a container with `sh -c` and returns its output and exit code, where the agent allows `exec` |
| `edit_resource` | admin | Replaces an object with new YAML or JSON (not Secrets), as a dry run unless `dry_run` is false, where the agent allows `edit` |

With an [image registry](#image-registry), these go by the user's role in
its projects, not in the clusters; someone with a role in the registry
alone gets these only:

| Tool | Role in the registry | What it does |
|---|---|---|
| `list_registry_projects` | viewer | The projects: access, role, size, quota, scanning and the pull policy |
| `list_artifacts` | viewer | A repository's artifacts with their tags and what their scans found, or a project's repositories |
| `image_vulnerabilities` | viewer | An image's vulnerabilities and the secrets in its files (masked), by tag or digest, optionally of a severity and worse, or only those with a fix |
| `running_vulnerabilities` | viewer | The registry's images that run where the user may look, the most vulnerable first |
| `scan_image` | operator | Has an image, or an index's images, scanned again |
| `registry_jobs` | admin | The registry's jobs and schedules |
| `run_registry_job` | admin | Starts garbage collection, the blobs' check, retention, a replication rule or a scan of every image; a project's admins run its retention |

Answers longer than 100,000 bytes are cut, with a word on how to ask for
less. The endpoint speaks the protocol's versions 2025-03-26, 2025-06-18 and
2025-11-25.

## Management API

The web UI uses this API, and so can your scripts. Paths work at the root or
under any prefix, and need `Authorization: Bearer <token>`; the role column
is the least role a call needs. In the table, `{c}` is the cluster name.

| Method | Path | Role | Returns or does |
|---|---|---|---|
| GET | `/api/v1/login` | — | Whether the sign-in page asks for a password, and whether a directory checks it: `{"password": true, "directory": false}` |
| POST | `/api/v1/login` | — | Body: `{"username", "password"}`; returns a session token, the user and when the session ends |
| POST | `/api/v1/logout` | viewer | Ends the session of the token used |
| GET | `/api/v1/me` | viewer | The signed-in user, their role, their grants, whether they change their own password here (`ownPassword`) and the levels at which volumes and certificates need attention |
| POST | `/api/v1/me/password` | viewer | Body: `{"current", "password"}`; changes the password of a user added in the UI |
| GET | `/api/v1/users` | admin everywhere | The users and groups added in the UI (no hashes), the users the server was started with and the directory's rules |
| POST | `/api/v1/users` | admin everywhere | Body: `{"name", "password", "fullName", "email", "grants", "groups", "disabled"}`; adds a user |
| PUT | `/api/v1/users/{name}` | admin everywhere | The same body without the name; what is left out stays as it is. Changes a user and ends their sessions |
| DELETE | `/api/v1/users/{name}` | admin everywhere | Removes a user, from their groups too, and ends their sessions |
| POST | `/api/v1/groups` | admin everywhere | Body: `{"name", "description", "grants", "members", "directory"}`; adds a group |
| PUT | `/api/v1/groups/{name}` | admin everywhere | The same body without the name; what is left out stays as it is. Changes a group and ends the sessions of everyone it reached or reaches |
| DELETE | `/api/v1/groups/{name}` | admin everywhere | Removes a group and ends the sessions of everyone it reached |
| GET | `/api/v1/sessions` | admin everywhere | The open sessions, without their tokens: an `id`, the user, their role and grants, whether the directory signed them in, and when the session started and ends; `you` is the caller's |
| DELETE | `/api/v1/sessions/{id}` | admin everywhere | Ends a session |
| GET | `/api/v1/clusters` | viewer | Clusters, their status, capacity, requests, usage, summary counts, the actions their agent allows and their active alerts |
| GET | `/api/v1/clusters/{c}` | viewer | One cluster's summary |
| GET | `/api/v1/clusters/{c}/namespaces` | viewer | Namespaces with object counts, problems and warnings |
| GET | `/api/v1/clusters/{c}/{kind}` | viewer | `nodes`, `workloads`, `pods`, `services`, `ingresses`, `configmaps`, `secrets`, `certificates`, `volumeclaims`, `jobs`, `cronjobs`, `events`. Namespaced kinds take `?namespace=`. `nodes`, `workloads`, `pods`, `certificates`, `volumeclaims` and `jobs` take `?problems=true` to return only what needs attention |
| GET | `/api/v1/clusters/{c}/namespaces/{ns}/pods/{pod}/logs?container=&tail=&previous=` | viewer | Pod logs (plain text); `previous=true` for the last terminated container |
| GET | `/api/v1/clusters/{c}/object-events?kind=&namespace=&name=` | viewer | The events about one object, newest first |
| GET | `/api/v1/clusters/{c}/namespaces/{ns}/deployments/{name}/history` | viewer | Revisions with images, change cause and readiness |
| GET | `/api/v1/clusters/{c}/helm` | viewer | Helm releases (never their values) |
| GET | `/api/v1/clusters/{c}/metrics?kind=cluster\|node\|pod&namespace=&name=&hours=1..6` | viewer | Usage, one point a minute |
| GET | `/api/v1/clusters/{c}/resources` | viewer | Every resource type, CRDs included |
| GET | `/api/v1/clusters/{c}/resources/{group}/{version}/{resource}?namespace=` | viewer | A list of any type; use `core` for the core group |
| GET | `/api/v1/clusters/{c}/resources/{group}/{version}/{resource}/{name}?namespace=` | viewer | Any object's contents |
| GET | `/api/v1/alerts` | viewer | Active and recent problems, channels, last deliveries, silences and log rules; to admins everywhere the SLOs too |
| GET | `/api/v1/logrules` | viewer | The log rules with their last count |
| GET | `/api/v1/changes?cluster=&namespace=&kind=&name=&limit=` | viewer | What changed, newest first (500 by default, at most 2,000); for operators with who made each change done through Kartal Gözü |
| GET | `/api/v1/releases` | viewer | Every workload in every cluster with its images and readiness |
| GET | `/api/v1/checks` | viewer | The URL checks with their latest result, uptime and last 24 hours |
| GET | `/api/v1/versions` | viewer | The server's version and repository, whether the browser may look up what is newer, and each cluster's agent version (and whether it is the server's) and Kubernetes versions: the API server's and the nodes', with the upstream release each stands for |
| POST | `/api/v1/mcp` | viewer | The [MCP endpoint](#mcp-ai-assistants-and-agents): one JSON-RPC message a request |
| POST | `/api/v1/clusters/{c}/namespaces/{ns}/workloads/{kind}/{name}/restart` | operator | `deployment`, `statefulset`, `daemonset` |
| POST | `/api/v1/clusters/{c}/namespaces/{ns}/workloads/{kind}/{name}/scale` | operator | Body: `{"replicas": N}` |
| POST | `/api/v1/clusters/{c}/namespaces/{ns}/deployments/{name}/rollback` | operator | Body: `{"revision": N}` |
| DELETE | `/api/v1/clusters/{c}/namespaces/{ns}/pods/{pod}` | operator | Deletes the pod |
| POST | `/api/v1/clusters/{c}/nodes/{node}/cordon` | operator | Body: `{"unschedulable": true\|false}` |
| POST | `/api/v1/clusters/{c}/namespaces/{ns}/cronjobs/{name}/trigger` | operator | Starts a Job from the CronJob |
| POST | `/api/v1/clusters/{c}/namespaces/{ns}/cronjobs/{name}/suspend` | operator | Body: `{"suspend": true\|false}` |
| GET | `/api/v1/audit` | operator | The last 1,000 changes, newest first |
| PUT | `/api/v1/clusters/{c}/resources/{group}/{version}/{resource}/{name}?namespace=&dryRun=true` | admin | Replaces the object with the YAML body; `dryRun=true` only returns what would be stored |
| POST | `/api/v1/clusters/{c}/namespaces/{ns}/pods/{pod}/exec` | admin | Body: `{"container": "…", "command": ["ls", "-la"]}`; returns stdout, stderr and the exit code |
| POST | `/api/v1/alerts/test` | admin | Sends a test notification to every channel |
| GET | `/api/v1/settings/email` | admin | The e-mail settings, without the password |
| PUT | `/api/v1/settings/email` | admin | Body: `{"enabled", "addr", "from", "to": [...], "username", "password"}`; a missing password keeps the saved one, `""` removes it |
| POST | `/api/v1/settings/email/test` | admin | Sends a test e-mail with the settings in the body, without saving them |
| POST | `/api/v1/checks` | admin | Body: `{"name", "url", "interval", "timeout", "status", "contains", "insecure"}`; adds a check |
| PUT | `/api/v1/checks/{id}` | admin | Same body; changes a check |
| DELETE | `/api/v1/checks/{id}` | admin | Removes a check and its results |
| POST | `/api/v1/checks/try` | admin | Same body; asks the address once, without saving anything |
| POST | `/api/v1/logrules` | admin | Body: `{"name", "source", "index", "query", "window", "above", "severity"}`; adds a log rule (`source` is a data source's ID, `window` in seconds) |
| PUT | `/api/v1/logrules/{id}` | admin | Same body; changes a rule |
| DELETE | `/api/v1/logrules/{id}` | admin | Removes a rule and its alert |
| POST | `/api/v1/logrules/try` | admin | Same body; counts the lines once, without saving anything |
| GET | `/api/v1/slos` | admin everywhere | The SLOs with how each was doing when last measured |
| POST | `/api/v1/slos` | admin everywhere | Body: `{"name", "service", "target", "window", "source", "dataSource"}`; adds an SLO (`target` in percent, `window` in days, `source` is `prometheus`, `elastic_apm` or `minio`, `dataSource` a data source's ID, empty for the server's own metric store, as always for `minio`) |
| PUT | `/api/v1/slos/{id}` | admin everywhere | Same body; changes an SLO |
| DELETE | `/api/v1/slos/{id}` | admin everywhere | Removes an SLO and its alert |
| POST | `/api/v1/slos/try` | admin everywhere | Same body; measures it once, without saving anything |
| POST | `/api/v1/slos/dashboard` | admin everywhere | The ID of the SLOs' dashboard, which is made if it is not there (`?lang=tr` in Turkish) |
| GET | `/api/v1/clusters/{c}/namespaces/{ns}/pods/{pod}/scrape?port=&path=` | admin everywhere | The metrics a pod exposes, by name, with their samples |
| GET | `/api/v1/clusters/{c}/metric-sources?namespace=` | admin everywhere | Asks one running pod of each workload, at its likely ports (not those of databases and other servers that do not speak HTTP), whether it exposes metrics; returns where and how many, within 15 seconds |
| GET | `/api/v1/clusters/{c}/routes?namespace=` | viewer | Traefik's IngressRoutes, IngressRouteTCPs and IngressRouteUDPs: hosts, entry points, rules, services and where their certificate comes from |
| POST | `/api/v1/logs/search` | viewer | Body: `{"from", "to" (Unix nanoseconds as strings; none is the retention and now), "text", "filters": {"pod": [...]}, "levels": ["error"], "limit", "asc", "buckets", "facets", "perStream"}`; within what the user may see: the lines, their streams' labels, the total, a histogram, the counts of each label's values and each stream's |
| POST | `/api/v1/logs/patterns` | viewer | The same body; the patterns of up to 200,000 of the lines, newest first |
| POST | `/api/v1/logs/context` | viewer | Body: `{"stream", "time", "before", "after"}`; the lines around one in its stream |
| GET | `/api/v1/logs/sources` | viewer | The sources the user sees and what each sends; for admins of everything, how much the store holds |
| GET | `/api/v1/clusters/{c}/network-map?namespace=` | viewer | The network map: `boxes` (entry points, routes, Services, what backs them; each with its `rows`, `facts` and `problems`), the `links` between them and their rows, `bad` where nothing gets through and `warn` where not all of it does |
| GET | `/api/v1/clusters/{c}/sizing?namespace=` | viewer | For each workload: its requests and limits, its usage (p50, p95, peak), the requests and limits suggested, its issues and what it would give back |
| GET | `/api/v1/rollouts?cluster=&namespace=&kind=&name=&state=&limit=` | viewer | The rollouts, newest first: versions, state (`progressing`, `done`, `stuck`, `replaced`, `deleted`), how long they took and, for operators, who started them through Kartal Gözü |
| GET | `/api/v1/clusters/{c}/namespaces/{ns}/pods/{pod}/network-policies?port=` | viewer | The NetworkPolicies that select the pod, their rules and what each lets reach the port; a `verdict` (`none`, `open`, `maybe` or `blocked`) and, unless open, a policy that would open the port |
| POST | `/api/v1/clusters/{c}/net-checks` | admin | Body: `{"targets": ["db.example.org:5432"], "agent": true, "nodes": ["worker1"]}`; returns the agent's own results at once, and the `id` of the nodes' part |
| GET | `/api/v1/clusters/{c}/net-checks/{id}` | admin | Where the nodes' check pods are, and what the finished ones found; once all are done, the pods are removed |
| GET | `/api/v1/clusters/{c}/security?severity=&check=&namespace=&system=false&accepted=false&limit=` | admin of the whole cluster | The latest [security scan](#security-scans): whether one runs, when the last ended, its `findings` (the most severe first, each with the acceptance that covers it), what it `looked` at and `skipped`, and the cluster's acceptances. The query narrows the findings: of a severity and worse, of a check or a namespace, without the cluster's own or the accepted, the first so many (`omitted` counts the rest); `brief=true` leaves them out |
| POST | `/api/v1/clusters/{c}/security/scan` | admin of the whole cluster | Starts a scan; 409 while one runs or when the agent does not scan |
| POST | `/api/v1/clusters/{c}/security/suppressions` | admin of the whole cluster | Body: `{"check", "namespace", "object", "container", "key", "reason", "until"}`; accepts the findings of the check it matches (an empty field matches all); `check` and `reason` are needed |
| DELETE | `/api/v1/clusters/{c}/security/suppressions/{id}` | admin of the whole cluster | Takes an acceptance back |
| GET | `/api/v1/clusters/{c}/appscan?findings=false&app=&severity=&check=&accepted=false&limit=` | admin of the whole cluster | The apps set up for [app scans](#app-scans), their users without their tokens (`valueSet`), whether one is being scanned, and when each was scanned last and how many findings of each severity it had; `findings=true` adds them, narrowed by the query. Also the acceptances of the apps' findings |
| POST | `/api/v1/clusters/{c}/appscan/targets` | admin of the whole cluster | Body: `{"name", "kind": "service|pod|url", "namespace", "object", "port", "https", "url", "paths", "exclude", "identities": [{"name", "header", "value"}], "active", "maxRequests", "perSecond", "everyHours"}`; adds an app |
| GET, PUT, DELETE | `/api/v1/clusters/{c}/appscan/targets/{id}` | admin of the whole cluster | An app, without its users' tokens; changes it (a user given without a `value` keeps the token kept, unless the address changed); removes it, its scan and its alert |
| POST | `/api/v1/clusters/{c}/appscan/targets/{id}/scan` | admin of the whole cluster | Starts a scan of the app; 409 while one of the cluster's apps is scanned or when its agent does not scan apps, 503 when the agent is offline. App findings are accepted with `/security/suppressions`, `object` being `App/name/path` (or `App/name/*`) |
| GET | `/api/v1/clusters/{c}/watches?namespace=&hours=1..24` | admin everywhere | The watched metrics with their values, averaged down to at most 360 points |
| POST | `/api/v1/clusters/{c}/namespaces/{ns}/watches` | admin everywhere | Body: `{"name", "target", "port", "path", "metric", "labels", "rate", "aggregate", "above", "below"}`; `target` is `Deployment/web` (each of its running pods), a StatefulSet, a DaemonSet or `Pod/web-1`; `aggregate` is `sum`, `avg`, `max` or `min`. A name that another watch of the namespace has gets a number, such as `requests (2)` |
| PUT | `/api/v1/clusters/{c}/namespaces/{ns}/watches/{id}` | admin everywhere | Same body; changes a watch of that namespace |
| DELETE | `/api/v1/clusters/{c}/namespaces/{ns}/watches/{id}` | admin everywhere | Removes a watch, its history and its alert |
| GET | `/api/v1/modules` | admin everywhere | The [modules](#modules): whether each is installed and on |
| PUT | `/api/v1/modules/{name}` | admin everywhere | Body: `{"on": true}`; switches `registry`, `logs`, `databases` or `buckets` |
| GET | `/api/v1/databases` | admin | The [databases](#databases) of the clusters whose whole the user administers, with their last backups, and the CronJobs of databases no longer there |
| POST | `/api/v1/clusters/{c}/databases` | admin | Body: `{"name", "namespace", "service", "port", "database", "user", "secret", "passwordKey", "tls", "console", "replicas", "lagSeconds", "backup": {"enabled", "hour", "minute", "timeZone", "keepDays", "maxGB", "drillDays", "endpoint", "region", "bucket", "prefix", "pathStyle", "secret"}}` |
| GET, PUT, DELETE | `/api/v1/clusters/{c}/databases/{id}` | admin | A database with its backups' history; changes it (not its name); removes it with its CronJob, not its backups. The name works as the id |
| GET | `/api/v1/clusters/{c}/databases/{id}/overview?mask=` | admin | How the server is doing, asked live; `mask=true` leaves the values out of the queries |
| POST | `/api/v1/clusters/{c}/databases/{id}/sessions/{pid}/cancel`, `/terminate` | admin | Body: `{"started"}`, as the overview says it, so that a new session with the same PID is left alone |
| POST | `/api/v1/clusters/{c}/databases/{id}/query` | admin | Body: `{"sql"}`; returns `{"columns", "rows", "truncated", "millis"}` |
| POST | `/api/v1/clusters/{c}/databases/{id}/backup`, `/drill` | admin | Starts a backup, or tries restoring the latest one |
| DELETE | `/api/v1/clusters/{c}/databases/orphans/{id}` | admin | Deletes the CronJob of a database no longer there |
| GET | `/api/v1/buckets` | admin | The [buckets](#buckets) of the clusters whose whole the user administers, with what each holds and which databases are backed up to it |
| POST | `/api/v1/clusters/{c}/buckets` | admin | Body: `{"name", "namespace", "secret", "endpoint", "publicEndpoint", "region", "bucket", "prefix", "pathStyle"}` |
| GET, PUT, DELETE | `/api/v1/clusters/{c}/buckets/{id}` | admin | A bucket with what takes the most room; changes it; takes it off the list, with nothing done to the bucket. The name works as the id. One that databases are backed up to is only read |
| GET | `/api/v1/clusters/{c}/buckets/{id}/files?dir=&next=` | admin | A directory's files and directories, up to 500 at a time; `next` is what the page before gave |
| POST | `/api/v1/clusters/{c}/buckets/{id}/measure` | admin | Counts the bucket's files now |
| POST | `/api/v1/clusters/{c}/buckets/{id}/share` | admin | Body: `{"name", "seconds"}`; returns a link to the file that works for so long |
| POST | `/api/v1/clusters/{c}/buckets/{id}/download` | admin | Body: `{"name"}`; returns the path to get the file at, once, within a minute |
| GET | `/api/v1/downloads/{ticket}` | the ticket | The file; no token is sent, since a browser cannot with a download |
| GET, POST | `/api/v1/clusters/{c}/buckets/{id}/rules` | admin | The bucket's rules and their `version`; adds one, with the body `{"prefix", "days", "oldDays", "everything", "version"}` (`everything` where the prefix is empty). `409` if it would delete a database's backups too early, `412` if the rules changed since |
| DELETE | `/api/v1/clusters/{c}/buckets/{id}/rules/{key}?version=` | admin | Takes a rule away |
| GET | `/api/v1/store` | admin everywhere | The metric store: its directory, each day's size, today's series, the interval and how long data is kept |
| GET | `/api/v1/store/metrics?from=&to=&cluster=&namespace=` | admin everywhere | The stored metrics, by name, with their type and number of series, between two moments (Unix milliseconds; the last hour by default) |
| GET | `/api/v1/store/targets?cluster=&namespace=` | admin everywhere | The collected workloads and how their last reading went |
| POST | `/api/v1/clusters/{c}/namespaces/{ns}/collect` | admin everywhere | Body: `{"target", "port", "path", "include", "exclude"}`; `target` as for watches; `include` and `exclude` are regular expressions for metric names |
| PUT | `/api/v1/clusters/{c}/namespaces/{ns}/collect/{id}` | admin everywhere | Same body; changes what a target collects |
| DELETE | `/api/v1/clusters/{c}/namespaces/{ns}/collect/{id}` | admin everywhere | Stops collecting; what was stored stays |
| PUT | `/api/v1/store/config` | admin | Body: `{"interval": seconds, "retentionDays": days}`; 0 days keeps everything until deleted |
| POST | `/api/v1/store/delete` | admin | Body: `{"from": ms, "to": ms}`; deletes every sample in between, both ends included |
| GET | `/api/v1/datasources` | admin everywhere | The data sources, to query |
| GET | `/api/v1/datasources/{id}/query_range?query=&start=&end=&step=` | admin everywhere | A Prometheus source's query, as the store's |
| GET | `/api/v1/datasources/{id}/labels`, `/labels/{name}/values`, `/metrics` | admin everywhere | A Prometheus source's label names, a label's values and its metrics, with `?match=`, `from=` and `to=` |
| POST | `/api/v1/datasources/{id}/series` | admin everywhere | An Elasticsearch source's series. Body: `{"index", "query", "metric", "field", "groupBy", "size", "start", "end", "step"}`; `metric` is `count`, `avg`, `sum`, `min`, `max`, `cardinality` or `p50` to `p99` |
| POST | `/api/v1/datasources/{id}/logs` | admin everywhere | An Elasticsearch source's newest documents. Body: `{"index", "query", "size", "start", "end", "step"}` |
| GET | `/api/v1/datasources/{id}/fields?index=` | admin everywhere | An Elasticsearch source's fields, with their types |
| GET, POST, PUT, DELETE | `/api/v1/settings/datasources`, `/api/v1/settings/datasources/{id}` | admin | The data sources, without their passwords and tokens (`passwordSet`, `tokenSet`); an empty password or token in a change keeps the saved one |
| POST | `/api/v1/settings/datasources/test` | admin | Asks a source, as the body sets it up, what it is |
| GET, POST | `/prometheus/api/v1/query`, `query_range`, `labels`, `series`; GET `label/{name}/values`, `metadata` | admin everywhere | The store, as Prometheus's API answers |
| GET | `/api/v1/dashboards` | admin everywhere | The dashboards: `{"dashboards": [{"id", "title", "description", "panels", "owner", "updated", "updatedBy"}], "where"}` |
| GET | `/api/v1/dashboards/{id}` | admin everywhere | A dashboard, with `canEdit`: whether the user may change it |
| POST | `/api/v1/dashboards` | admin everywhere | Saves a new dashboard: `{"title", "description", "range", "refresh", "variables", "panels"}`; the user becomes its owner |
| PUT, DELETE | `/api/v1/dashboards/{id}` | admin everywhere | Changes or removes a dashboard. A change carries the `version` it was made on, and is refused with `409` if another was saved since |
| GET | `/api/v1/store/query_range?query=&start=&end=&step=` | admin everywhere | Evaluates a query at each step (Unix milliseconds; the last hour in about 300 steps by default); returns `{"start", "end", "step", "series": [{"labels", "values"}]}` with a value or `null` at each step |
| GET | `/api/v1/store/query?query=&time=` | admin everywhere | Evaluates a query at one moment (now by default) |
| GET | `/api/v1/store/labels?from=&to=&match=` | admin everywhere | The label names of the stored series, of those a selector such as `{namespace="shop"}` picks if given |
| GET | `/api/v1/store/labels/{name}/values?from=&to=&match=` | admin everywhere | A label's values |

The server's own settings (`alerts/test`, `settings/…`, changes to
`checks`, `store/config` and `store/delete`) need the admin role everywhere,
and so do all of the metrics: `store`, `datasources`, `/prometheus`,
`dashboards`, `watches`, `collect`, `metric-sources` and a pod's `scrape`.
Every other call needs its role in the cluster and namespace it acts on, and
lists hold only what the user may see.

Lists carry an `ETag` computed from their content. Send it back in
`If-None-Match` and you get `304 Not Modified` for as long as the content stays
the same. `/healthz` answers without authentication.

Every other path ending in `/` serves the UI. The only reserved path segments
are `api/v1/`, `agent/v1/` and `_ui/`.

## Security

- Each agent token belongs to one cluster. The token decides which cluster a
  snapshot is for, never the payload. All tokens are compared in constant
  time.
- Two locks guard every change: the user's role on the server, and the
  agent's own settings and RBAC in the cluster. A cluster whose agent does not
  allow an action cannot be made to do it from the server.
- The agent removes Secret values before anything leaves the cluster. It also
  removes the `last-applied-configuration` annotation, where `kubectl apply`
  keeps a full copy of the object. ConfigMap and Secret lists are fetched as
  metadata only. Secrets cannot be edited, and Helm release values are never
  read. A [security scan](#security-scans) reads ConfigMaps whole, a few at a
  time, in the agent; only its findings leave, with every secret masked.
- The agent's default RBAC is read-only and does not include Secrets. The
  server's own RBAC covers a single Secret, its settings.
- For certificates, the agent reads only the `tls.crt` of TLS Secrets: the
  key is never decoded or kept, and only names and dates leave the cluster.
- The passwords of [databases](#databases) are read by the agent from
  Secrets that someone in the cluster labelled for it, and are sent to a
  Service of the Secret's own namespace and nowhere else; the server never
  has them. The backups' CronJobs refer to the Secrets, and are written by
  the agent from a few checked fields: the server cannot give it a pod to
  run.
- A [bucket](#buckets)'s keys are used only with the S3 services that their
  Secret's annotation lists, so that nobody can have them tried at an
  address of their own. The agent finds the two keys by their usual names;
  no one names a Secret's key to be sent as the access key, which every
  request and link has in the clear. A link is told to the person who asked
  for it and is not logged.
- Directory sign-in builds its LDAP search from the user name as encoded
  data, never as filter text, so a name cannot change the search. An empty
  password is refused before the directory is asked (LDAP would take it as an
  anonymous bind). Passwords are never stored or logged; sessions are random
  tokens held in memory.
- Console commands have a 15-second limit and their output is capped. Each
  command is recorded in the audit log.
- The pods of network checks run the agent's own image as a non-root user,
  with no service account token, no privileges and a two-minute limit. They
  only open TCP connections to the addresses given and print the results;
  the agent removes them once it has read them, and any left behind after
  ten minutes.
- The UI is served with a strict Content-Security-Policy: same-origin only
  (but for the two services below), no inline code except one hashed line,
  and no framing. The token stays in the
  browser. It is kept in session storage, or in local storage when "Remember
  on this device" is ticked. A new tab is given the sign-in of one that is
  open at the same address, through the browser and never on disk; signing
  out of one signs out those that share it.
- The server itself asks nothing of the internet. What is newer than what
  runs is asked by the browser: GitHub gets the repositories' names (Kartal
  Gözü's, and Kubernetes' for its releases) and OSV.dev the Kubernetes
  version numbers, and nothing about the clusters. With
  `KARTAL_VERSION_LOOKUPS=false` nothing is asked, and the page's policy
  allows neither service.
- MCP clients sign in with the tokens people use, have their roles and leave
  the same audit log. No tool edits YAML or runs commands in containers. A
  request that a page of another site sends through a browser is refused.
- The image registry gives out short-lived tokens, five minutes long, for
  exactly the repositories and actions asked and allowed. A repository
  reads and refers to only the blobs pushed or mounted into it, so a digest
  known from elsewhere opens nothing; an upload belongs to the repository
  it was started in. Its admin API takes the secret it shares with the
  server, and the NetworkPolicy lets only the server reach it. Robot
  secrets are kept as digests, and a token of an open server (with no
  users) never signs in to it.
- Containers run as a non-root user, with a read-only file system and all
  Linux capabilities dropped.

## Development

```sh
make test    # go vet, then the tests with the race detector
make build   # the three binaries into bin/
make demo    # the UI against simulated clusters, on http://127.0.0.1:8080/
```

The tests run a real server, a real agent and a fake Kubernetes API together,
end to end.

## Roadmap

- User sign-in with OIDC
- A full terminal (TTY) in the pod console

## License

Copyright 2026 Ozan Berke Kartal

Licensed under the [Apache License 2.0](LICENSE).

Kartal Gözü has no dependencies but Go's standard library. The licenses of
what it comes with (that library, the web UI's typefaces, some of its icons
and colors) are in [licenses.txt](internal/ui/static/licenses.txt), which
every image holds in `/licenses` and the server shows at `_ui/licenses.txt`,
linked from the Updates page.

The typefaces, Kartal Gozu Sans and Kartal Gozu Mono, are made from GitLab
Sans (made from Inter) and GitLab Mono (made from JetBrains Mono) by
[build.py](internal/ui/fonts/build.py), and are under the SIL Open Font
License 1.1: see [internal/ui/fonts](internal/ui/fonts).

The names of other products and services in this document and in the UI
belong to their owners, and only say what Kartal Gözü works with or is
compared to; none of their owners is affiliated with it or endorses it.
