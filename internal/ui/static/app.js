// Kartal Gözü web UI: dependency-free ES modules. No framework, no build
// step, nothing fetched from the internet but, unless the server turns it
// off, what is newer than the versions that run (versions.js). API calls use
// relative URLs, so the page works under whatever path the server is
// published at.

import { toYAML, diffLines } from './yaml.js';
import { fold, wordsOf, matches, labelsInput, parseLabelsInput } from './words.js';
import { lineChart } from './chart.js';
import { plot, sparkline, swatch } from './plot.js';
import { lookSelf, lookVulns, lookKubeReleases, kubeStanding, KUBE_RELEASES, LookupError } from './versions.js';
import { REGISTRY_VIEWS, loadRegistry, renderRegistry, membersTable } from './registry.js';
import { renderNetMap } from './netmap.js';
import { LOG_VIEWS, loadLogs, renderLogs, logFacets, encodeX, searchNamespaces, inNamespace } from './logs.js';
import { DB_VIEWS, loadDatabases, renderDatabases, databasesBusy } from './databases.js';
import { BUCKET_VIEWS, loadBuckets, renderBuckets } from './buckets.js';

const REFRESH_MS = 10000;
const FOLLOW_MS = 3000;
// How often an open object that is gone is asked for again: one of its name
// may come back.
const GONE_MS = 60000;
const METRICS_MS = 60000;
const ROW_LIMIT = 500;
const TOKEN_KEY = 'kartal.token';

const VIEWS = ['overview', 'pods', 'deployments', 'statefulsets', 'daemonsets', 'jobs', 'cronjobs', 'workloads',
  'netmap', 'services', 'ingresses', 'configmaps', 'secrets', 'certificates', 'volumeclaims', 'helm', 'nodes', 'namespaces', 'events',
  'alerts', 'appmetrics', 'explore', 'dashboards', 'uptime', 'changes', 'releases', 'audit', 'users', 'resources',
  'placement', 'netcheck', 'security', 'appscan', 'sizing', 'probes', 'rollouts', 'updates', ...REGISTRY_VIEWS, ...LOG_VIEWS, ...DB_VIEWS, ...BUCKET_VIEWS,
  'groups', 'access', 'sessions', 'modules', 'adminlog'];
// Views that are not about one namespace.
const CLUSTER_SCOPED = new Set(['nodes', 'namespaces', 'alerts', 'uptime', 'releases', 'audit', 'explore', 'dashboards', 'users',
  'placement', 'netcheck', 'security', 'appscan', 'updates', ...REGISTRY_VIEWS, ...LOG_VIEWS, ...DB_VIEWS, ...BUCKET_VIEWS, 'groups', 'access', 'sessions', 'modules', 'adminlog']);
// Views that show every cluster at once.
const ALL_CLUSTERS = new Set(['alerts', 'releases', 'audit', 'explore', 'dashboards', 'updates']);
// Views of the server itself: the addresses it checks, its users.
const SERVER_VIEWS = new Set(['uptime', 'users', 'modules']);
// Views whose data the agent fetches live, or that are large and change
// seldom (a security scan's report); they reload on demand only.
const LIVE_VIEWS = new Set(['resources', 'helm', 'explore', 'dashboards', 'netcheck', 'security', 'appscan', ...LOG_VIEWS]);
const WORKLOAD_KINDS = new Set(['Deployment', 'StatefulSet', 'DaemonSet']);
const KIND_VIEW = {
  Pod: 'pods', Deployment: 'deployments', StatefulSet: 'statefulsets', DaemonSet: 'daemonsets',
  Service: 'services', Ingress: 'ingresses', ConfigMap: 'configmaps', Secret: 'secrets',
  PersistentVolumeClaim: 'volumeclaims', Job: 'jobs', CronJob: 'cronjobs', Node: 'nodes',
};
// Where each built-in kind lives in the API, for object details.
const KIND_API = {
  Pod: 'core/v1/pods', Deployment: 'apps/v1/deployments', StatefulSet: 'apps/v1/statefulsets',
  DaemonSet: 'apps/v1/daemonsets', Service: 'core/v1/services', Ingress: 'networking.k8s.io/v1/ingresses',
  ConfigMap: 'core/v1/configmaps', Secret: 'core/v1/secrets', PersistentVolumeClaim: 'core/v1/persistentvolumeclaims',
  Job: 'batch/v1/jobs', CronJob: 'batch/v1/cronjobs', Node: 'core/v1/nodes', Namespace: 'core/v1/namespaces',
  IngressRoute: 'traefik.io/v1alpha1/ingressroutes', IngressRouteTCP: 'traefik.io/v1alpha1/ingressroutetcps',
  IngressRouteUDP: 'traefik.io/v1alpha1/ingressrouteudps',
};
const API_KIND = Object.fromEntries(Object.entries(KIND_API).map(([k, v]) => [v, k]));
// Views that show one kind of workload out of the workloads list.
const VIEW_KIND = { deployments: 'Deployment', statefulsets: 'StatefulSet', daemonsets: 'DaemonSet' };

// The UI has two halves, each with a menu of its own: the clusters'
// objects, and what is watched over time (dashboards, Explore, the metrics
// apps expose, alerts, URL checks). The top bar switches between them, and
// #/ asks which one to open. A server with an image registry has a third
// space for it (registry.js).
const OBSERVE_VIEWS = new Set(['dashboards', 'explore', 'appmetrics', 'alerts', 'uptime']);
// The metrics are for the admins of every cluster and namespace only, as
// the server has it: the dashboards, Explore and what apps expose.
const METRIC_VIEWS = new Set(['dashboards', 'explore', 'appmetrics']);
const REGISTRY_SET = new Set(REGISTRY_VIEWS);
// The stored logs (logs.js), of no one cluster.
const LOGS_SET = new Set(LOG_VIEWS);
// The registry's pages under its projects, which the menu does not list.
const REGISTRY_PAGES = new Set(['regproject', 'regrepo', 'regartifact']);
// The databases and the buckets (databases.js, buckets.js), of no one
// cluster either, two modules in one space; and the page of one of them,
// which the menu does not list, with the page it is under.
const BUCKET_SET = new Set(BUCKET_VIEWS);
const DATA_SET = new Set([...DB_VIEWS, ...BUCKET_VIEWS]);
const DATA_PAGES = { database: 'databases', bucket: 'buckets' };
// The admin space: who may do what, of no cluster. The admins of
// everything see all of it; the registry's admins its robot accounts.
const ADMIN_VIEWS = ['users', 'groups', 'robots', 'access', 'sessions', 'modules', 'adminlog'];
const ADMIN_SET = new Set(ADMIN_VIEWS);
const spaceOf = view => (ADMIN_SET.has(view) ? 'admin' : REGISTRY_SET.has(view) ? 'registry' : LOGS_SET.has(view) ? 'logs' : DATA_SET.has(view) ? 'data'
  : OBSERVE_VIEWS.has(view) ? 'observe' : 'cluster');
// Spaces of no cluster: the top bar has no clusters there.
const CLUSTERLESS = new Set(['registry', 'admin', 'logs', 'data']);
const clusterless = view => CLUSTERLESS.has(spaceOf(view));
const SPACE_HOME = { cluster: 'overview', observe: 'dashboards', logs: 'logsearch', data: 'databases', registry: 'registry', admin: 'users' };
const SPACE_NAME = { cluster: 'spaceCluster', observe: 'spaceObserve', logs: 'spaceLogs', data: 'spaceData', registry: 'spaceRegistry', admin: 'spaceAdmin' };
const SPACE_TITLE = { cluster: 'spaceClusterTitle', observe: 'spaceObserveTitle', logs: 'spaceLogsTitle', data: 'spaceDataTitle', registry: 'spaceRegistryTitle', admin: 'spaceAdminTitle' };
const SPACE_HELP = { cluster: 'spaceClusterHelp', observe: 'spaceObserveHelp', logs: 'spaceLogsHelp', data: 'spaceDataHelp', registry: 'spaceRegistryHelp', admin: 'spaceAdminHelp' };
const LAST_VIEW_KEY = 'kartal.lastView.';

// NAV is the sidebar: groups of views, each with its count from the
// cluster's (or the selected namespace's) counts: [total, needs attention],
// where what needs attention may add up several counts. The sidebar shows
// the views of the half the current one is in.
const NAV = [
  { items: ['overview'] },
  { group: 'workloads', items: ['pods', 'deployments', 'statefulsets', 'daemonsets', 'jobs', 'cronjobs'] },
  { group: 'grpNetwork', items: ['netmap', 'services', 'ingresses'] },
  { group: 'grpConfig', items: ['configmaps', 'secrets', 'certificates'] },
  { group: 'grpStorage', items: ['volumeclaims'] },
  { group: 'grpApps', items: ['helm', 'releases', 'rollouts', 'sizing', 'probes'] },
  { group: 'grpCluster', items: ['nodes', 'namespaces', 'events', 'placement', 'netcheck', 'security', 'appscan'] },
  { group: 'grpOps', items: ['changes', 'audit', 'updates'] },
  { items: ['resources'] },
  { items: ['dashboards', 'explore', 'appmetrics', 'alerts', 'uptime'] },
  { items: LOG_VIEWS },
  { items: ['databases', 'buckets'] },
  { items: ['registry', 'regrunning', 'reglogs', 'regjobs', 'regreplication', 'regsources', 'regstores'] },
  { items: ADMIN_VIEWS },
];
const NAV_COUNT = {
  pods: ['pods', 'podsUnhealthy'], deployments: ['deployments', 'deploymentsDegraded'],
  statefulsets: ['statefulSets', 'statefulSetsDegraded'], daemonsets: ['daemonSets', 'daemonSetsDegraded'],
  jobs: ['jobs', 'jobsFailed'], cronjobs: ['cronJobs'], workloads: ['workloads', 'workloadsDegraded'],
  services: ['services'], ingresses: ['ingresses'], configmaps: ['configMaps'], secrets: ['secrets'],
  volumeclaims: ['volumeClaims', ['volumeClaimsUnbound', 'volumeClaimsFilling']], nodes: ['nodes', 'nodesNotReady'],
  certificates: ['certificates', 'certificatesExpiring'],
  namespaces: ['namespaces'], events: [null, 'warnings'], alerts: [null, 'alerts'], updates: [null, 'versionIssues'],
};
const RANK = { viewer: 1, operator: 2, admin: 3 };

// ---------------------------------------------------------------- text

const STRINGS = {
  en: {
    overview: 'Overview', workloads: 'Workloads', pods: 'Pods', services: 'Services', ingresses: 'Ingresses',
    configmaps: 'ConfigMaps', secrets: 'Secrets', volumeclaims: 'Volume claims', jobs: 'Jobs',
    cronjobs: 'CronJobs', events: 'Events', nodes: 'Nodes', resources: 'All resources',
    deployments: 'Deployments', statefulsets: 'StatefulSets', daemonsets: 'DaemonSets',
    helm: 'Helm releases', alerts: 'Alerts', audit: 'Audit log',
    releases: 'Versions', changes: 'Changes', onlyDifferences: 'Only differences', 'col.app': 'App', 'col.what': 'What',
    'col.change': 'Change', 'col.by': 'By', versionsHint: 'Each app’s images in every cluster; rows whose versions differ are marked.',
    changesHint: 'What the agents saw change, and (for operators) what people changed through Kartal Gözü. Kept in memory: the last 5000.',
    noChanges2: 'No changes seen yet: the first snapshot after the server starts is only a baseline.',
    'what.created': 'created', 'what.deleted': 'deleted', 'what.image': 'new image', 'what.replicas': 'scaled',
    'what.template': 'pod template changed (a restart or a new setting)', 'what.schedule': 'new schedule', 'what.cordoned': 'cordoned',
    'what.uncordoned': 'uncordoned', 'what.ready': 'ready again', 'what.not-ready': 'not ready', 'what.suspended': 'suspended',
    'what.resumed': 'resumed', 'what.restart': 'restarted', 'what.scale': 'scaled', 'what.rollback': 'rolled back', 'what.delete': 'deleted',
    'what.cordon': 'cordoned', 'what.uncordon': 'uncordoned', 'what.suspend': 'suspended', 'what.resume': 'resumed', 'what.trigger': 'run now',
    'what.exec': 'command run', 'what.apply': 'YAML saved', 'tab.changes': 'Changes', allClusters: 'All clusters',
    drift: 'Changed since the last kubectl apply', driftNone: 'Same as the last kubectl apply.', 'col.field': 'Field',
    'col.applied': 'Applied', 'col.now': 'Now', driftHint: 'Someone changed these after the last kubectl apply (kubectl edit, scale, another tool); the next apply will set them back.',
    grpNetwork: 'Networking', grpConfig: 'Configuration', grpStorage: 'Storage', grpCluster: 'Cluster',
    grpApps: 'Applications', grpOps: 'Operations',
    navSearch: 'Search the menu…', navFavorites: 'Favorites', navFavAdd: 'Add to favorites', navFavRemove: 'Remove from favorites',
    navCollapse: 'Close this group', navExpand: 'Open this group', navNeedsAttention: '{0} need attention',
    sizing: 'Right-sizing', rollouts: 'Rollouts', probes: 'Probes', netmap: 'Network map',
    logsearch: 'Search', logpatterns: 'Patterns', logpods: 'By pod', logsources: 'Sources',
    spaceLogs: 'Logs', spaceLogsTitle: 'Logs', spaceLogsHelp: 'The stored lines of every pod and of servers outside the clusters: search, patterns, by pod.',
    'lg.stored': 'Stored logs', 'lg.storedHint': 'This pod’s lines of the last day in the log store, older containers’ too',
    'lg.placeholder': 'Search the lines: words, "a phrase", -not, /regex/, status=500', 'lg.text': 'Search text', 'lg.range': 'Time',
    'lg.last': 'Last {0}', 'lg.since': 'Since {0}', 'lg.search': 'Search', 'lg.live': 'Live', 'lg.liveHint': 'Show new lines as they come, every two seconds', 'lg.liveRange': 'Live follows a time that ends now: pick one of the last minutes or hours',
    'lg.level.error': 'error', 'lg.level.warn': 'warning', 'lg.level.info': 'info', 'lg.level.debug': 'debug', 'lg.level.none': 'no level',
    'lg.filters': 'Filters', 'lg.findIn': 'Search {0}', 'lg.picked': '{0} picked', 'lg.values': '{0} values', 'lg.f.level': 'Level', 'lg.f.source': 'Source', 'lg.f.namespace': 'Namespace', 'lg.f.workload': 'Workload', 'lg.f.pod': 'Pod',
    'lg.f.container': 'Container', 'lg.f.node': 'Node', 'lg.f.host': 'Host', 'lg.f.file': 'File',
    'lg.remove': 'Remove', 'lg.clear': 'Clear the search', 'lg.syntax': 'How to search',
    'lg.syn.words': 'lines with both, the second as a phrase; case aside', 'lg.syn.not': 'lines without the word', 'lg.syn.regex': 'a regular expression',
    'lg.syn.field': 'a field of a JSON or logfmt line, equal or not', 'lg.syn.number': 'fields compared as numbers (1.5s counts as 1.5)',
    'lg.syn.match': 'a field matching an expression',
    'lg.badQuery': 'The search could not be read',
    'lg.truncated': 'This search read as much as it may: the counts are of the newest part of the time. Narrow the time or the labels.',
    'lg.total': '{0} lines', 'lg.took': '{0} ms', 'lg.download': 'Download', 'lg.none': 'No lines.', 'lg.older': 'Older lines',
    'lg.lines': 'lines', 'lg.zoom': 'Click a bar to search its time alone', 'lg.errors': 'error lines', 'lg.more': '{0} more', 'lg.fewer': 'Fewer',
    'lg.byField': 'Search by this field', 'lg.onlyThis': 'Only these lines', 'lg.copy': 'Copy', 'lg.context': 'Lines around it', 'lg.contextAgain': 'Again',
    'lg.patternCount': '{0} patterns in {1} lines',
    'lg.patternsHint': 'Lines that differ only in numbers, IDs, addresses and quoted values, counted together, the most common first. Click one for its newest line.',
    'lg.count': 'Lines', 'lg.levels': 'Levels', 'lg.pattern': 'Pattern', 'lg.where': 'Where', 'lg.lastSeen': 'Last', 'lg.showLines': 'Show its lines',
    'lg.streams': '{0} streams, {1} lines', 'lg.byLines': 'Most lines', 'lg.byErrors': 'Most errors', 'lg.byLast': 'Latest',
    'lg.sources': 'Sources', 'lg.source': 'Source', 'lg.kind': 'Kind', 'lg.perMinute': 'Lines a minute', 'lg.sinceStart': 'Since the store started',
    'lg.lastPush': 'Last sent', 'lg.dropped': 'Dropped', 'lg.droppedHint': 'Lines older than the retention, which the store does not take',
    'lg.kindCluster': 'cluster', 'lg.kindServers': 'servers', 'lg.notSince': 'nothing since the store started',
    'lg.noSources': 'No source has sent lines yet. Deploy kartal-logship (deploy/logship) with a token of KARTAL_LOGS_TOKENS.',
    'lg.storage': 'Storage', 'lg.used': 'Used', 'lg.streamCount': 'Streams', 'lg.oldest': 'Oldest line', 'lg.retention': 'Kept for', 'lg.days': '{0} days',
    'lg.waiting': 'In memory, not written yet', 'lg.addServer': 'A server outside the clusters',
    'lg.addServerHint': 'kartal-logship follows a server’s files and sends them over HTTPS: give it a source of its own in kartal-logs’ KARTAL_LOGS_TOKENS, and run it with these settings (on Windows, as a service with NSSM or as a scheduled task).',
    'lg.tokenOf': 'the source’s token',
    'nm.colEntry': 'Comes in', 'nm.colRoute': 'Routes', 'nm.colService': 'Services', 'nm.colBackend': 'Behind them',
    'nm.kindEntry': 'entry point', 'nm.kindClass': 'Ingress class', 'nm.kindAddress': 'address',
    'nm.hint': 'How traffic reaches the pods, left to right: where it comes in (Traefik’s entry points, NodePort and LoadBalancer Services), the routes, the Services and what is behind them. Point at a box, or click it, to follow its path. Red is where nothing gets through, amber where not all of it does.',
    'nm.outbound': 'Kubernetes does not record which pods connect to which database: only what is declared shows, such as ExternalName Services, Services with addresses listed by hand, and TCP routes. Databases are guessed from their ports.',
    'nm.noEndpoints': 'This cluster’s agent does not report what backs the Services: it is older than this page, or lacks the EndpointSlice rights of deploy/agent/rbac.yaml. The map ends at the Services.',
    'nm.noTraefik': 'No Traefik was found whose arguments name its entry points (or it is in a namespace you do not see), so the routes are not checked against them.',
    'nm.broken': '{0} broken', 'nm.toLook': '{0} to look at', 'nm.allFine': 'Every route reaches a ready pod',
    'nm.empty': 'Nothing to draw: there are no routes or Services here.', 'nm.counts': 'routes: {0} · Services: {1}',
    'nm.shown': 'The first {0} of {1} namespaces are drawn.', 'nm.more': '…and {0} more', 'nm.default': '(default)', 'nm.dbGuess': 'A database, by its port', 'nm.middleware': 'Middleware',
    'nm.defaultBackend': 'default backend', 'nm.defaultBackendHelp': 'The Ingress’s default backend: it takes what no rule does.',
    'nmf.address': 'port {0}', 'nmf.addressUnknown': 'port not known', 'nmf.allEntryPoints': 'all entry points',
    'nmf.traefik': 'Traefik {0}', 'nmf.hostPort': 'hostPort {0} on {1}', 'nmf.hostNetwork': 'port {0} of {1} itself (hostNetwork)', 'nmf.viaLoadBalancer': 'LoadBalancer {0}: {1}',
    'nmf.viaNodePort': 'NodePort {0}: port {1} of every node', 'nmf.viaService': 'Service {0}:{1}', 'nmf.watches': 'routes of {0} only',
    'nmf.passthrough': 'TLS passed through', 'nmf.tlsSecret': 'TLS: {0}', 'nmf.certResolver': 'TLS from {0}',
    'nmf.tlsDefault': 'TLS, the default certificate', 'nmf.class': 'class {0}', 'nmf.type': '{0}', 'nmf.externalName': 'stands for {0}',
    'nmf.headless': 'headless', 'nmf.clusterIP': '{0}', 'nmf.noSelector': 'no selector: addresses listed by hand',
    'nmf.pods': '{0}/{1} pods ready', 'nmf.nodes': 'on {0}', 'nmf.ports': 'port {0}', 'nmf.hidden': 'in a namespace you do not see',
    'nmp.noRules': 'It has no rules.', 'nmp.noTarget': 'It sends traffic nowhere.', 'nmp.noService': 'Service {0} is not there.',
    'nmp.noPort': 'Service {0} has no port {1}.', 'nmp.noPortNamed': 'It names no port of {0}, which has several.',
    'nmp.notWatched': 'No Traefik takes routes from {0}.', 'nmp.notWatchedBy': 'Entry point {0} is that of Traefik {1}, which does not take routes from {2}.',
    'nmp.unknownEntryPoint': 'No Traefik has an entry point {0}.', 'nmp.missing': 'It is not in the cluster.',
    'nmp.lbPending': 'It has no address yet.', 'nmp.noEndpoints': 'Its selector matches no pod.', 'nmp.noAddresses': 'No addresses are listed for it.',
    'nmp.noneReady': 'None of its {0} pods is ready.', 'nmp.someNotReady': '{0} of its {1} pods are ready.',
    'nmp.noPodReady': 'No pod is ready.', 'nmp.podsNotReady': '{0} of {1} pods are ready.', 'nmp.podNotReady': 'It is not ready.',
    prHint: 'Each workload’s containers and their probes. Without a readiness probe a pod gets traffic before it can answer, as it does in every deploy; without a liveness probe a pod that hangs is not restarted. A startup probe holds the others back while a slow app starts.',
    prReadiness: 'readiness', prLiveness: 'liveness', prStartup: 'startup', prContainer: 'Container',
    prMissing: '{0} without a readiness probe, {1} without a liveness probe', prAllFine: 'Every container has a readiness and a liveness probe.',
    prOld: 'This cluster’s agent does not report probes; {0} workloads are left out until it is upgraded.',
    'sz.none': 'none', szNoMetrics: 'This cluster reports no usage (metrics-server is missing): nothing can be suggested.',
    szRisky: '{0} workloads at risk', szNoRisk: 'no workload at risk', szFree: '{0} CPU and {1} memory could be given back',
    szLearning: '{0} still being learned',
    szHint: 'What each workload’s pods used, minute by minute, over up to 7 days ({0}). Suggested: requests at the 95th percentile plus 10% (CPU) or 15% (memory), and a memory limit 30% above the highest use; a CPU limit only where there is one now.',
    szKept: 'kept next to the metric store', szMemory: 'kept in memory: a restart starts over',
    'sz.col.namespace': 'Namespace', 'sz.col.workload': 'Workload', 'sz.col.cpu': 'CPU', 'sz.col.memory': 'Memory', 'sz.col.issues': 'Issues',
    szPods: '{0} pods', 'sz.request': 'request', 'sz.limit': 'limit', szUse: 'used: p95 {0} · peak {1}',
    'sz.oom': 'killed for memory', 'sz.memory-near-limit': 'memory near its limit', 'sz.no-requests': 'no requests',
    'sz.memory-under': 'memory under-requested', 'sz.cpu-near-limit': 'CPU throttled', 'sz.cpu-under': 'CPU under-requested',
    'sz.memory-over': 'memory over-requested', 'sz.cpu-over': 'CPU over-requested', 'sz.little-data': 'learning',
    szSince: 'watched for {0}', szCopy: 'Copy YAML', szAllFine: 'No workload needs a change.', szNothing: 'No workloads here.',
    szPerPod: 'Values are per pod. A pod with several containers shares them out among its containers.',
    'ro.done': 'out in {0}', 'ro.wasStuck': 'was stuck', 'ro.progressing': '{0} · {1} of {2} ready', 'ro.stuck': 'stuck for {0} · {1} of {2} ready', 'ro.outdated': '{0} still of the earlier version',
    'ro.replaced': 'replaced by a newer version', 'ro.deleted': 'workload deleted',
    'ro.manual': 'OnDelete or partitioned: new pods come as old ones are deleted by hand',
    'ro.paused': 'Paused: new pods come once someone resumes it',
    roNone: 'No rollouts seen yet. The server follows each new version from the snapshot that shows it; the first one after a start is only the baseline.',
    'ro.col.started': 'Started', 'ro.col.namespace': 'Namespace', 'ro.col.workload': 'Workload', 'ro.col.version': 'Version',
    'ro.col.state': 'Rollout', 'ro.col.by': 'By', 'ro.template': 'new pods', 'ro.new': 'new:',
    roHint: 'A rollout is done when every replica runs the new version and is ready; after 10 minutes it is stuck, which raises an alert. Kept in memory: the last 2000.',
    hostsTitle: 'Hosts served over TLS',
    hostsHint: 'The hosts of the Ingresses and Traefik IngressRoutes, with the certificate that serves them as far as the cluster tells: the Secret they name, or one whose names cover them. A certificate from a resolver or from a load balancer is seen only by a URL check.',
    'hosts.col.host': 'Host', 'hosts.col.servedBy': 'Served by', 'hosts.col.certificate': 'Certificate', 'hosts.col.expires': 'Expires',
    'hosts.col.urlCheck': 'URL check', 'hosts.secret': '(named)', 'hosts.names': '(covers the name)',
    hostsResolver: 'from the {0} resolver', hostsUnknown: 'not in the cluster', hostsAddCheck: 'Check',
    placement: 'Placement', netcheck: 'Network check', 'what.net-check': 'network check',
    placeKey: 'Group nodes by', placeSystem: 'kube-* namespaces', placeSummary: '{0} namespaces mixed · {1} workloads off their place',
    placeLooseCount: '{0} not pinned',
    placeHint: 'Nodes are grouped by their {0} label. A namespace should keep to one group: a workload whose pods run outside its namespace’s group is marked, and so is one that does not ask for a group in its node selector or affinity, which the scheduler may put anywhere.',
    placeNoLabel: 'no {0} label', placeNodes: '{0} nodes', placeNamespaces: 'Namespaces', placeWhere: 'Pods on', placeMixed: 'mixed',
    placeWorkload: 'Workload', placePinned: 'Asks for', placeAffinity: 'node affinity', placeLoose: 'anywhere',
    placeOff: '{0} pods outside {1}', placeLooseHint: 'no {0} in its node selector', placeNsFine: 'Every namespace keeps to one group.',
    placeWlFine: 'Every workload is where its namespace is, and asks for it.',
    placeNoKeys: 'The nodes have no labels to group them by (such as env=test). Label them, then pin workloads with a node selector.',
    ncTargets: 'Addresses to try', ncTargetsHelp: 'host:port, one per line (up to 32). A TCP connection is opened and closed; nothing is sent.',
    ncFrom: 'From', ncAgent: 'Agent pod', ncAllNodes: 'All nodes', ncNoNodes: 'None',
    ncNodesHelp: 'A short-lived pod starts on each node chosen; its connections leave the node like any pod’s. The pods are removed afterwards.',
    ncRun: 'Check', ncCopy: 'Copy as text', ncResults: 'Results', ncTarget: 'Address',
    ncWaiting: 'Waiting for {0} node(s): their pods are starting (the first time, the image is pulled).',
    ncLegend: 'timeout: nothing answered, a firewall probably drops the connection · refused: the host answered, nothing listens on the port · DNS: the name is not known there.',
    ncNoAnswer: 'no answer', ncNoTargets: 'Write at least one host:port to try.', ncChooseFrom: 'Choose where to try from: the agent pod, nodes or both.',
    ncOff: 'This cluster’s agent does not run network checks. Set KARTAL_NETWORK_CHECKS to "true" and apply deploy/agent/rbac-network-checks.yaml.',
    'nc.ok': 'ok', 'nc.timeout': 'timeout', 'nc.refused': 'refused', 'nc.dns': 'DNS', 'nc.unreachable': 'no route', 'nc.error': 'error',
    security: 'Security scan',
    secOff: 'This cluster’s agent does not run security scans. Set KARTAL_SECURITY_SCAN to "true" in its deployment, and apply deploy/agent/rbac-security.yaml for the checks of roles and bindings.',
    secHint: 'How the workloads are set up (what they may do to their nodes, whom they run as), passwords and tokens kept in the open, what is reachable from outside the cluster, and what roles give to whom. The agent reads the Kubernetes API only: nothing runs in the containers. Secrets are masked before they leave the cluster: no one sees them whole here.',
    secScan: 'Scan now', secScanning: 'Scanning for {0} now, started {1}…', secStarted: 'The scan started. It takes from seconds to minutes, by the size of the cluster.',
    secNever: 'Not scanned yet.', secScanned: 'Scanned {0} ago {1}', secBy: 'by {0}', secBySchedule: 'by the schedule', secTook: 'took {0}',
    secFailed: 'The last scan, started {0} ago, failed: {1}', secEvery: 'The server scans this cluster by itself every {0}.',
    secEveryOff: 'The server scans only when asked (KARTAL_SECURITY_SCAN_EVERY is off).',
    secLooked: 'Looked at {0}', 'secLooked.pods': '{0} pods', 'secLooked.workloads': '{0} workloads', 'secLooked.configMaps': '{0} ConfigMaps',
    'secLooked.services': '{0} Services', 'secLooked.ingresses': '{0} Ingresses', 'secLooked.namespaces': '{0} namespaces', 'secLooked.roleBindings': '{0} role bindings',
    secChecks: 'Checks', secAllChecks: 'All checks', secAll: 'All', secShowSystem: 'Show the cluster’s own', secShowAccepted: 'Show accepted',
    secShowSystemHelp: 'kube-system and the like: the cluster’s own components often need what apps should not have.',
    secHidden: 'Not shown: {0}.', secHiddenSystem: '{0} of the cluster’s own', secHiddenAccepted: '{0} accepted', secNothing: '✓ The scan found nothing.', secNothingShown: 'Nothing to show with these filters.',
    'sec.col.severity': 'Severity', 'sec.col.where': 'Where', 'sec.col.finding': 'Finding', 'sec.col.count': 'Found',
    'sec.col.scope': 'What', 'sec.col.reason': 'Why', 'sec.col.by': 'By', 'sec.col.until': 'Until',
    secLine: 'line {0}', secContainer: 'container {0}', secWindows: 'Windows', secSystemBadge: 'cluster’s own', secAcceptedBadge: 'accepted',
    secFingerprint: 'Fingerprint of the value: the same value has the same fingerprint, here and in the other findings.',
    secMore: 'Showing {0} of {1}: narrow the list with the filters or the search.', secTruncated: 'More was found than a report holds: the least severe findings were left out.',
    secSkipped: 'Not checked', 'secDetail.unless the image sets a user': 'unless the image sets a user',
    secAccept: 'Accept', secAcceptTitle: 'Accept a finding',
    secAcceptHelp: 'An accepted finding stays in the list, marked as such, and raises no alert. Say why, for whoever reads it later.',
    secScope: 'Accept', secScopeExact: 'this finding only ({0})', secScopeObject: 'this check on {0}', secScopeNamespace: 'this check in namespace {0}',
    secScopeCluster: 'this check in the whole cluster', secReason: 'Why', secReasonHint: 'such as: the GPU driver needs it', secUntil: 'Until',
    secUntilHelp: 'Empty: until removed.', secForever: 'until removed', secAcceptSaved: 'Accepted.', secNeedReason: 'Say why it is accepted.',
    secAccepted: 'Accepted ({0})', secUnaccept: 'Remove', secUnacceptTitle: 'Remove the acceptance',
    secUnacceptConfirm: 'What it covers counts again, and may raise alerts.', secUnaccepted: 'Removed.',
    secNotKept: 'Accepted findings are kept in memory only: a restart of the server forgets them.',
    'sec.privileged': 'Privileged container', 'sec.host-process': 'Windows HostProcess container',
    'sec.host-pid': 'Shares the node\'s process IDs (hostPID)', 'sec.host-ipc': 'Shares the node\'s IPC (hostIPC)',
    'sec.host-network': 'Uses the node\'s network (hostNetwork)', 'sec.host-path': 'Mounts a directory of the node (hostPath)',
    'sec.host-port': 'Takes a port of the node (hostPort)', 'sec.capabilities': 'Dangerous capability added', 'sec.proc-mount': 'Unmasked /proc',
    'sec.unsafe-sysctl': 'Unsafe kernel setting (sysctl)', 'sec.runs-as-root': 'Runs as root', 'sec.runs-as-administrator': 'Runs as ContainerAdministrator',
    'sec.privilege-escalation': 'Privilege escalation allowed', 'sec.seccomp-unconfined': 'Seccomp turned off', 'sec.apparmor-unconfined': 'AppArmor turned off',
    'sec.seccomp-not-set': 'No seccomp profile', 'sec.capabilities-not-dropped': 'Capabilities not dropped', 'sec.writable-filesystem': 'Writable root filesystem',
    'sec.latest-image': 'Image without a fixed version', 'sec.debug-mode': 'Development or debug mode',
    'sec.secret-in-env': 'Secret in an environment variable', 'sec.secret-in-args': 'Secret in the command line', 'sec.secret-in-configmap': 'Secret in a ConfigMap',
    'sec.external-ips': 'Service with externalIPs', 'sec.exposed-service': 'Reachable from outside the cluster', 'sec.ingress-without-tls': 'Ingress host without TLS',
    'sec.no-network-policy': 'Namespace without a NetworkPolicy', 'sec.no-pod-security': 'Namespace without a Pod Security level',
    'sec.anonymous-access': 'Role given to anonymous users', 'sec.cluster-admin': 'cluster-admin given', 'sec.powerful-workload': 'Workload with a powerful service account',
    'secHelp.privileged': 'A privileged container can do anything on its node: read the files and secrets of every other container, load kernel modules, take the node over. Remove securityContext.privileged; add only the capabilities it needs.',
    'secHelp.host-process': 'A HostProcess container runs as a process of the Windows node itself, outside any container’s isolation. Keep it for node agents; give apps a normal Windows container.',
    'secHelp.host-pid': 'With the node’s process IDs the container sees every process of the node, can signal and trace them and read their environment. Remove hostPID.',
    'secHelp.host-ipc': 'With the node’s IPC the container can read the shared memory of the node’s other processes. Remove hostIPC.',
    'secHelp.host-network': 'On the node’s network the container listens on the node’s addresses, sees its traffic, and NetworkPolicies do not hold it. Remove hostNetwork; reach it through a Service.',
    'secHelp.host-path': 'A directory of the node lets the container read, and often change, the node’s files; the container runtime’s socket, or /, is a way out of the container. Use a volume of Kubernetes instead: an emptyDir, a PersistentVolumeClaim, a ConfigMap.',
    'secHelp.host-port': 'A hostPort opens a port on the node’s own address, around Services and NetworkPolicies. Reach the container through a Service instead.',
    'secHelp.capabilities': 'Capabilities such as SYS_ADMIN, NET_ADMIN or SYS_PTRACE give a container much of root’s power over the node’s kernel. Drop ALL and add back only what it needs, such as NET_BIND_SERVICE.',
    'secHelp.proc-mount': 'An unmasked /proc shows the node’s kernel settings and lets the container change some of them. Leave procMount at Default.',
    'secHelp.unsafe-sysctl': 'Kubernetes does not count this kernel setting as safe: it reaches past the pod, to the node and its other pods. Leave it out, or set it on the node.',
    'secHelp.runs-as-root': 'A process that runs as root in its container is root on the node once it breaks out. Set runAsNonRoot: true and a runAsUser (.NET 8 and later images have the user app, UID 1654; many other images have one too).',
    'secHelp.runs-as-administrator': 'ContainerAdministrator is the administrator of the Windows container. Set securityContext.windowsOptions.runAsUserName: ContainerUser.',
    'secHelp.privilege-escalation': 'Unless allowPrivilegeEscalation is false, a process can gain more privileges than it started with, through setuid programs. Set it to false.',
    'secHelp.seccomp-unconfined': 'Seccomp limits the kernel calls a container can make; Unconfined turns that off. Use RuntimeDefault.',
    'secHelp.apparmor-unconfined': 'AppArmor limits what a container can reach on its node; unconfined turns that off. Use the runtime’s default profile.',
    'secHelp.seccomp-not-set': 'Without a seccomp profile the container may make any kernel call, most of which it never needs. Set seccompProfile.type: RuntimeDefault for the pod.',
    'secHelp.capabilities-not-dropped': 'Containers get a set of capabilities by default, such as NET_RAW, which lets them forge network packets. Drop ALL and add back only what is needed.',
    'secHelp.writable-filesystem': 'A container that can write its own files lets an attacker change its programs and leave tools behind. Set readOnlyRootFilesystem: true and give it an emptyDir for what it writes (/tmp; for ASP.NET Core, its data protection keys as well).',
    'secHelp.latest-image': 'An image without a fixed version (:latest, or no tag) can change under the same name: no one can tell what runs, and two nodes may run different versions. Pin a version, or better a digest.',
    'secHelp.debug-mode': 'A development or debug setting shows errors, with their stack traces and configuration, to whoever causes them: ASP.NET Core’s developer exception page, the debuggers of Flask or Django, which can run code. Set the environment to Production.',
    'secHelp.secret-in-env': 'A password or token written in a pod’s environment is in its spec: whoever may read the workload, its revisions or its events reads it too. Put it in a Secret and refer to it with valueFrom.secretKeyRef; change the value, since it has been seen.',
    'secHelp.secret-in-args': 'A password or token on the command line shows in the pod’s spec and in the node’s list of processes. Read it from a Secret, as a file or an environment variable.',
    'secHelp.secret-in-configmap': 'ConfigMaps are not meant for secrets: whoever may read the namespace’s configuration reads them, and they are often kept in Git. Move it to a Secret (for appsettings.json, an environment variable from a Secret, such as ConnectionStrings__Db, overrides the file), and change the value.',
    'secHelp.external-ips': 'A Service with externalIPs takes the traffic for those addresses on every node: whoever may make Services can take another’s address over this way (CVE-2020-8554). Use a LoadBalancer or an Ingress, and refuse externalIPs with an admission policy.',
    'secHelp.exposed-service': 'Reachable from outside the cluster, through a NodePort or a load balancer. Make sure it is meant to be; limit a load balancer with loadBalancerSourceRanges.',
    'secHelp.ingress-without-tls': 'These hosts are served over plain HTTP: what users send, passwords and session cookies included, crosses the network readable. Add a tls section with a certificate (cert-manager can make them).',
    'secHelp.no-network-policy': 'Without a NetworkPolicy, every pod of the cluster may reach the pods of this namespace, and they may reach everything. Add a policy that lets in only what should come in.',
    'secHelp.no-pod-security': 'Without a Pod Security level, nothing keeps a pod of this namespace from being privileged or mounting the node’s files. Label the namespace pod-security.kubernetes.io/enforce=baseline (restricted, where the workloads allow).',
    'secHelp.anonymous-access': 'This role is given to users who have not signed in: anyone who reaches the API server has it. Remove the binding.',
    'secHelp.cluster-admin': 'cluster-admin may do anything in every namespace. Give people and service accounts roles that fit what they do.',
    'secHelp.powerful-workload': 'The pods of this workload hold the token of a service account that can do much: whoever takes one of its containers over can do as much. Give the account a smaller role, or set automountServiceAccountToken: false if it does not call the API.',
    appscan: 'App scan',
    appHint: 'Looks at an app as a browser would: its headers, cookies and certificate, files left in the open, secrets and personal data in its pages, and, with users’ tokens, what it answers without signing in. Through the cluster’s agent, a few requests a second.',
    appOff: 'This cluster’s agent does not scan apps: set KARTAL_APP_SCAN=true on it to allow it.',
    appAdd: 'Add an app', appNewTitle: 'Add an app to scan', appEditTitle: 'Change the app', appSave: 'Save',
    appSaved: 'Saved.', appRemoved: 'Removed.', appRemove: 'Remove', appRemoveTitle: 'Remove the app',
    appRemoveConfirm: 'Its findings and its users’ tokens are forgotten.',
    appStarted: 'The scan started: it may take some minutes.', appScanBtn: 'Scan', appEditBtn: 'Change',
    appNone: 'No apps yet: add one to scan it.',
    'app.col.name': 'App', 'app.col.where': 'Address', 'app.col.users': 'Users', 'app.col.last': 'Last scan', 'app.col.found': 'Found',
    appAnyone: 'only anyone', appNoToken: 'no token', appActiveBadge: 'active', appEvery: 'every {0}', appManual: 'by hand',
    appRunning: 'scanning', appNever: 'Not scanned yet.', appClean: 'nothing found',
    appKind: 'Reached as', 'appKind.service': 'Service', 'appKind.pod': 'Pod', 'appKind.url': 'Address (URL)',
    appName: 'Name', appNameHelp: 'Letters, digits, . _ -', appURL: 'Address', appNamespace: 'Namespace',
    'appObject.service': 'Service', 'appObject.pod': 'Pod', appPort: 'Port', appHTTPS: 'It speaks HTTPS',
    appPaths: 'Paths to start from', appPathsHelp: 'One a line, up to 100; the scan also follows links, robots.txt, sitemap.xml and OpenAPI documents.',
    appExclude: 'Paths not to touch', appExcludeHelp: 'One a line, up to 50; addresses with words such as logout or delete are never asked for.',
    appUsers: 'Users', appUsersHelp: 'Up to 5 users: the header their token goes in, and all that goes after its colon (Authorization and Bearer eyJ…, or Cookie and session=…); a token alone in Authorization gets Bearer before it. Use test users: the scan asks for what they may see. Tokens are kept on the server and never shown again.',
    appUserName: 'User', appHeader: 'Header', appToken: 'Token', appKeep: 'kept; leave empty', appAddUser: 'Add a user',
    appTokenExpired: 'token expired {0} ago', appTokenBeforeNext: 'token ends in {0}, before the next scan', appTokenEnds: 'token ends in {0}',
    appSavedTokenShort: 'Saved. {0}’s token ends in {1}: scan now, or give one that lasts longer.',
    appSavedTokenExpired: 'Saved. {0}’s token has expired: give a new one, and scan right after.',
    appActive: 'Active checks',
    appActiveHelp: 'Also sends harmless test values to the app: a changed or unsigned token, a made-up tag, a quote, an outside address to redirect to, the token in the address (which the app may log). Only for apps you are allowed to test this way.',
    appMaxRequests: 'Most requests', appPerSecond: 'Requests a second', appEveryHours: 'Every (hours)', appEveryHelp: '0: only by hand',
    appFindingsOf: 'Findings of {0}', appScanning: 'Being scanned, since {0} ago{1}.',
    appLooked: '{0} requests, {1} addresses, in {2}.', appNothing: 'The scan found nothing.',
    appWhole: 'the whole app', appCount: 'and {0} addresses like it', appAs: 'as {0}',
    appScopePath: 'at {0} of this app', appScopeApp: 'all of {0}’s of this check', appScopeAll: 'everywhere, in every app of the cluster',
    'appCheck.app-no-https': 'Served over plain HTTP',
    'appCheck.app-http-not-redirected': 'Plain HTTP not sent on to HTTPS',
    'appCheck.app-no-hsts': 'No Strict-Transport-Security header',
    'appCheck.app-hsts-short': 'Strict-Transport-Security for less than 180 days',
    'appCheck.app-cert-expired': 'Certificate expired',
    'appCheck.app-cert-expiring': 'Certificate expires soon',
    'appCheck.app-cert-untrusted': 'Certificate not trusted',
    'appCheck.app-cert-name': 'Certificate for another name',
    'appCheck.app-old-tls': 'Accepts TLS 1.0 or 1.1',
    'appCheck.app-no-csp': 'No Content-Security-Policy',
    'appCheck.app-csp-unsafe': 'Content-Security-Policy allows inline scripts',
    'appCheck.app-no-nosniff': 'No X-Content-Type-Options: nosniff',
    'appCheck.app-clickjacking': 'Other sites may frame its pages',
    'appCheck.app-cookie-httponly': 'Session cookie readable by scripts',
    'appCheck.app-cookie-secure': 'Session cookie also sent over plain HTTP',
    'appCheck.app-cookie-samesite': 'Session cookie without SameSite',
    'appCheck.app-cors-credentials': 'Any site may read its answers as the signed-in user',
    'appCheck.app-cors-reflects': 'Answers any site\'s cross-origin requests',
    'appCheck.app-version': 'Software version told',
    'appCheck.app-error-details': 'Error details shown',
    'appCheck.app-dir-listing': 'Directory listing',
    'appCheck.app-source-map': 'Source maps published',
    'appCheck.app-secret': 'Secret in an answer',
    'appCheck.app-personal-data': 'Personal data shown to anyone',
    'appCheck.app-password-over-http': 'Password form over plain HTTP',
    'appCheck.app-api-description': 'API description published',
    'appCheck.app-env-file': '.env file published',
    'appCheck.app-git': 'Git repository published',
    'appCheck.app-config-file': 'Configuration file published',
    'appCheck.app-backup': 'Backup or database dump published',
    'appCheck.app-credentials-file': 'Credentials file published',
    'appCheck.app-actuator': 'Spring Boot Actuator open',
    'appCheck.app-actuator-env': 'Actuator shows the environment and settings',
    'appCheck.app-heapdump': 'Memory dump can be downloaded',
    'appCheck.app-http-trace': 'Recent requests shown, with their headers',
    'appCheck.app-debug-page': 'Debug or status page open',
    'appCheck.app-error-log': 'Error log open',
    'appCheck.app-graphql-introspection': 'GraphQL schema open to anyone',
    'appCheck.app-metrics-open': 'Metrics open to anyone',
    'appCheck.app-admin-console': 'Admin console or database open',
    'appCheck.app-ds-store': '.DS_Store published',
    'appCheck.app-no-auth': 'Answers without signing in what needs it',
    'appCheck.app-jwt-none': 'Token not signed (alg none)',
    'appCheck.app-jwt-no-expiry': 'Token never expires',
    'appCheck.app-jwt-long': 'Token valid for more than a day',
    'appCheck.app-jwt-secret-claim': 'Secret inside the token',
    'appCheck.app-jwt-signature-unchecked': 'Token with a changed signature accepted',
    'appCheck.app-jwt-alg-none-accepted': 'Unsigned token accepted',
    'appCheck.app-jwt-expired-accepted': 'Expired token accepted',
    'appCheck.app-token-in-query': 'Token accepted in the address',
    'appCheck.app-reflected-input': 'Input shown back unencoded',
    'appCheck.app-sql-error': 'SQL error on a quote',
    'appCheck.app-open-redirect': 'Redirects to any site',
    'appHelp.app-no-https': 'What users send, passwords and session cookies included, crosses the network readable. Serve it over HTTPS (an Ingress with a tls section; cert-manager makes certificates).',
    'appHelp.app-http-not-redirected': 'Users who type the address without https stay on plain HTTP. Send them on to HTTPS with a 301 or 308 (most ingress controllers do it once tls is set).',
    'appHelp.app-no-hsts': 'Without Strict-Transport-Security a browser may be led to the plain-HTTP address first, where the session can be taken. Send Strict-Transport-Security: max-age=31536000.',
    'appHelp.app-hsts-short': 'A short max-age lets browsers forget to use HTTPS soon. Use at least 180 days, better a year.',
    'appHelp.app-cert-expired': 'Browsers refuse the app. Renew the certificate; with cert-manager, see why it did not renew.',
    'appHelp.app-cert-expiring': 'Renew it before it ends; with cert-manager, see why it has not renewed yet.',
    'appHelp.app-cert-untrusted': 'No known authority issued the certificate: browsers warn, and users learn to click warnings away. Use one from a known authority, or the company’s own, set up on its computers.',
    'appHelp.app-cert-name': 'The certificate is for other names than the app’s address: browsers warn. Add the address to the certificate.',
    'appHelp.app-old-tls': 'TLS 1.0 and 1.1 have known weaknesses and no current browser needs them. Allow TLS 1.2 and 1.3 only.',
    'appHelp.app-no-csp': 'A Content-Security-Policy tells browsers which scripts a page may run: it blunts cross-site scripting. Start with default-src \'self\' and loosen what the app needs.',
    'appHelp.app-csp-unsafe': '\'unsafe-inline\' lets injected scripts run, which is what the policy is for. Move scripts to files, or use nonces or hashes.',
    'appHelp.app-no-nosniff': 'Without nosniff a browser may run an answer as a script although it is sent as something else. Send X-Content-Type-Options: nosniff.',
    'appHelp.app-clickjacking': 'Another site can show the app in a hidden frame and have users click in it. Send Content-Security-Policy: frame-ancestors \'self\' (or X-Frame-Options: DENY).',
    'appHelp.app-cookie-httponly': 'Scripts, an injected one included, can read the session cookie and take the session. Set HttpOnly on it.',
    'appHelp.app-cookie-secure': 'Without Secure the browser sends the session cookie over plain HTTP too, where it can be read. Set Secure on it.',
    'appHelp.app-cookie-samesite': 'Without SameSite older browsers send the cookie with requests other sites make (cross-site request forgery). Set SameSite=Lax or Strict.',
    'appHelp.app-cors-credentials': 'The app lets any site read its answers with the user’s cookies: a page the user opens can read their data. Allow only the app’s own origins.',
    'appHelp.app-cors-reflects': 'The app allows any origin. Without cookies this matters less, but allow only the origins that need it.',
    'appHelp.app-version': 'The exact version tells attackers which known holes to try. Hide it (Server, X-Powered-By, X-AspNet-Version), and keep the software up to date.',
    'appHelp.app-error-details': 'Stack traces and error pages show code, paths, versions and sometimes settings. Show a plain error page in production; log the details.',
    'appHelp.app-dir-listing': 'A listing shows every file of the folder, ones not meant to be found too. Turn directory listing off.',
    'appHelp.app-source-map': 'Source maps give back the app’s original source code, comments included. Do not publish them in production, or keep them behind sign-in.',
    'appHelp.app-secret': 'A password, key or token is in an answer anyone or a user is sent. Take it out of the page or file, and change it, since it has been seen.',
    'appHelp.app-personal-data': 'Personal data (national IDs, card numbers, IBANs, emails, phone numbers) is shown without signing in. Put it behind sign-in, or show it masked.',
    'appHelp.app-password-over-http': 'A password form on a plain-HTTP page sends passwords readable. Serve the page and its form over HTTPS.',
    'appHelp.app-api-description': 'An OpenAPI or Swagger description lists every endpoint of the API. Fine for public APIs; otherwise keep it behind sign-in, or out of production.',
    'appHelp.app-env-file': 'A .env file holds the app’s settings, often its passwords and keys. Keep it out of the published folder, and change what was in it.',
    'appHelp.app-git': 'With .git anyone can download the source code and its whole history, secrets once committed included. Keep .git out of the published folder.',
    'appHelp.app-config-file': 'A configuration file (appsettings.json, web.config, application.yml …) is served: connection strings and keys may be in it. Keep it out of the published folder; change its secrets.',
    'appHelp.app-backup': 'A backup or database dump is served: anyone can download the data. Remove it from the published folder.',
    'appHelp.app-credentials-file': 'A credentials file (a private key, .aws/credentials, .docker/config.json, .npmrc, .htpasswd …) is served. Remove it, and replace the credentials: they must count as stolen.',
    'appHelp.app-actuator': 'Spring Boot Actuator endpoints are open to anyone. Expose only health (management.endpoints.web.exposure.include=health), or put them behind sign-in on another port.',
    'appHelp.app-actuator-env': 'The Actuator shows the app’s environment and settings, with what Spring does not mask. Do not expose env and configprops.',
    'appHelp.app-heapdump': 'A memory dump holds everything the app had in memory: passwords, tokens, users’ data. Do not expose heapdump. The scan did not download it.',
    'appHelp.app-http-trace': 'The last requests are shown with their headers: their cookies and tokens let anyone take users’ sessions. Do not expose httpexchanges or httptrace.',
    'appHelp.app-debug-page': 'A debug or status page shows the app’s insides, and some (Werkzeug, H2) run code. Turn it off in production, or put it behind sign-in.',
    'appHelp.app-error-log': 'The error log is open: errors carry paths, queries and sometimes data. Put it behind sign-in.',
    'appHelp.app-graphql-introspection': 'Anyone can ask for the whole GraphQL schema. Turn introspection off in production unless the API is public.',
    'appHelp.app-metrics-open': 'The app’s metrics are reachable from outside the cluster: they tell what runs and how busy it is. Serve them only inside the cluster.',
    'appHelp.app-admin-console': 'An admin console or database answers anyone. Put it behind sign-in, or do not expose it.',
    'appHelp.app-ds-store': 'A macOS .DS_Store file names the files of the folder. Remove it.',
    'appHelp.app-no-auth': 'An address answers anyone with what a signed-in user got, while others ask anyone to sign in. If it is meant to be private, check the user on it too.',
    'appHelp.app-jwt-none': 'The token is not signed: anyone can make one. Sign tokens, and refuse alg none.',
    'appHelp.app-jwt-no-expiry': 'A token without exp works for ever once stolen. Give tokens a short life and refresh them.',
    'appHelp.app-jwt-long': 'A long-lived token stays useful to a thief for long. Keep access tokens to minutes or hours; refresh them.',
    'appHelp.app-jwt-secret-claim': 'A JWT’s payload is only encoded: whoever has the token reads it. Do not put secrets in it.',
    'appHelp.app-jwt-signature-unchecked': 'The app took a token whose signature was changed: it does not check signatures, and anyone can be anyone. Check the signature, with a fixed algorithm, on every request.',
    'appHelp.app-jwt-alg-none-accepted': 'The app took a token without a signature (alg none): anyone can make tokens. Accept only the algorithm you sign with.',
    'appHelp.app-jwt-expired-accepted': 'The app took a user’s token long after it expired (exp): a token once stolen stays good. Check exp on every request, with a minute’s leeway at most.',
    'appHelp.app-token-in-query': 'The app takes the token in the address too, which logs, proxies and browsers’ histories keep. Take it only in a header. The scan sent it there once: it may be in the app’s logs now.',
    'appHelp.app-reflected-input': 'A value sent in the address came back in the page as markup: a crafted link could run scripts as the user (cross-site scripting). Encode what is shown back; add a Content-Security-Policy.',
    'appHelp.app-sql-error': 'A quote added to a value made the database fail: the value may go into SQL unescaped (SQL injection). Use parameterized queries.',
    'appHelp.app-open-redirect': 'The app sends users to any address given to it: links that seem to be the app’s can lead to a phishing page. Redirect only to the app’s own paths, or to a list.',
    'appDetail.a token whose signature was changed was answered as the right one: anyone can make tokens': 'a token whose signature was changed was answered as the right one: anyone can make tokens',
    'appDetail.a token without a signature (alg none) was answered as the right one: anyone can make tokens': 'a token without a signature (alg none) was answered as the right one: anyone can make tokens',
    'appDetail.the token is taken from ?access_token= too: logs and browsers\' histories keep addresses': 'the token is taken from ?access_token= too: logs and browsers\' histories keep addresses',
    'appDetail.it sends to any address given: links that seem to be the app\'s lead elsewhere': 'it sends to any address given: links that seem to be the app\'s lead elsewhere',
    'appDetail.a made-up tag sent in it came back as a tag: a link could run scripts in the app\'s pages': 'a made-up tag sent in it came back as a tag: a link could run scripts in the app\'s pages',
    'appDetail.a quote added to it made the database fail: what is sent may be run as SQL': 'a quote added to it made the database fail: what is sent may be run as SQL',
    'appDetail.it has no exp: one stolen works for ever': 'it has no exp: one stolen works for ever',
    'appDetail.the token\'s payload is only encoded: anyone who has the token reads it': 'the token\'s payload is only encoded: anyone who has the token reads it',
    'appDetail.script-src allows \'unsafe-inline\' without a nonce or a hash': 'script-src allows \'unsafe-inline\' without a nonce or a hash',
    'appDetail.Access-Control-Allow-Origin repeats any Origin, with Access-Control-Allow-Credentials: true': 'Access-Control-Allow-Origin repeats any Origin, with Access-Control-Allow-Credentials: true',
    'appDetail.Access-Control-Allow-Origin repeats any Origin': 'Access-Control-Allow-Origin repeats any Origin',
    'appDetail.the Actuator names heapdump; it was not downloaded': 'the Actuator names heapdump; it was not downloaded',
    'appDetail.anyone can download the code and its history': 'anyone can download the code and its history',
    'appDetail.it names the files of the folder': 'it names the files of the folder',
    'appDetail.password hashes, which can be guessed at': 'password hashes, which can be guessed at',
    'appDetail.Elasticsearch, open to anyone': 'Elasticsearch, open to anyone',
    'appDetail.Go expvar: the command line and memory': 'Go expvar: the command line and memory',
    'appDetail.Go pprof: profiles and goroutines': 'Go pprof: profiles and goroutines',
    'appDetail.H2 database console': 'H2 database console',
    'appDetail.Werkzeug debugger console: it runs code': 'Werkzeug debugger console: it runs code',
    'appDetail.Apache server information': 'Apache server information',
    'appDetail.Apache server status': 'Apache server status',
    'appDetail.nginx status': 'nginx status',
    'appNote.budget': 'the scan made the {0} requests it may: what was left was not looked at; allow more, or name the paths to look at',
    'appNote.limited': 'the app answered {0} requests with 429, too many requests, asked again too: what they asked for was not looked at; allow fewer requests a second',
    'appNote.timeout': 'the scan ran out of time after {0}: what was left was not looked at; allow more requests a second, or name fewer paths',
    'appNote.compared': 'only the first {0} of the addresses signed-in users were answered were asked for again as anyone',
    'appNote.refused': 'the app refused {0}’s token (401): it may be wrong or have expired',
    'appNote.anyone': 'the app answered {0} as it answers anyone: its token may be wrong, or nothing the scan found needs signing in',
    'appNote.expiredBefore': '{0}’s token had expired before the scan began, at {1}: give a new one, and scan right after',
    'appNote.expiredDuring': '{0}’s token expired during the scan, at {1}: what was asked as {0} after that was refused; give one that lasts longer, or scan right after giving it',
    'appNote.expiredAt': 'it expired at {0}, before the scan began',
    'appNote.crawl': 'the crawl stopped with {0} addresses not looked at, to keep requests for the checks after it: allow more requests, or name the paths to look at',
    'appNote.crawlPages': 'the crawl stopped at the {0} pages it looks at, with {1} addresses not looked at: name the paths to look at, and leave out those that need no look',
    'appNote.proxy': 'the certificate and the TLS versions were not checked: the app is reached through a proxy',
    'appNote.noAuth': 'anyone is answered {0} with the same {1} bytes as {2}, while other addresses ask anyone to sign in',
    'appNote.redirect': '{0} answers {1} over plain HTTP instead of sending on to HTTPS',
    'appNote.ended': 'it ended on {0}',
    'appNote.ends': 'it ends on {0}',
    'appNote.validDays': 'it is valid for {0} days',
    'appNote.accepts': 'it accepts {0}',
    'appNote.certFor': 'it is for {0}, not {1}',
    'appNote.authority': 'no known authority issued it ({0}); browsers warn, unless it is the company’s own, set up on its computers',
    'appNote.endpoints': 'endpoints: {0}',
    npHint: 'The connection was dropped on the way: a NetworkPolicy may keep the API server out.', npLook: 'Check NetworkPolicies',
    npTitle: 'Who may reach {0} on port {1}', npPod: 'Pod {0}', npNoPod: 'No running pod of this workload was found.',
    'np.none': 'No NetworkPolicy limits who reaches this pod. Look elsewhere: a firewall on the node, or whether the pod listens on port {0}.',
    'np.blocked': 'The NetworkPolicies below let only pods reach port {0}. The API server reads metrics from the nodes’ network, so they keep it out.',
    'np.maybe': 'Only address ranges may reach port {0}: unless they include the nodes and the API server, the connection is dropped.',
    'np.open': 'A NetworkPolicy lets every source reach port {0}; the cause is elsewhere, such as a firewall on the node.',
    'npAdmits.all': 'admits all', 'npAdmits.ranges': 'address ranges', 'npAdmits.pods': 'pods only', 'npAdmits.nothing': 'not this port',
    npNoRules: 'No rules: nothing may connect.',
    npSuggest: 'This policy would let every source reach port {0} of these pods. Policies add up: the others stay as they are.',
    chooseNamespace: 'Choose the namespace every view shows',
    pinned: 'Pinned', namespaces: 'Namespaces', namespace: 'Namespace', allNamespaces: 'All namespaces',
    filterNamespaces: 'Filter namespaces',
    pin: 'Pin to the top', unpin: 'Unpin', podsIn: 'Pods in {0}', eventsIn: 'Warning events in {0}',
    logsOf: 'Logs of {0}', unhealthyPods: '{0} unhealthy pods', noMatch: 'Nothing matches.',
    loading: 'Loading…', menu: 'Menu', navEdit: 'Arrange menu', navEditHint: 'Drag the entries, or move them with the arrows; views can go into and out of the groups.', navReset: 'Default order', moveUp: 'Move up', moveDown: 'Move down',
    search: 'Search', searchTitle: 'Jump to a namespace, view or object',
    language: 'Türkçe', themeTitle: 'Theme: {0} (next: {1})', 'theme.dark': 'dark', 'theme.light': 'light',
    'theme.auto': 'as the system', densityTitle: 'Rows: {0} (next: {1})', 'density.comfortable': 'comfortable',
    'density.compact': 'compact', logout: 'Sign out',
    'status.online': 'Online', 'status.offline': 'Offline', 'status.never-seen': 'Never connected',
    lastSeen: 'last seen {0} ago', clusterWide: 'Cluster-wide', problemsOnly: 'Problems only',
    filterRows: 'Filter  ( / )', refresh: 'Refresh', dataFrom: 'Data from {0}', scopeTo: 'Show only {0}',
    noClusters: 'No clusters are configured. Add one with KARTAL_AGENT_TOKENS.', noItems: 'Nothing here.',
    waitingAgent: 'Waiting for this cluster’s agent',
    waitingHelp: 'No data has arrived yet. Check that kartal-agent runs in the cluster and can reach this server.',
    offlineBanner: 'The agent has been silent for {0}; this is the last data it sent.',
    failed: 'Request failed', showing: 'Showing {0} of {1}.', showMore: 'Show more',
    ready: 'ready', notReady: 'Not ready', nUnhealthy: '{0} unhealthy', allHealthy: 'all healthy',
    nDegraded: '{0} degraded', allReady: 'all ready', warnings: 'Warnings', warningEvents: 'warning events',
    cpu: 'CPU', memory: 'Memory', cores: 'cores', usedOf: '{0} of {1}', noMetrics: 'metrics-server not available',
    used: 'Used', requested: 'Requested', clusterUsage: 'Cluster usage, last hour',
    attention: 'Needs attention', allGood: 'Everything looks healthy.', recentWarnings: 'Recent warnings',
    collectionErrors: 'Could not collect', nodeNotReady: 'Node {0} is not ready', nodePressure: 'Node {0} is short of resources', nodeDiskFull: 'Node {0}’s disk is filling up', diskUsed: 'disk {0}% full', replaced: 'replaced',
    replacedPods: 'Old pods left behind: {0}', replacedHint: 'Evicted or failed pods that their Deployment, StatefulSet or DaemonSet already replaced. Kubernetes keeps them until someone deletes them.',
    readyOf: '{0} of {1} ready',
    nRestarts: '{0} restarts', andMore: 'and {0} more', yes: 'yes', no: 'no', none: 'none',
    'col.name': 'Name', 'col.kind': 'Kind', 'col.namespace': 'Namespace', 'col.status': 'Status',
    'col.ready': 'Ready', 'col.restarts': 'Restarts', 'col.cpu': 'CPU', 'col.memory': 'Memory', 'col.disk': 'Disk',
    'col.node': 'Node', 'col.age': 'Age', 'col.updated': 'Up to date', 'col.images': 'Images',
    'col.type': 'Type', 'col.clusterIP': 'Cluster IP', 'col.ports': 'Ports', 'col.class': 'Class',
    'col.rules': 'Rules', 'col.tls': 'TLS', 'col.capacity': 'Capacity', 'col.storageClass': 'Storage class',
    'col.access': 'Access', 'col.volume': 'Volume', 'col.completions': 'Completions', 'col.failed': 'Failed',
    'col.started': 'Started', 'col.duration': 'Duration', 'col.schedule': 'Schedule',
    'col.suspended': 'Suspended', 'col.active': 'Active', 'col.lastSchedule': 'Last run',
    'col.lastSuccess': 'Last success', 'col.lastSeen': 'Last seen', 'col.object': 'Object',
    'col.reason': 'Reason', 'col.message': 'Message', 'col.count': 'Count', 'col.roles': 'Roles',
    'col.version': 'Version', 'col.ip': 'IP', 'col.pods': 'Pods', 'col.workloads': 'Workloads', 'col.warnings': 'Warnings',
    'col.chart': 'Chart', 'col.appVersion': 'App version', 'col.revision': 'Revision', 'col.deployed': 'Deployed',
    'col.description': 'Description', 'col.time': 'Time', 'col.user': 'User', 'col.action': 'Action',
    'col.cluster': 'Cluster', 'col.result': 'Result', 'col.severity': 'Severity', 'col.problem': 'Problem',
    'col.since': 'Since', 'col.detail': 'Detail', 'col.notified': 'Notified', 'col.channel': 'Channel',
    'col.title': 'Title', 'col.source': 'Source', 'col.firstSeen': 'First seen', 'col.changeCause': 'Change cause',
    'col.replicas': 'Replicas', 'col.key': 'Key', 'col.size': 'Size', 'col.port': 'Port', 'col.target': 'Target',
    'col.nodePort': 'Node port', 'col.protocol': 'Protocol', 'col.host': 'Host', 'col.path': 'Path',
    'col.backend': 'Backend', 'col.resource': 'Resource', 'col.allocatable': 'Allocatable', 'col.requests': 'Requests',
    'col.limits': 'Limits', 'col.usage': 'Usage', 'col.image': 'Image', 'col.state': 'State',
    'col.lastTermination': 'Last termination', 'col.effect': 'Effect', 'col.value': 'Value', 'col.resources': 'Resources',
    logs: 'Logs', scale: 'Scale', restart: 'Restart', restartTitle: 'Restart workload',
    restartConfirm: 'Roll out new pods for {0}?', scaleTitle: 'Scale workload', replicas: 'Replicas',
    badReplicas: 'Replicas must be a whole number, 0 or more.', cancel: 'Cancel', done: 'Done',
    container: 'Container', lastN: 'last {0} lines', follow: 'Follow', wrap: 'Wrap', download: 'Download',
    close: 'Close', noLogs: 'No log lines.', clusterScoped: 'cluster-scoped',
    discoveryErrors: 'Some API groups did not answer', allTypes: 'All types',
    paletteHint: 'Jump to a namespace, view or object…', paletteKeys: '↑ ↓ move · Enter open · Esc close',
    view: 'View', cluster: 'Cluster', action: 'Action', toggleTheme: 'Switch light / dark theme', toggleDensity: 'Switch between comfortable and compact rows',
    token: 'Access token', tokenHelp: 'Your token for this server (KARTAL_USERS or KARTAL_ADMIN_TOKEN). It stays in this browser.',
    remember: 'Remember on this device', signIn: 'Sign in', badToken: 'That token was not accepted.',
    userName: 'User name', password: 'Password', passwordHelp: 'The account you sign in to your computer with.',
    useToken: 'Sign in with an access token instead', usePassword: 'Sign in with your user name and password',
    sessionEnded: 'Your session has ended; please sign in again.',
    details: 'Details', copy: 'Copy', copied: 'Copied.', edit: 'Edit', preview: 'Preview changes', save: 'Save',
    editHint: 'Edit the YAML, preview what the API server would store, then save. A newer version of the object is never overwritten.',
    secretNoEdit: 'Secrets cannot be edited here: their values are never shown.', noChanges: 'No changes.',
    saved: 'Saved.', diffTooBig: 'Too many changes to show line by line.', unchanged: '{0} unchanged lines',
    previewFirst: 'Preview the changes first.', resize: 'Drag to resize', stale: 'Could not reload: {0}',
    gone: 'Deleted', goneHint: 'No longer in the cluster. What is shown is how it was last.', itsPods: 'Show the pods now',
    oldLines: 'The lines above are from before.',
    colResize: 'Drag to make the column wider or narrower; a double click gives it back its own width',
    discardTitle: 'Discard your changes?', discardConfirm: 'The YAML you edited has not been saved.', discard: 'Discard',
    'tab.summary': 'Summary', 'tab.yaml': 'YAML', 'tab.events': 'Events', 'tab.pods': 'Pods', 'tab.logs': 'Logs',
    'tab.history': 'History', 'tab.metrics': 'Metrics', 'tab.console': 'Console', 'tab.jobs': 'Jobs', 'tab.compare': 'Compare',
    cmpHint: 'The {0}s named {1} in the other namespaces and clusters you may see, side by side: images, environment, resources, probes, volumes and placement.',
    cmpNone: 'No other {0} is named {1} in the namespaces and clusters you may see.', cmpOnlyDiff: 'Only differences', cmpSame: 'All the same.',
    cmpSetting: 'Setting', cmpThis: 'this one', cmpFirst: 'The first {0} of {1}.', cmpUnread: 'not read: {0}',
    'f.created': 'Created', 'f.labels': 'Labels', 'f.annotations': 'Annotations', 'f.owner': 'Controlled by',
    'f.node': 'Node', 'f.podIP': 'Pod IP', 'f.qos': 'QoS class', 'f.serviceAccount': 'Service account',
    'f.restartPolicy': 'Restart policy', 'f.priority': 'Priority class', 'f.started': 'Started',
    'f.replicas': 'Replicas', 'f.strategy': 'Update strategy', 'f.selector': 'Selector', 'f.revision': 'Revision',
    'f.conditions': 'Conditions', 'f.containers': 'Containers', 'f.initContainers': 'Init containers',
    'f.type': 'Type', 'f.clusterIP': 'Cluster IP', 'f.externalIPs': 'External IPs', 'f.ports': 'Ports',
    'f.sessionAffinity': 'Session affinity', 'f.class': 'Class', 'f.tls': 'TLS hosts', 'f.rules': 'Rules',
    'f.data': 'Data', 'f.keys': 'Keys', 'f.schedule': 'Schedule', 'f.timeZone': 'Time zone', 'f.suspend': 'Suspended',
    'f.concurrency': 'Concurrency', 'f.lastSchedule': 'Last run', 'f.lastSuccess': 'Last success',
    'f.completions': 'Completions', 'f.parallelism': 'Parallelism', 'f.backoffLimit': 'Retries',
    'f.succeeded': 'Succeeded', 'f.failed': 'Failed', 'f.active': 'Active', 'f.completed': 'Completed',
    'f.duration': 'Duration', 'f.capacity': 'Resources', 'f.taints': 'Taints', 'f.addresses': 'Addresses',
    'f.os': 'OS image', 'f.kernel': 'Kernel', 'f.runtime': 'Container runtime', 'f.kubelet': 'Kubelet',
    'f.unschedulable': 'Unschedulable', 'f.phase': 'Phase', 'f.storage': 'Storage', 'f.requestedStorage': 'Requested',
    'f.accessModes': 'Access modes', 'f.volume': 'Volume', 'f.volumeMode': 'Volume mode', 'f.status': 'Status',
    'f.seeYaml': 'This kind has no summary of its own; the YAML tab shows everything.', 'f.showAll': 'show all',
    hidden: 'hidden', running: 'running', waiting: 'waiting', terminated: 'terminated',
    previous: 'Previous container', allContainers: 'All containers', timestamps: 'Timestamps',
    onlyMatches: 'Only matching lines', searchLogs: 'Search the logs', noMatches: 'no match',
    restartedHint: 'This container restarted {0} times; the previous instance’s logs usually show why.',
    showPrevious: 'Show the previous logs',
    consoleHint: 'Each command runs on its own, without a terminal, so vi or top do not work. The working directory is kept.',
    run: 'Run', clear: 'Clear', exitCode: 'exit code {0}', truncated: 'output cut short',
    noShell: 'This image has no sh, so commands cannot run in it.',
    revision: 'Revision', current: 'current', rollbackTo: 'Roll back', rollbackTitle: 'Roll back',
    rollbackConfirm: 'Roll {0} back to revision {1}? A new rollout starts.',
    last1h: '1 hour', last6h: '6 hours',
    noHistory: 'No history yet: a point is added every minute while metrics-server reports.',
    request: 'request', limit: 'limit', allocatable: 'allocatable',
    deletePod: 'Delete', deleteTitle: 'Delete pod', deleteConfirm: 'Delete pod {0}? Its controller starts a replacement.',
    cordon: 'Cordon', uncordon: 'Uncordon', cordonTitle: 'Cordon node',
    cordonConfirm: 'Stop scheduling new pods on {0}? Running pods stay.', uncordonConfirm: 'Allow new pods on {0} again?',
    runNow: 'Run now', runNowTitle: 'Run CronJob', runNowConfirm: 'Start a Job from {0} now?',
    suspend: 'Suspend', resume: 'Resume', suspendConfirm: 'Stop scheduling {0}?', resumeConfirm: 'Resume scheduling {0}?',
    'capMissing.write': 'This cluster’s agent does not allow changes (KARTAL_ALLOW_WRITE=false).',
    'capMissing.exec': 'This cluster’s agent does not run commands (KARTAL_ALLOW_EXEC=false).',
    'capMissing.edit': 'This cluster’s agent does not edit objects (KARTAL_ALLOW_EDIT=false).',
    'role.viewer': 'viewer', 'role.operator': 'operator', 'role.admin': 'admin',
    alertsActive: 'Active problems', alertsRecent: 'Recent', alertsChannels: 'Notification channels',
    noChannels: 'No channel is set up yet. Admins can set up e-mail here; Teams and webhooks are set on the server (KARTAL_ALERT_TEAMS_URL, KARTAL_ALERT_WEBHOOK_URL).',
    alertsOff: 'Alerts are off on this server.', testNotify: 'Send a test', testSent: 'Test sent: {0}',
    mailSettings: 'E-mail settings', mailEnabled: 'Send alerts by e-mail', mailServer: 'SMTP server',
    mailServerHelp: 'host:port. Port 587 uses STARTTLS, 465 uses TLS from the start.', mailFrom: 'Sender', mailTo: 'Recipients',
    mailToHelp: 'Separate addresses with commas.', mailUser: 'User name (if the server needs one)', mailPassword: 'Password',
    mailPasswordKeep: 'A password is saved; leave this empty to keep it.', mailPasswordClear: 'Remove the saved password',
    mailFixed: 'These settings come from the server’s environment (KARTAL_SMTP_*) and can only be changed there.',
    mailWhere: 'Kept in {0}.', mailNotKept: 'This server keeps these settings only until it restarts. To keep them, set KARTAL_SETTINGS_SECRET or KARTAL_SETTINGS_FILE.',
    mailLoadError: 'The saved settings could not be read: {0}', mailSaved: 'E-mail settings saved.', sending: 'Sending…',
    sendTest: 'Send a test e-mail',
    notified: 'notified', waitingNotify: 'waiting', noAlerts: 'No active problems.',
    alertsAfter: 'A problem is notified once it has lasted {0}; problems that start or end together go out as one message.',
    deliveries: 'Last deliveries', resolvedAt: 'resolved', startedAt: 'started',
    'alert.AgentOffline': 'Agent offline', 'alert.NodeNotReady': 'Node not ready', 'alert.NodePressure': 'Node under pressure', 'alert.NodeDiskFilling': 'Node disk filling up', 'alert.PodFailing': 'Pod failing',
    'alert.WorkloadDegraded': 'Workload degraded', 'alert.JobFailed': 'Job failed', 'alert.VolumeClaimUnbound': 'Volume claim unbound',
    'alert.VolumeFilling': 'Volume filling up', 'alert.CertificateExpiring': 'Certificate expiring', 'alert.URLDown': 'Address not answering',
    'alert.MetricLimit': 'Metric past its limit', 'alert.RolloutStuck': 'Rollout stuck',
    silences: 'Silences', silence: 'Silence', silNew: 'Maintenance window', silTitle: 'Silence alerts', silencedBadge: 'silenced',
    silHelp: 'The alerts it covers still show here, but nobody is told of them until it ends; those still there then are notified. An empty field covers anything; a namespace or an object ending in * covers the names it starts.',
    silCluster: 'Cluster', silAllClusters: 'every cluster, and the URL checks', silNamespace: 'Namespace', silAnyNs: 'any namespace',
    silKind: 'Problem', silAnyKind: 'any problem', silObject: 'Object', silStarts: 'Starts', silStartsHelp: 'Empty: now.', silEnds: 'Ends',
    silComment: 'Why', silCommentHint: 'such as the deploy or the ticket', silEndBefore: 'It must end after it starts.',
    silSaved: 'Silenced until {0}.', silEnd: 'End', silEndTitle: 'End the silence', silEndConfirm: 'The alerts it covers are notified again, from the next check.',
    silEnded: 'Silence ended.', silOn: 'on', silAhead: 'ahead', silNone: 'No silence is on or ahead.', silCovers: 'Covers', silWhen: 'When', silBy: 'By',
    'alert.LogLimit': 'Log lines past their limit', 'alert.SLOBurn': 'Error budget burning',
    'alert.AgentVersion': 'Agent version differs',
    'alert.RegistryUnreachable': 'Image registry unreachable', 'alert.RegistryMetadata': 'Image registry cannot save its metadata',
    'alert.RegistryJobFailed': 'Image registry job failed', 'alert.RegistryDamaged': 'Image registry blobs damaged',
    'alert.RegistryQuota': 'Image registry project near its quota',
    'alert.RegistryVulnerableRunning': 'Vulnerable image running', 'alert.RegistryStoreFull': 'Image registry blob store filling up',
    'alert.RegistryStoreProblem': 'Image registry blob store not answering', 'alert.SecurityFinding': 'Security finding', 'alert.AppFinding': 'App scan finding',
    'alert.BackupFailed': 'Database backup failed', 'alert.BackupLate': 'No recent database backup', 'alert.RestoreFailed': 'Database backup does not restore',
    'alert.ReplicaBehind': 'Database replica behind', 'alert.ReplicaMissing': 'Database replica missing', 'alert.DatabaseUnwatched': 'Database cannot be watched',
    updates: 'Updates & security',
    updHint: 'What runs, and what is newer. Your browser asks GitHub and OSV.dev, the open source vulnerability database, itself: the server may have no way out to the internet. Only the repositories’ names (Kartal Gözü’s and Kubernetes’) and the version numbers are sent.',
    updOff: 'Looking up what is newer is turned off on this server (KARTAL_VERSION_LOOKUPS=false): the versions are only compared with each other.',
    updAgain: 'Look again', updLooking: 'Looking up…', updChecked: 'checked {0} ago', updFailed: 'Could not look it up: {0}',
    updServer: 'This server', updFrom: 'built from {0}', updLicenses: 'Licenses', updCurrent: 'up to date', updBehind: '{0} newer changes', updOneBehind: '1 newer change',
    updMore: 'and {0} more', updAll: 'All changes on GitHub', updDirty: 'built with changes that were not committed',
    'upd.noVersion': 'This server was built without a version, so it cannot be compared: build it with VERSION set, as make image does.',
    'upd.notRecent': '{0} is not one of the newest {1} commits of the repository: an older build, or one of changes that are not there.',
    'upd.notInRepo': 'The repository has no tag or commit named {0}.',
    'upd.notComparable': '{0} names no commit or release, so it cannot be compared with the repository.',
    updAgents: 'Agents', updAgentSame: 'same as the server', updAgentDiffers: 'not the server’s {0}', updAgentNone: 'not reported yet',
    updAgentHint: 'An agent of another version than the server may not report all the server asks of it. A difference that lasts 30 minutes is an alert.',
    updKube: 'Kubernetes', updWhereAPI: 'API server', updOneNode: '1 node', updNodes: '{0} nodes', updNoVulns: 'no known vulnerabilities',
    updRelNewest: 'The newest Kubernetes is {0}, out {1} ago', updRelEnded: 'Kubernetes {0} gets no more patches',
    updRelEndedHint: 'What is found in it from now on is not fixed for it. Those still patched are {0} and newer: upgrade to them a minor version at a time.',
    updRelLast: 'Its last patch, {0}, is newer than this one.', updRelEndedPill: 'out of support', updRelBehind: '{0} is out, a newer patch of {1}', updRelBehindPill: 'newer patch',
    updRelCurrent: 'The newest patch of Kubernetes {0}', updRelCurrentPill: 'newest patch', updRelUnknown: 'Kubernetes {0} is not among the releases looked up',
    updVulns: '{0} known, {1} fixed in a newer version', updNotYet: 'not looked up yet', updNoFix: 'no fix yet', updFixedIn: 'fixed in {0}',
    updNoKube: 'No cluster has reported its version yet.',
    updDistro: 'Packaged Kubernetes (EKS, GKE, AKS, k3s, RKE2, OpenShift…) may carry fixes in versions of its own; its bulletins have the last word. Versions are matched by the upstream release they stand for.',
    'sev.CRITICAL': 'critical', 'sev.HIGH': 'high', 'sev.MODERATE': 'moderate', 'sev.MEDIUM': 'medium', 'sev.LOW': 'low', 'sev.unknown': 'severity unknown',
    viaMCP: 'Made through MCP, by an AI assistant or agent',
    alertsAfterBoth: 'A critical problem is notified once it has lasted {0}, any other after {1}; problems that start or end together go out as one message.',
    logRules: 'Log rules', lrAdd: 'Log rule', lrNew: 'New log rule', lrEdit: 'Edit log rule', lrNone: 'No log rule yet.',
    lrHint: 'Every minute each rule counts the log lines of an Elasticsearch data source that match its query, over the last while; more than it allows is an alert. It finds what goes wrong while the pods keep running.',
    lrNoSource: 'Connect an Elasticsearch data source first, in Explore.',
    lrName: 'Name', lrSource: 'Data source', lrIndex: 'Index', lrIndexHint: 'the data source’s', lrQuery: 'Query',
    lrQueryHelp: 'Lucene syntax, as in Explore: log.level:ERROR AND kubernetes.namespace:shop',
    lrWindow: 'Count over the last', lrAbove: 'Alert above', lrAboveHelp: 'lines; 0 alerts on any line.', lrSeverity: 'Severity',
    lrLast: 'Last count', lrLimit: 'Limit', lrIn: 'more than {0} in {1}', lrState: 'State',
    lrFiring: 'past its limit', lrOk: 'within its limit', lrWaiting: 'not counted yet', lrFailed: 'not counted',
    lrTry: 'Count now', lrTried: '{0} lines in the last {1}.', lrSaved: 'Log rule saved.',
    lrRemoveTitle: 'Remove log rule', lrRemoveConfirm: 'Remove the log rule {0}, with its alert?', lrRemoved: 'Log rule removed.',
    slos: 'SLOs and error budgets', sloAdd: 'SLO', sloNew: 'New SLO', sloEdit: 'Edit SLO', sloNone: 'No SLO yet.',
    sloHint: 'An SLO promises that so many of a service’s requests go well over some days; the rest is its error budget. It is measured every minute, and a budget that burns too fast is an alert.',
    sloBoard: 'SLO dashboard', sloName: 'Name', sloService: 'Service', sloTarget: 'Target (%)', sloWindow: 'Window', sloSource: 'Requests counted in',
    sloStore: 'Traefik (own metrics)', sloProm: 'Traefik ({0})', sloAPM: 'Elastic APM ({0})', sloMinIO: 'MinIO (own metrics)',
    sloServiceMinIO: 'The MinIO’s namespace and workload, such as storage/minio, or production/storage/minio for that of one cluster only. Its metrics must be collected: open it, and Collect always at the path /minio/v2/metrics/cluster. A 5xx is a failed request; those of the apps in its cluster are counted too.',
    sloServiceTraefik: 'As Traefik’s metrics name it. A * is anything between two dashes, such as the hash that changes with the route’s rule. A 5xx is a failed request.',
    sloServiceAPM: 'As APM names it (service.name). Transactions with the outcome failure are the failed ones; those of unknown outcome are left out.',
    sloAllows: 'Of 10,000 requests, {0} may fail.', sloNoCritical: 'With so low a target the burn rate never gets past 14.4: only warnings, no critical alert.',
    sloNoAlert: 'With so low a target the burn rate never gets past 6: it cannot alert.',
    sloLeft: 'Error budget left', sloBurn: 'Burn rate', sloOver: '{0} over {1}', sloOf: '{0} of {1} requests failed',
    sloNoData: 'no data', sloNoDataHelp: 'No request in the window: nothing can be told, not even that it works.',
    sloShort: 'There is data for the last {0} only, less than the window of {1}.', sloFailed: 'not measured', sloWaiting: 'not measured yet',
    sloOk: 'within its budget', sloSpent: 'budget used up', sloBurning: 'burning too fast', sloDays: '{0} days', sloDay: '1 day',
    sloTry: 'Measure now', sloTried: 'SLI {0}, {1} of the error budget left.', sloSaved: 'SLO saved.',
    sloRemoveTitle: 'Remove SLO', sloRemoveConfirm: 'Remove the SLO {0}, with its alert?', sloRemoved: 'SLO removed.',
    sloNoSource: 'This server keeps no metrics itself: connect a Prometheus or an Elasticsearch data source first, in Explore.',
    appmetrics: 'Metrics', 'tab.scrape': 'App metrics', 'capMissing.scrape': 'This cluster’s agent does not read the metrics of pods (KARTAL_POD_METRICS=false).',
    scrapeHint: 'Applications often expose metrics of their own, such as requests, errors or queue lengths, at an address like :9100/metrics. Choose the port and read them.',
    readMetrics: 'Read', port: 'Port', path: 'Path', metricsFilter: 'Filter metrics', nSeries: '{0} series', moreSeries: '… and {0} more series',
    truncatedMetrics: 'The pod exposes more than is shown here.', noMetricsHere: 'The pod exposed no metrics.', moreMetrics: 'Show {0} more metrics',
    watch: 'Watch', watchTitle: 'Watch a metric', editWatch: 'Change the watch', watchTarget: 'Pods', allPodsOf: 'Every pod of {0}',
    onlyThisPod: 'Only this pod ({0})', watchSeries: 'Series', allSeries: '{0}: all series', watchMetric: 'Metric', watchLabels: 'Labels',
    watchLabelsHelp: 'Only the series with these labels, such as code=500. Empty: all of them.', watchRate: 'How fast it grows, per second (for counters)',
    watchAggregate: 'Joined over the pods as', 'agg.sum': 'sum', 'agg.avg': 'average', 'agg.max': 'maximum', 'agg.min': 'minimum',
    watchAbove: 'Alert above', watchBelow: 'Alert below', watchLimitHelp: 'Optional: an alert is raised while the value is past it.',
    watchSaved: 'Watch saved; its chart is under Metrics.', watchRemoved: 'Watch removed.', removeWatch: 'Remove',
    removeWatchTitle: 'Remove watch', removeWatchConfirm: 'Stop watching {0}? Its history is lost.', badLabels: 'Write labels as name=value, separated by commas.',
    watchesHint: 'The server reads these metrics from the pods every 30 seconds and keeps a day of them in memory. To add one, open a pod or a workload and choose its App metrics tab.',
    noWatches: 'Nothing is watched yet. Start with “Find what exposes metrics” above, or open a workload and choose its App metrics tab; what you Watch shows here.', noRunningPod: 'None of its pods is running, so there is nothing to read.', noPointsYet: 'Waiting for the first readings.',
    last24h: '24 hours', perSecond: 'per second', limitAbove: 'Limit', limitBelow: 'Lower limit', podsRead: '{0} pods',
    findSources: 'Find what exposes metrics', findingSources: 'Asking one pod of each workload for its metrics…', sourcesTitle: 'Exposing metrics: {0}',
    sourcesHint: 'One running pod of each workload was asked at its likely ports, leaving out those of databases and other servers that do not speak HTTP. Open one to see its metrics, and Watch any of them to chart it here.',
    noSources: 'None of the {0} workloads asked answered with metrics.', sourcesUnfinished: 'Time ran out before every workload was asked; choose a namespace to look closer.',
    openMetrics: 'Show metrics', 'col.address': 'Address', 'col.metrics': 'Metrics', 'col.workload': 'Workload',
    certificates: 'Certificates', uptime: 'URL checks', fromServer: 'Checked from the Kartal Gözü server',
    'col.subject': 'Subject', 'col.issuer': 'Issuer', 'col.expires': 'Expires', 'col.used': 'Used', 'col.check': 'Check',
    'col.last24h': 'Last 24 hours', 'col.uptime': 'Uptime', 'col.response': 'Response', 'col.certificate': 'Certificate',
    expiresIn: 'in {0}', expiredAgo: 'expired {0} ago', inodesUsed: 'inodes: {0}% used', diskRoot: 'root', diskImages: 'images',
    diskHint: 'Not known. The agent asks the kubelets when KARTAL_VOLUME_STATS is on (rbac-volumes.yaml).',
    volumeUseHint: 'Not known. The agent asks the kubelets when KARTAL_VOLUME_STATS is on (rbac-volumes.yaml), for volumes that a running pod mounts.',
    certificatesHint: 'From the tls.crt of kubernetes.io/tls Secrets, when KARTAL_TLS_SECRETS is on for the agent (rbac-certificates.yaml); keys are never read. Marked when they expire within {0} days.',
    checksHint: 'The server requests each address on its own and keeps 24 hours of results in memory. A failing check, or a certificate that expires soon, raises an alert.',
    noChecks: 'No URL checks yet.', addCheck: 'Add a check', removeCheck: 'Remove', removeCheckTitle: 'Remove the check',
    removeCheckConfirm: 'Remove the check {0}? Its results go with it.', checkSaved: 'Check saved.', checkRemoved: 'Check removed.',
    'check.up': 'Up', 'check.down': 'Down', 'check.waiting': 'Waiting', upFor: 'for {0}', checkName: 'Name',
    checkURL: 'Address', checkURLHelp: 'http or https; without either, https is used. The server itself asks the address, so it must be reachable from there.',
    checkInterval: 'Every', checkTimeout: 'Timeout (seconds)', checkStatus: 'Expected status', checkStatusHelp: 'Empty: any status below 400.',
    checkContains: 'The answer must contain', checkInsecure: 'Do not verify the certificate (its expiry is still watched)',
    tryCheck: 'Try now', trying: 'Asking…', tryOK: '✓ answered {0} in {1} ms', certUntil: 'certificate until {0}',
    hourFailed: '{0}: {1} of {2} failed', hourNone: '{0}: no results', newCheck: 'New URL check', editCheck: 'URL check',
    critical: 'critical', warning: 'warning',
    auditEmpty: 'Nothing has been changed through Kartal Gözü yet.',
    auditHint: 'The last 1000 changes, kept in memory; the server log keeps all of them.', ok: 'ok',
    storeTitle: 'Metric store', storeDays: '{0} days', storeSeries: '{0} series today', storeEvery: 'every {0}',
    keptForever: 'kept until deleted', keptDays: 'kept {0} days', storeSettings: 'Settings', storeDelete: 'Delete a range',
    storeHint: 'Every metric of these workloads is read on a schedule and kept on the server’s disk. To add one, open a workload’s App metrics tab and choose Collect always, or use the sources found above.',
    noTargets: 'Nothing is collected yet.', collectAlways: 'Collect always', collectTitle: 'Collect every metric',
    collectHelp: 'Every metric the target’s running pods expose at this address is stored each round, labelled with cluster, namespace, pod and workload, until it is deleted.',
    collectInclude: 'Only metrics matching', collectExclude: 'Leave out metrics matching',
    collectPatternHelp: 'A regular expression for the metric’s name, such as http_.*|process_.*; empty keeps them all.',
    collectSaved: 'Collecting; the first reading comes within seconds.', collectRemove: 'Stop', collectRemoveTitle: 'Stop collecting',
    collectRemoveConfirm: 'Stop collecting {0}? What was stored stays until it is deleted.', collectRemoved: 'No longer collected.',
    notReadYet: 'Not read yet', podsFailed: '{0} failed', 'col.samples': 'Samples', 'col.lastRead': 'Last read',
    storeSettingsTitle: 'Metric store settings', storeDir: 'Kept in {0} on the server.', storeInterval: 'Read every',
    storeRetention: 'Keep (days)', storeRetentionHelp: '0 keeps everything until you delete it.', storeSaved: 'Saved.',
    storeDeleteTitle: 'Delete stored metrics', storeFrom: 'From', storeTo: 'To', storeOlder: 'Older than {0} days', storeAll: 'Everything',
    storeDeleteHelp: 'Every sample between these two moments is deleted, of every cluster. Whole days go at once; the days at the ends are rewritten.',
    storeDeleteConfirm: 'Delete every stored sample from {0} to {1}? This cannot be undone.', storeDeleted: 'Deleted; {0} freed.',
    storeThisDay: 'This day', storeBadRange: 'Choose a start before the end.',
    explore: 'Explore', exStoreOff: 'There is nothing to query yet: the metric store is off on this server (KARTAL_DATA_DIR), and no data source is set up.',
    exHelp: 'Shift+Enter runs the queries. Drag across the chart to zoom in. Click a series in the legend to show only it, Ctrl+click to hide it. $__rate_interval is a window that always holds a few samples.',
    'unitShort.m': 'm', 'unitShort.h': 'h', 'unitShort.d': 'd', exApply: 'Apply', exStep: 'Step', exAuto: 'auto',
    'span.s': '{0}s', 'span.m': '{0}m', 'span.h': '{0}h', 'span.d': '{0}d', 'span.y': '{0}y',
    exRefresh: 'Run again every', exOff: 'off', exCustom: 'Custom', exZoomOut: 'Zoom out', exBack: 'Back',
    exBrowse: 'Browse metrics', exRunning: 'Running…', exRun: 'Run', exAddQuery: 'Add query', exQuery: 'Query',
    exPlaceholder: 'A query, such as sum by (pod) (rate(http_requests_total[$__rate_interval]))', exLegend: 'Legend, such as {{pod}}',
    exBuilder: 'Builder', exShow: 'Show', exHide: 'Hide', exRemove: 'Remove', exLabel: 'label', exFunction: 'function',
    exNone: 'none', exPercentile: '{0}th percentile', exMetric: 'Metric', exFn: 'Function', exAgg: 'Aggregate', exAny: 'any',
    exBy: 'Group by', exSearch: 'Search metrics', 'col.series': 'Series', exNoMetrics: 'Nothing is stored in this time range yet.',
    exBrowseTitle: 'Stored metrics', exBrowseHint: 'Choose one to chart it: a counter as its rate, a histogram as its 95th percentile.',
    exSeries: '{0} series', exGraph: 'Graph', exTable: 'Table', exRangeInfo: '{0} – {1} · step {2}', exMode: 'Draw',
    exLines: 'lines', exArea: 'areas', exStacked: 'stacked', exUnit: 'Unit', 'unit.auto': 'auto', 'unit.none': 'number',
    'unit.bytes': 'bytes', 'unit.bytesSec': 'bytes/s', 'unit.seconds': 'seconds', 'unit.ms': 'milliseconds',
    'unit.percentUnit': 'percent (0–1)', 'unit.percent': 'percent (0–100)', 'unit.perSec': 'per second', exCSV: 'CSV',
    exEmpty: 'Write a query above, use the builder, or browse the stored metrics.', exFailed: 'The queries failed; see the errors above.',
    exNoData: 'Nothing in this time range. The store holds the metrics of the workloads collected with Collect always (Metrics page).',
    exAllHidden: 'Every series is hidden; click one in the legend.', exMean: 'Mean', exMax: 'Max', exMin: 'Min', exLast: 'Last',
    exLegendHelp: 'Click: only this series. Ctrl+click: hide or show it.', exMore: '{0} more series are not listed',
    exTooMany: 'No more than {0} queries at a time.',
    exGrey: '{0} series past the first {1} are drawn in grey; their names are in the legend and under the pointer.',
    exStore: 'Kartal Gözü store', exSource: 'Source', exSourceGone: 'source not found', exLogs: 'Logs', exIndex: 'Index',
    exLucene: 'Query (Lucene)', exLogLines: 'Lines', exStat: 'Statistic', exField: 'Field', exTop: 'Top',
    'es.count': 'count', 'es.avg': 'average', 'es.sum': 'sum', 'es.min': 'minimum', 'es.max': 'maximum', 'es.cardinality': 'distinct values',
    exMoreThan: 'more than {0}', exLogsOf: 'Logs of {0} · {1}', exLogsCount: '{0} shown of {1}', exNoLogs: 'No document in this range.',
    dsButton: 'Data sources', dsTitle: 'Data sources',
    dsHint: 'Prometheus and Elasticsearch servers that Explore queries next to the store. The server asks them itself, or a cluster’s agent does, when only the cluster reaches them; that agent must list the address in KARTAL_DATASOURCE_URLS.',
    dsNone: 'No data source yet.', dsAdd: 'Add a source', dsNew: 'New data source', dsEdit: 'Edit data source', dsName: 'Name', dsType: 'Type',
    dsURL: 'Address', dsURLHelp: 'The base the API is under, such as http://prometheus-server.monitoring.svc:9090 or https://elastic.example.org:9200.',
    dsVia: 'Asked by', dsViaServer: 'the Kartal Gözü server', dsViaAgent: 'the agent of {0}', dsViaHelp: 'An agent reaches what only its cluster does.',
    dsCluster: 'Data of cluster', dsClusterNone: 'none', dsClusterHelp: 'The cluster the data is of. Like all metrics, the sources are queried by the admins of every cluster and namespace only.',
    dsNsLabel: 'Namespace label or field', dsNsHelp: 'What tells the namespaces apart: namespace in Prometheus, kubernetes.namespace in filebeat’s documents.',
    dsAuth: 'Authentication', 'dsAuth.none': 'none', 'dsAuth.basic': 'user name and password', 'dsAuth.bearer': 'bearer token', 'dsAuth.apikey': 'API key (Elasticsearch)',
    dsUser: 'User name', dsPassword: 'Password', dsToken: 'Token or key', dsKeep: 'saved; type to change it', dsInsecure: 'Do not verify its certificate',
    dsInterval: 'Scrape interval (seconds)', dsIntervalHelp: 'How often it reads its targets; $__rate_interval goes by it. 30 when empty.',
    dsIndex: 'Index pattern', dsTimeField: 'Time field', dsMessageField: 'Message field',
    dsTest: 'Try', dsTesting: 'Asking…', dsTestOK: 'It answers: {0}', dsSaved: 'Data source saved.', dsRemove: 'Remove',
    dsRemoveTitle: 'Remove data source', dsRemoveConfirm: '{0} will no longer be queried. Remove it?', dsRemoved: 'Data source removed.',
    users: 'Users', userAdd: 'Add user', userEdit: 'Change user', userRole: 'Role', userGrant: 'Access', userBy: 'Added by', userChanged: 'Changed',
    userGrantHelp: 'viewer, operator or admin; only in some places: operator@production/payments+staging/*',
    userPasswordHelp: 'At least 10 characters.', userPasswordKeep: 'Leave empty to keep the password.', userPasswordAgain: 'Password again',
    userPasswordsDiffer: 'The passwords differ.', userAdded: 'User added.', userSaved: 'User saved; their open sessions ended.',
    userRemoveTitle: 'Remove user', userRemoveConfirm: 'Remove {0}? Their open sessions end.', userRemoved: 'User removed.',
    usersHint: 'People who sign in with a user name and a password kept here. A change applies at once, and ends the person’s open sessions.',
    usersNone: 'No users yet. Add one, and the sign-in page asks for a user name and password.',
    usersFixed: 'Users the server was started with', usersFixedHint: 'From KARTAL_USERS and the admin token; they are changed where they are set.',
    usersDirectory: 'People in the directory (Active Directory or LDAP) sign in with their own account; their groups give them their roles.',
    'admin.users': 'Users',
    'admin.groups': 'Groups',
    'admin.access': 'Access',
    'admin.sessions': 'Sessions',
    'admin.audit': 'Audit',
    'admin.status': 'Status',
    'admin.enabled': 'active',
    'admin.disabled': 'disabled',
    'admin.noAccess': 'no access',
    'admin.ownGrants': 'Own grants',
    'admin.grants': 'Grants',
    'admin.everywhere': 'everywhere',
    'admin.enable': 'Enable',
    'admin.disable': 'Disable',
    'admin.enableConfirm': 'Let {0} sign in again?',
    'admin.disableConfirm': '{0} can no longer sign in, and their open sessions end. Disable?',
    'admin.notYourself': 'Not your own account; another admin can',
    'admin.enabledDone': '{0} can sign in again.',
    'admin.disabledDone': '{0} is disabled; their sessions ended.',
    'admin.fullName': 'Full name',
    'admin.email': 'E-mail',
    'admin.grantsHelp': 'A role in a cluster and a namespace. “Type a pattern…” takes a name ending in *, for every one it starts (team-*). Keep “All namespaces” for the whole cluster, nodes included.',
    'admin.allClusters': 'All clusters (*)',
    'admin.typePattern': 'Type a pattern… (team-*)',
    'admin.groupsHelp': 'The person also gets what these groups give.',
    'admin.noGroupsYet': 'No groups yet; add them in the Groups tab.',
    'admin.disabledHelp': 'Disabled: cannot sign in',
    'admin.saveEndsSessions': 'Saving ends the person’s open sessions, so the change applies at once.',
    'admin.addGrant': 'Add a grant',
    'admin.clusterGrants': 'Clusters and namespaces', 'admin.registryGrants': 'Image registry projects',
    'admin.registryGrantsHelp': 'A role in a project, or in all of them (*). It reaches no cluster.',
    'admin.noRegistryGrants': 'No role in a registry project of their own.',
    'admin.everywhereNote': 'A role in every cluster and namespace (* / *) is a role everywhere: in the registry’s projects too.',
    'admin.regRole.viewer': 'Viewer (pull)', 'admin.regRole.operator': 'Operator (push, tag, delete)',
    'admin.regRole.admin': 'Admin (settings and members)', 'admin.kind.robot': 'robot account',
    'admin.fromRobot': 'robot account', 'admin.fromRule': 'directory rule {0}',
    'admin.accessWhat': 'Where', 'admin.accessClusterOpt': 'A cluster or a namespace', 'admin.accessProjectOpt': 'An image registry project',
    'admin.accessProjectHint': 'Who may do what in a project of the image registry, and why: the project’s members.',
    'admin.addEverywhere': 'Everywhere',
    'admin.addRegistry': 'Registry project', 'admin.allProjects': 'All projects (*)', 'admin.registryScope': 'Registry',
    'admin.badProject': '“{0}” is not a registry project: letters, digits, . _ -, or * (alone or at the end).',
    'admin.noGrants': 'No grants: only what their groups give.',
    'admin.badScope': '“{0}” is not a cluster/namespace: letters, digits, . _ -, or * (alone or at the end).',
    'admin.directory': 'Directory (Active Directory / LDAP)',
    'admin.directoryGroup': 'Directory group',
    'admin.noRules': 'No rules in KARTAL_LDAP_GROUPS; only the directory groups mapped to groups here let people in.',
    'admin.directoryMapHint': 'These rules are set in KARTAL_LDAP_GROUPS. To give a directory group access from here, map it to a group in the Groups tab.',
    'admin.groupsHint': 'A group gives its grants to its members: users named in it, and the members of the directory groups mapped to it. A change ends their open sessions.',
    'admin.groupAdd': 'Add group',
    'admin.groupEdit': 'Change group',
    'admin.group': 'Group',
    'admin.description': 'Description',
    'admin.members': 'Members',
    'admin.otherMembers': 'Other members',
    'admin.directoryGroups': 'Directory groups',
    'admin.otherMembersHelp': 'People not listed above, by the name they sign in with (directory users, for example); separate with commas or lines.',
    'admin.directoryGroupsHelp': 'One per line: a CN (K8s-Operators) or a whole DN. Their members get this group’s grants when they sign in with the directory.',
    'admin.noUsersYet': 'No users yet.',
    'admin.groupsNone': 'No groups yet. A group gives the same grants to many people at once.',
    'admin.groupSaveEndsSessions': 'Saving ends the open sessions of everyone the group reaches, before and after the change.',
    'admin.groupAdded': 'Group added.',
    'admin.groupSaved': 'Group saved; its members’ sessions ended.',
    'admin.groupRemoveTitle': 'Remove group',
    'admin.groupRemoveConfirm': 'Remove {0}? Its members lose what it gives, and their sessions end.',
    'admin.groupRemoved': 'Group removed.',
    'admin.accessHint': 'Who may do what in a namespace of a cluster, and why. Leave the namespace empty for the cluster as a whole (nodes, cluster-wide objects).',
    'admin.accessNote': 'Directory users also get what their directory groups give; who is in which group, the directory knows.',
    'admin.wholeCluster': 'whole cluster',
    'admin.somewhere': 'somewhere in it',
    'admin.who': 'Who',
    'admin.kind': 'Kind',
    'admin.because': 'Because of',
    'admin.kind.user': 'user',
    'admin.kind.fixed': 'start user',
    'admin.kind.group': 'group',
    'admin.kind.rule': 'directory rule',
    'admin.kind.dirgroup': 'directory group',
    'admin.fromOwn': 'own',
    'admin.fromStart': 'KARTAL_USERS',
    'admin.fromGroup': 'group {0}',
    'admin.nobodyHere': 'Nobody may do anything here.',
    'admin.accessOf': 'Access of {0}',
    'admin.accessDirectoryNote': 'If they sign in with the directory, their directory groups may give more.',
    'admin.sessionsHint': 'People signed in with a password or the directory. Sessions live in the server’s memory and end when it restarts.',
    'admin.sessionsNone': 'Nobody is signed in with a session.',
    'admin.signedInWith': 'Signed in with',
    'admin.viaDirectory': 'directory',
    'admin.viaPassword': 'password',
    'admin.started': 'Started',
    'admin.expires': 'Expires',
    'admin.you': 'you',
    'admin.endSession': 'End session',
    'admin.endConfirm': 'Sign {0} out of this session?',
    'admin.endOwnConfirm': 'This is your own session: you will be signed out. End it?',
    'admin.sessionEnded': '{0} was signed out.',
    ownPassword: 'Change my password', currentPassword: 'Current password', newPassword: 'New password', ownPasswordSaved: 'Password changed.',
    spaceCluster: 'Clusters', spaceObserve: 'Metrics', spaceClusterTitle: 'Cluster management', spaceObserveTitle: 'Metrics',
    spaceClusterHelp: 'Workloads, nodes, logs, YAML, versions and changes, in every cluster.',
    spaceObserveHelp: 'Dashboards, Explore, the metrics your apps expose, alerts and URL checks.',
    chooseSpace: 'What would you like to open?',
    spaceRegistry: 'Images', spaceRegistryTitle: 'Image registry',
    spaceAdmin: 'Admin', spaceAdminTitle: 'Admin',
    spaceAdminHelp: 'Who may do what: users, groups and robot accounts, and who reaches a cluster, a namespace or a registry project.',
    groups: 'Groups', access: 'Access', sessions: 'Sessions', adminlog: 'Admin log', modules: 'Modules',
    'mod.registry': 'Image registry', 'mod.logs': 'Logs', 'mod.databases': 'Databases', 'mod.buckets': 'Buckets', 'mod.on': 'on', 'mod.isOff': 'off', 'mod.missing': 'not installed',
    'mod.turnOn': 'Switch on', 'mod.turnOff': 'Switch off', 'mod.open': 'Open', 'mod.nowOn': '{0} is on.', 'mod.nowOff': '{0} is off.', 'mod.offTitle': 'Switch off {0}?',
    'mod.about.registry': 'The images’ projects, scans, clean-up and replication, in a space of their own.',
    'mod.about.logs': 'Searching the stored lines of every pod and server, in a space of their own.',
    'mod.about.databases': 'PostgreSQL databases: how they are doing, scheduled backups to a bucket, and restores that prove the backups work.',
    'mod.install.registry': 'Install kartal-registry and set KARTAL_REGISTRY_URL on the server first.',
    'mod.install.logs': 'Install kartal-logs and set KARTAL_LOGS_URL on the server first.',
    'mod.about.buckets': 'S3 buckets: what is in them and how much room it takes, downloads, links that work for a while, and the rules that delete old files. The buckets of the backups are among them.',
    'mod.install.databases': 'This server was started without it.', 'mod.install.buckets': 'This server was started without it.',
    'mod.off.registry': 'Its pages, alerts and MCP tools go away. Pushing and pulling images and robot accounts go on working, as nodes and CI need them. To stop the registry itself, scale kartal-registry to 0.',
    'mod.off.logs': 'Its pages and log alerts go away. Lines go on being collected and stored. To stop that, scale kartal-logs to 0.',
    'mod.off.databases': 'Its pages and alerts go away, and scheduled backups STOP until it is switched on again. What was set up and the backups in the buckets stay.',
    'mod.off.buckets': 'Its pages go away. The buckets and their rules stay as they are, backups go on, and links that were made work until their time is up.',
    'mod.agents': 'Set up in the agents of {0} of {1} clusters: {2}',
    'mod.hint': 'A module that is off is off for everyone. Every switch is written to the admin log.',
    spaceData: 'Data', spaceDataTitle: 'Data', spaceDataHelp: 'PostgreSQL databases and their backups, and the S3 buckets that the files are in.',
    databases: 'Databases', database: 'Database', buckets: 'Buckets', bucket: 'Bucket',
    'dbx.off': 'The databases module is off, or you are not an admin of a whole cluster. An admin of everything switches it on under Admin → Modules.',
    'dbx.cardRestore': 'Tried restores', 'dbx.hint': 'What each database says of itself comes live from its cluster’s agent. Backups run in the cluster and go straight to your bucket.',
    'dbx.noClusters': 'You are not an admin of any whole cluster.',
    'dbx.noneCapable': 'No cluster’s agent is set up for databases yet: set KARTAL_DATABASES (and KARTAL_DATABASE_BACKUPS for backups) to "true" in the agent’s deployment, and apply rbac-databases.yaml.',
    'dbx.offline': 'The agent of {0} is offline.', 'dbx.agentOff': 'The agent of {0} does not look at databases: set KARTAL_DATABASES to "true" in its deployment.',
    'dbx.lookFailed': 'The backups of {0} could not be looked at:', 'dbx.add': 'Add database', 'dbx.none': 'No databases yet. Add the first one.', 'dbx.open': 'Open',
    'dbx.noBackup': 'no backups', 'dbx.running': 'backup running for {0}', 'dbx.failed': 'last backup failed {0} ago', 'dbx.lastGood': '{0} ago', 'dbx.notKnown': 'not looked at yet',
    'dbx.neverBacked': 'none yet', 'dbx.byHand': 'by hand', 'dbx.daily': 'every day {0} ({1}), kept {2} days', 'dbx.notTried': 'not tried yet', 'dbx.trying': 'restoring…',
    'dbx.restorable': 'restorable', 'dbx.notRestorable': 'does not restore', 'dbx.cameBack': '{0} ago · {1} tables, {2} rows',
    'dbx.backupNow': 'Back up now', 'dbx.drillNow': 'Try restoring', 'dbx.drillTitle': 'Restores the latest backup into a temporary PostgreSQL and counts what came back; the database itself is not touched',
    'dbx.backupStarted': 'The backup of {0} has started.', 'dbx.drillStarted': 'Restoring the latest backup of {0} into a temporary database.',
    'dbx.removeTitle': 'Remove {0}?', 'dbx.removeText': 'Only Kartal Gözü forgets it; the database itself is not touched.',
    'dbx.removeWithBackups': 'Its scheduled backups STOP. The database itself and the backups in the bucket are not touched; old backups are no longer deleted.',
    'dbx.orphans': 'Backups nobody asked for', 'dbx.orphansHint': 'These CronJobs back up databases this server does not know: they were removed while the agent was away, or belong to another server.',
    'dbx.orphanRemove': 'Remove the CronJob', 'dbx.orphanText': '{0} is deleted, and its backups stop. The backups in the bucket stay.',
    'dbx.col.name': 'Database', 'dbx.col.schedule': 'Schedule', 'dbx.col.backup': 'Last good backup', 'dbx.col.restore': 'Tried restore', 'dbx.col.database': 'Database', 'dbx.col.size': 'Size',
    'dbx.col.sessions': 'Sessions', 'dbx.col.hit': 'From cache', 'dbx.col.commits': 'Commits', 'dbx.col.rollbacks': 'Rollbacks', 'dbx.col.deadlocks': 'Deadlocks', 'dbx.col.temp': 'Temp files',
    'dbx.col.replica': 'Replica', 'dbx.col.client': 'Address', 'dbx.col.state': 'State', 'dbx.col.sync': 'Sync', 'dbx.col.behind': 'Behind', 'dbx.col.lag': 'Lag', 'dbx.col.slot': 'Slot', 'dbx.col.type': 'Type',
    'dbx.col.kept': 'WAL kept', 'dbx.col.session': 'Session', 'dbx.col.statement': 'Statement', 'dbx.col.age': 'For', 'dbx.col.total': 'Total time', 'dbx.col.calls': 'Calls', 'dbx.col.mean': 'Mean',
    'dbx.col.rows': 'Rows', 'dbx.col.table': 'Table', 'dbx.col.live': 'Rows', 'dbx.col.dead': 'Dead rows', 'dbx.col.seq': 'Full scans', 'dbx.col.idx': 'Index scans', 'dbx.col.vacuum': 'Last vacuum',
    'dbx.col.when': 'Started', 'dbx.col.took': 'Took', 'dbx.col.result': 'Result',
    'dbx.tab.status': 'Status', 'dbx.tab.sessions': 'Sessions and locks', 'dbx.tab.statements': 'Heaviest queries', 'dbx.tab.tables': 'Tables', 'dbx.tab.backups': 'Backups', 'dbx.tab.console': 'SQL console',
    'dbx.asked': 'asked at {0} ({1} ms)', 'dbx.cannotAsk': 'The database could not be asked', 'dbx.wholeStatement': 'Click to show all of it',
    'dbx.w.connections': '{0} of {1} connections are in use: new ones will soon be refused.', 'dbx.w.blocked': '{0} sessions wait for a lock that another holds.',
    'dbx.w.idle': 'Session {0} ({1}) has kept a transaction open for {2} without doing anything.', 'dbx.w.long': 'Session {0} ({1}) has run one query for {2}.',
    'dbx.w.slot': 'Nobody reads the replication slot {0}, and it keeps {1} of WAL: the disk will fill up.', 'dbx.w.replica': 'The replica {0} is {1} behind.', 'dbx.w.behind': 'This replica is {0} behind.',
    'dbx.w.xid': '{0} is {1} transactions old: it needs a VACUUM FREEZE before 2 billion.',
    'dbx.seesLittle': 'The user {0} sees only its own sessions and queries. Give it the role pg_monitor.',
    'dbx.connections': 'Connections', 'dbx.active': 'Active now', 'dbx.idleInTx': 'Idle in transaction', 'dbx.size': 'Size', 'dbx.hit': 'From cache', 'dbx.up': 'Up for', 'dbx.attention': 'Needs attention',
    'dbx.databases': 'Databases on this server', 'dbx.replication': 'Replication', 'dbx.isReplica': 'This server is a read-only replica, {0} behind.', 'dbx.slots': 'Replication slots',
    'dbx.inUse': 'in use', 'dbx.unused': 'nobody reads it', 'dbx.slotsHint': 'A slot nobody reads keeps WAL for ever. If its replica is gone for good, drop it with pg_drop_replication_slot.',
    'dbx.skipped': 'Could not be read', 'dbx.signedInAs': 'signed in as {0}', 'dbx.encrypted': 'over TLS', 'dbx.plain': 'without TLS',
    'dbx.sessionsHint': 'What is connected now, the ones that wait and the ones that hold them up first. Values in the queries may be personal: only admins of the whole cluster see them.',
    'dbx.noSignal': 'To cancel queries here, give the user the role pg_signal_backend.', 'dbx.noWrite': 'To cancel queries here, the agent must allow changes (KARTAL_ALLOW_WRITE).',
    'dbx.blockedBy': 'waits for PID {0}', 'dbx.holds': 'holds up {0}', 'dbx.xact': 'transaction {0}', 'dbx.cancel': 'Cancel query', 'dbx.terminate': 'Disconnect', 'dbx.noSessions': 'Nobody is connected.',
    'dbx.cancelTitle': 'Cancel the query of {0}?', 'dbx.cancelText': 'The query stops and its transaction fails; the connection stays.',
    'dbx.terminateTitle': 'Disconnect {0}?', 'dbx.terminateText': 'Its transaction is rolled back and the connection is closed. Most apps connect again on their own.',
    'dbx.statements.missing': 'PostgreSQL keeps no query statistics here yet. An admin of the database switches them on with:',
    'dbx.statements.unloaded': 'pg_stat_statements is not loaded: put it in postgresql.conf, restart PostgreSQL, then run:',
    'dbx.statementsHint': 'The queries that took the most time in all since the statistics were last reset. PostgreSQL itself leaves their values out.', 'dbx.noStatements': 'No queries yet.',
    'dbx.tablesHint': 'The largest tables of this database. Many dead rows mean autovacuum does not keep up; many full scans of a large table, that an index may be missing.', 'dbx.never': 'never', 'dbx.agoSpan': '{0} ago',
    'dbx.noTables': 'No tables.', 'dbx.noBackupYet': 'No backups are set up for this database. Edit it to name a bucket and a time.', 'dbx.backupsOff': 'The agent of this cluster makes no backups: set KARTAL_DATABASE_BACKUPS to "true" in its deployment.',
    'dbx.kept': '{0} backups, {1} in all', 'dbx.drillEvery': 'The latest backup is restored into a temporary database every {0} days.', 'dbx.drillByHand': 'Restores are tried by hand only.',
    'dbx.done': 'done', 'dbx.runs': 'running', 'dbx.didFail': 'failed', 'dbx.broughtBack': '{0} tables and {1} rows came back', 'dbx.runsTitle': 'Backups', 'dbx.drillsTitle': 'Tried restores',
    'dbx.noRuns': 'No backups yet.', 'dbx.noDrills': 'No restore tried yet.', 'dbx.backupsHint': 'The files are pg_dump’s custom format. To restore one: pg_restore --no-owner -d NEW_DATABASE file.dump',
    'dbx.consoleOff': 'The SQL console of this database is off. Edit the database to switch it on.', 'dbx.consoleAgentOff': 'The agent of this cluster runs no statements: set KARTAL_DATABASE_CONSOLE to "true" in its deployment.',
    'dbx.run': 'Run', 'dbx.consoleHint': 'Read-only: one statement, cut off after a while. It is written to the audit log without its values.', 'dbx.rowsIn': '{0} rows, {1} ms', 'dbx.cut': 'there are more, which are not shown',
    'dbx.addTitle': 'Add database', 'dbx.editTitle': 'Edit {0}', 'dbx.save': 'Save', 'dbx.saved': '{0} saved.', 'dbx.prepare': 'What to do in the cluster first',
    'dbx.prepareHelp': 'Passwords are never typed here: the agent reads them from Secrets in the database’s own namespace, and only from those that carry this label.',
    'dbx.f.name': 'Name', 'dbx.f.nameHelp': 'Lower-case letters, digits and dashes; it cannot be changed later.', 'dbx.f.cluster': 'Cluster', 'dbx.f.namespace': 'Namespace', 'dbx.f.service': 'Service', 'dbx.f.serviceHelp': 'The Service in front of PostgreSQL.',
    'dbx.f.port': 'Port', 'dbx.f.database': 'Database name', 'dbx.f.secret': 'Secret', 'dbx.f.secretHelp': 'The one with the password.', 'dbx.f.passwordKey': 'Field with the password', 'dbx.f.user': 'User',
    'dbx.f.tls': 'TLS', 'dbx.tls.prefer': 'if it offers it', 'dbx.tls.require': 'always', 'dbx.tls.disable': 'never',
    'dbx.f.console': 'SQL console: admins may run read-only statements here', 'dbx.f.backups': 'Backups', 'dbx.f.enabled': 'Back up every day', 'dbx.f.time': 'Time', 'dbx.f.zone': 'Time zone', 'dbx.f.keep': 'Keep (days)',
    'dbx.f.keepHelp': 'The latest is never deleted.', 'dbx.f.drill': 'Try restoring every (days)', 'dbx.f.drillHelp': '0: by hand only.', 'dbx.f.max': 'Room it may use (GiB)', 'dbx.f.maxHelp': 'Disk of the backup’s and the restore’s pod.',
    'dbx.f.endpoint': 'S3 address', 'dbx.f.bucket': 'Bucket', 'dbx.f.prefix': 'Folder', 'dbx.f.region': 'Region', 'dbx.f.pathStyle': 'Bucket in the path (MinIO and most others)', 'dbx.f.bucketSecret': 'Bucket’s Secret',
    'dbx.f.bucketSecretHelp': 'In the same namespace, with the keys accessKey and secretKey.', 'dbx.files': 'Files in the bucket',
    'dbx.f.replicas': 'Replicas there should be', 'dbx.f.replicasHelp': 'An alert when fewer are connected. 0: not watched.', 'dbx.f.lag': 'Replica may be behind (seconds)', 'dbx.f.lagHelp': 'An alert when one is further behind. 0: not watched.',
    'dbx.replicasNow': 'replicas: {0}', 'dbx.lagNow': 'lag {0}', 'dbx.unwatched': 'Cannot be watched:', 'dbx.isPrimary': 'This server is the primary.', 'dbx.thisServer': 'Answered by', 'dbx.logical': 'logical: some tables, not a copy of the server', 'dbx.walOnly': 'stores the WAL (pg_receivewal, Barman), not a replica',
    'bkt.off': 'The buckets module is off, or you are not an admin of a whole cluster. An admin of everything switches it on under Admin → Modules.',
    'dbx.found': 'Running in your clusters', 'dbx.podsReady': '{0}/{1} ready', 'dbx.addThis': 'Add',
    'dbx.foundHint': 'Every PostgreSQL server that runs in a cluster, as its pods show it: that takes no password. Add one to look inside it (sessions, statements, tables) or to back it up from here.',
    'dbx.outerHelp': 'A script that takes backups can tell of them here, with the metric kartal_backup_last_success_timestamp_seconds{database="namespace/name", place="…"}.',
    'dbx.col.server': 'Server', 'dbx.col.use': 'CPU and memory', 'dbx.col.disk': 'Disk', 'dbx.col.others': 'Backups taken elsewhere', 'dbx.col.service': 'Service', 'dbx.col.here': 'Buckets here',
    'bkt.foundHint': 'Every S3 service that runs in a cluster, as its pods show it. Which buckets it has, only the service itself can say: that takes the Secret with its keys, once.',
    'bkt.showThese': 'Show its buckets', 'bkt.findTitle': 'Buckets of {0}', 'bkt.findHelp': 'The cluster’s agent asks the service which buckets it has, and those you pick are added to this page.',
    'bkt.f.keysHelp': 'With accessKey and secretKey. The one MinIO itself is started with (MINIO_ROOT_USER, MINIO_ROOT_PASSWORD) works too; keys that may only read are safer.',
    'bkt.askThese': 'Ask for the buckets', 'bkt.addThese': 'Add the picked ones ({0})', 'bkt.itHas': 'It has {0} buckets:', 'bkt.itHasNone': 'These keys see no bucket.',
    'bkt.addedAs': 'here already, as {0}', 'bkt.addedAll': 'Buckets added: {0}.', 'bkt.otherNames': '{0} more have names that S3 no longer allows, and cannot be looked at.',
    'bkt.noneCapable': 'No cluster’s agent is set up for buckets yet: set KARTAL_BUCKETS (and KARTAL_BUCKET_FILES for downloads and links, KARTAL_BUCKET_RULES to change rules) to "true" in the agent’s deployment.',
    'bkt.agentOff': 'The agent of {0} does not look at buckets: set KARTAL_BUCKETS to "true" in its deployment.',
    'bkt.hint': 'Each bucket is asked by its cluster’s agent, which has the keys. Files are only read here, never written or deleted.', 'bkt.add': 'Add bucket', 'bkt.none': 'No buckets yet. Add the first one.',
    'bkt.col.bucket': 'Bucket', 'bkt.col.size': 'Size', 'bkt.col.files': 'Files', 'bkt.col.counted': 'Counted', 'bkt.col.name': 'Name', 'bkt.col.modified': 'Written', 'bkt.col.dir': 'Folder', 'bkt.col.which': 'Files', 'bkt.col.does': 'What happens',
    'bkt.counting': 'counting…', 'bkt.notCounted': 'not counted yet', 'bkt.backupsOf': 'Backups of {0} go here.', 'bkt.derived': 'It is here because the backups of {0} go to it; its settings are in the database’s.',
    'bkt.removeText': 'Only Kartal Gözü forgets it; the bucket and its files are not touched.', 'bkt.gone': 'The bucket of these backups is not among the buckets.',
    'bkt.f.nameHelp': 'Lower-case letters, digits and dashes.', 'bkt.f.prefixHelp': 'Only what is in this folder is shown. Empty: all of it.', 'bkt.f.namespaceHelp': 'Where its Secret is.', 'bkt.f.secretHelp': 'With the keys accessKey and secretKey.',
    'bkt.f.public': 'Address for people', 'bkt.f.publicHelp': 'If the address above is reached only inside the cluster: the one that links are made for.',
    'bkt.prepareHelp': 'The keys are never typed here: the agent reads them from a Secret that carries this label, and uses them only for the addresses its annotation lists. The keys need to list the bucket and to read its files and rules; changing rules needs s3:PutLifecycleConfiguration.',
    'bkt.tab.files': 'Files', 'bkt.tab.usage': 'What takes the room', 'bkt.tab.rules': 'Deleting old files', 'bkt.cannotAsk': 'The bucket could not be asked',
    'bkt.filesOff': 'The agent of this cluster reads no files: to download and share them, set KARTAL_BUCKET_FILES to "true" in its deployment.', 'bkt.sort': 'Sort what is shown',
    'bkt.tooLarge': 'Files above 2 GiB do not go through the server: make a link instead.', 'bkt.download': 'Download', 'bkt.share': 'Share', 'bkt.empty': 'There is nothing here.', 'bkt.shown': '{0} shown.', 'bkt.more': 'Show more',
    'bkt.shareTitle': 'Link to a file', 'bkt.shareText': 'Anyone who has the link can download the file until its time is up, without signing in. It cannot be taken back. Making it is written to the audit log, the link itself is not.',
    'bkt.shareBackup': 'Backups are in this bucket: whoever downloads one has all of the database’s data.', 'bkt.shareAt': 'The link leads to {0}: whoever opens it must be able to reach that address.',
    'bkt.for': 'Works for', 'bkt.for.hour': '1 hour', 'bkt.for.day': '1 day', 'bkt.for.days3': '3 days', 'bkt.for.days7': '7 days', 'bkt.makeLink': 'Make link', 'bkt.link': 'Link', 'bkt.copy': 'Copy', 'bkt.until': 'Works until {0}.',
    'bkt.by': 'counted by {0} itself', 'bkt.byHint': '{0} counted this itself: it may be minutes or hours old, and old versions are in it. Listing the files one by one would keep the service busy for too long, so the largest and the newest are not shown.',
    'bkt.usageHint': 'The files are counted every six hours. Old versions, which a bucket with versioning keeps, are not in it.', 'bkt.countNow': 'Count now', 'bkt.notAll': 'The bucket has more files than could be counted; these are the ones that were.',
    'bkt.newest': 'Newest file', 'bkt.byDir': 'By folder', 'bkt.noDir': 'in no folder', 'bkt.moreDirs': '{0} more folders are not shown.', 'bkt.largest': 'Largest files',
    'bkt.rulesHint': 'The bucket itself keeps these rules and deletes by them, usually once a day; they go on when Kartal Gözü is not there.', 'bkt.versioned': 'This bucket keeps old versions: a file that is deleted goes on taking room until its old version is deleted too.',
    'bkt.versionUnknown': 'Whether this bucket keeps old versions could not be found out.', 'bkt.rulesOff': 'The agent of this cluster changes no rules: to add and remove them, set KARTAL_BUCKET_RULES to "true" in its deployment.',
    'bkt.noRules': 'No rules: nothing is deleted by itself.', 'bkt.rule.days': 'deleted {0} days after they are written', 'bkt.rule.old': 'old versions deleted after {0} days', 'bkt.rule.whole': 'the whole bucket',
    'bkt.rule.harms': 'It deletes backups before their time. Databases, with the days their backups should be kept: {0}', 'bkt.rule.removeTitle': 'Remove the rule?', 'bkt.rule.removeText': 'Files it is for ({0}) are no longer deleted by it. What it deleted does not come back.',
    'bkt.rule.add': 'Add rule', 'bkt.rule.addTitle': 'Delete old files', 'bkt.rule.prefix': 'Folder', 'bkt.rule.prefixHelp': 'From the top of the bucket, ending in /.', 'bkt.rule.after': 'Delete after (days)',
    'bkt.rule.oldAfter': 'Old versions after (days)', 'bkt.rule.oldHelp': 'Counted from when the file was deleted or overwritten.', 'bkt.rule.everything': 'I mean every file of the bucket',
    'bkt.rule.says': 'Files whose names begin with “{0}” are deleted when they are {1} days old.', 'bkt.rule.saysAll': 'EVERY file of the bucket is deleted when it is {0} days old.',
    'bkt.rule.warn': 'The bucket deletes by the rule until it is removed, starting with the files that are that old already, usually within a day. A file that is gone does not come back.',
    spaceRegistryHelp: 'Projects, repositories and the images in them: push and pull, tags, layers, signatures, robot accounts.',
    registry: 'Projects', regproject: 'Project', regrepo: 'Repository', regartifact: 'Artifact', robots: 'Robot accounts',
    'role.none': 'no role', viaRegistry: 'Happened in the image registry',
    'reg.off': 'The image registry is switched off under Admin → Modules, or was never installed (KARTAL_REGISTRY_URL).',
    'reg.unreachable': 'The image registry could not be reached; what it holds may be missing here.',
    'reg.cardRepos': 'Repositories, tags and layers', 'reg.cardPull': 'docker push and pull, with your own sign-in',
    'reg.tab.repos': 'Repositories', 'reg.tab.members': 'Members',
    'reg.tab.webhooks': 'Webhooks',
    'reg.hooks.hint': 'A webhook sends this project’s events to an address as they happen: to ArgoCD Image Updater, a CI, a chat. Its address, headers and secret are kept sealed.',
    'reg.hooks.adminOnly': 'The registry’s admins add, change, test and delete them.',
    'reg.hooks.add': 'Add a webhook',
    'reg.hooks.none': 'No webhooks yet.',
    'reg.hooks.new': 'New webhook',
    'reg.hooks.address': 'Address',
    'reg.hooks.format': 'Format',
    'reg.hooks.events': 'Events',
    'reg.hooks.last': 'Last delivery',
    'reg.hooks.off': 'off',
    'reg.hooks.never': 'nothing sent yet',
    'reg.hooks.failing': '{0} failed in a row',
    'reg.hooks.test': 'Test',
    'reg.hooks.testOK': 'Delivered: HTTP {0} in {1} ms',
    'reg.hooks.testFail': 'Not delivered: {0}',
    'reg.hooks.deliveries': 'Deliveries',
    'reg.hooks.delete': 'Delete',
    'reg.hooks.deleteConfirm': 'Delete the webhook {0}? Nothing more is sent to its address.',
    'reg.hooks.deleted': 'Webhook deleted.',
    'reg.hooks.saved': 'Webhook saved.',
    'reg.hooks.preset': 'Made for',
    'reg.hooks.preset.imageupdater': 'ArgoCD Image Updater',
    'reg.hooks.preset.imageupdaterHarbor': 'ArgoCD Image Updater (Harbor-compatible)',
    'reg.hooks.preset.slack': 'Slack, Mattermost, Rocket.Chat, Google Chat',
    'reg.hooks.preset.teams': 'Microsoft Teams (Workflows)',
    'reg.hooks.preset.discord': 'Discord',
    'reg.hooks.preset.jenkins': 'Jenkins, GitLab, a script (JSON)',
    'reg.hooks.preset.cloudevents': 'Knative, Argo Events (CloudEvents)',
    'reg.hooks.preset.distribution': 'What takes the Docker registry’s notifications',
    'reg.hooks.preset.custom': 'Something else',
    'reg.hooks.urlHelp': 'Where the events go: http or https. It may carry a secret, as Slack’s and Teams’ do; it is not shown again.',
    'reg.hooks.urlKeep': 'Left empty, the address stays as it is.',
    'reg.hooks.fmt.harbor': 'Harbor-compatible',
    'reg.hooks.fmt.cloudevents': 'CloudEvents 1.0',
    'reg.hooks.fmt.distribution': 'Docker registry notifications',
    'reg.hooks.fmt.kartal': 'Kartal Gözü JSON',
    'reg.hooks.fmt.slack': 'Slack message',
    'reg.hooks.fmt.discord': 'Discord message',
    'reg.hooks.fmt.teams': 'Teams card',
    'reg.hooks.help.harbor': 'As Harbor sends them, for ArgoCD Image Updater (/webhook?type=harbor, its HARBOR_WEBHOOK_SECRET as the Authorization header), Keel, Jenkins and the rest that take Harbor’s.',
    'reg.hooks.help.cloudevents': 'A CloudEvents 1.0 event, structured (application/cloudevents+json). Image Updater takes it at ?type=cloudevents, its CLOUDEVENTS_WEBHOOK_SECRET in an X-Webhook-Secret header (with that secret unset, it takes anyone’s), and takes every event of an image as a push: send it pushes only.',
    'reg.hooks.help.distribution': 'The Docker registry’s notifications: pushes, pulls and deletes only.',
    'reg.hooks.help.kartal': 'Plain JSON: event, repository, tag, digest, image, who; a scan’s or a job’s result.',
    'reg.hooks.help.slack': 'A message, to an incoming webhook of Slack, Mattermost, Rocket.Chat or Google Chat.',
    'reg.hooks.help.discord': 'A message, to a Discord channel’s webhook.',
    'reg.hooks.help.teams': 'An Adaptive Card, to a Teams Workflows flow “When a Teams webhook request is received”.',
    'reg.hooks.ev.PUSH_ARTIFACT': 'Pushed',
    'reg.hooks.ev.PULL_ARTIFACT': 'Pulled',
    'reg.hooks.ev.DELETE_ARTIFACT': 'Deleted',
    'reg.hooks.ev.SCANNING_COMPLETED': 'Scanned',
    'reg.hooks.ev.SCANNING_FAILED': 'Scan failed',
    'reg.hooks.ev.QUOTA_EXCEED': 'Quota exceeded',
    'reg.hooks.ev.REPLICATION': 'Replication',
    'reg.hooks.ev.TAG_RETENTION': 'Tag retention',
    'reg.hooks.repos': 'Repositories',
    'reg.hooks.reposHelp': 'Patterns within the project, separated by commas (web, api-*, team/**); empty is all.',
    'reg.hooks.tags': 'Tags',
    'reg.hooks.tagsHelp': 'Patterns (v*, release-*); empty is all. With tags named, events of no tag are not sent.',
    'reg.hooks.headers': 'Headers',
    'reg.hooks.headersHelp': 'Sent with each event, kept sealed. A kept value left empty stays as it was.',
    'reg.hooks.addHeader': 'Add a header',
    'reg.hooks.headerName': 'Header name',
    'reg.hooks.headerValue': 'Value',
    'reg.hooks.headerKept': 'kept',
    'reg.hooks.secret': 'Signing secret',
    'reg.hooks.secretHelp': 'Each body is signed with it: X-Kartal-Signature-256: sha256=<HMAC>, as GitHub signs.',
    'reg.hooks.secretKeep': 'kept; left empty, it stays',
    'reg.hooks.secretRemove': 'Remove the signing secret',
    'reg.hooks.insecure': 'Trust any certificate of the address',
    'reg.hooks.enabled': 'On',
    'reg.hooks.st.ok': 'delivered',
    'reg.hooks.st.failed': 'failed',
    'reg.hooks.st.retrying': 'trying again',
    'reg.hooks.deliveriesOf': 'Deliveries of {0}',
    'reg.hooks.deliveriesHelp': 'The last 50, kept while the registry runs. One that fails is tried 4 times, over about 6 minutes; an address that refuses it (4xx) once.',
    'reg.hooks.noDeliveries': 'Nothing sent yet.',
    'reg.hooks.request': 'Sent',
    'reg.hooks.response': 'Answer',
    'reg.hooks.attempts': '{0} tries',
    'reg.hooks.testTag': 'test',
    'reg.members.hint': 'Everyone with a role in this project, and why. Its admins give the UI’s users and groups a role here: a grant of this project alone, which gives nothing in any cluster or other project.',
    'reg.members.add': 'Add a member', 'reg.members.col.who': 'Member', 'reg.members.col.kind': 'Kind', 'reg.members.col.role': 'Role here',
    'reg.members.col.because': 'Because of', 'reg.members.none': 'Nobody has a role in this project.',
    'reg.members.setRole': 'Change the role', 'reg.members.giveRole': 'Give a role here', 'reg.members.setRoleOf': 'Role of {0} here',
    'reg.members.remove': 'Remove', 'reg.members.removeConfirm': 'Take the role {0} has of their own in {1} away? What a group or a pattern such as registry:* gives stays.',
    'reg.members.removeOwn': 'It is your own: without it you may no longer run this project.',
    'reg.members.saved': 'Saved. {0}’s open sessions ended, so the role applies at once.', 'reg.members.removed': 'Removed.',
    'reg.members.pick': 'Who', 'reg.members.noCandidates': 'No users or groups of the UI to add; admins add them in Admin.',
    'reg.members.elsewhere.fixed': 'set in KARTAL_USERS', 'reg.members.elsewhere.robot': 'changed in Robot accounts',
    'reg.members.elsewhere.rule': 'set in KARTAL_LDAP_GROUPS',
    'reg.members.publicNote': 'The project is public: anyone may pull from it, member or not.',
    'reg.members.dialogHint': 'A role in {0} alone: it gives nothing in any cluster or other project.',
    'reg.members.noProjects': 'There are no projects yet.',
    'reg.hint': 'Push and pull at {0}, signed in with your user name and password, a token, or a robot account.',
    'reg.status': '{0} projects, {1} repositories, {2} artifacts, {3} kept',
    'reg.storeProblem': 'The registry’s metadata: {0}',
    'reg.newProject': 'New project', 'reg.noProjects': 'No project you can see yet.',
    'reg.col.project': 'Project', 'reg.col.access': 'Access', 'reg.col.yourRole': 'Your role', 'reg.col.repositories': 'Repositories',
    'reg.col.artifacts': 'Artifacts', 'reg.col.size': 'Size', 'reg.col.created': 'Created', 'reg.col.repository': 'Repository',
    'reg.col.tags': 'Tags', 'reg.col.updated': 'Updated', 'reg.col.pulls': 'Pulls', 'reg.col.artifact': 'Artifact', 'reg.col.kind': 'Kind',
    'reg.col.platform': 'Platform', 'reg.col.pushed': 'Pushed', 'reg.col.lastPull': 'Last pull', 'reg.col.time': 'Time',
    'reg.col.user': 'User', 'reg.col.action': 'Action', 'reg.col.what': 'What', 'reg.col.step': 'Built by', 'reg.col.robot': 'Robot',
    'reg.col.grants': 'Grants', 'reg.col.expires': 'Expires',
    'reg.public': 'public', 'reg.private': 'private', 'reg.description': 'Description',
    'reg.projectNameHelp': 'Lower-case letters, digits and . _ -: the first part of its repositories’ names, as in team-a/web.',
    'reg.publicHelp': 'Public: anyone may pull, without signing in',
    'reg.projectSettings': 'Project settings', 'reg.projectSaved': 'Project saved.', 'reg.projectMade': 'Project {0} made.',
    'reg.deleteProject': 'Delete project', 'reg.deleteProjectConfirm': 'Delete the project {0}? Only an empty project can be deleted. Its members lose their roles in it, so that a project made later by the name gives them nothing.',
    'reg.projectDeleted': 'Project {0} deleted.', 'reg.counts': '{0} repositories, {1} artifacts, {2}', 'reg.yourRole': 'you: {0}',
    'reg.noRepositories': 'No repositories yet: push the first image.', 'reg.events': 'What happened',
    'reg.action.push': 'pushed', 'reg.action.delete': 'deleted', 'reg.action.tag': 'tagged', 'reg.action.untag': 'untagged',
    'reg.action.repository-delete': 'repository deleted', 'reg.action.project-create': 'project made',
    'reg.action.project-update': 'project changed', 'reg.action.project-delete': 'project deleted',
    'reg.repoCounts': '{0} artifacts, {1} tags, {2}, pulled {3} times',
    'reg.deleteRepository': 'Delete repository', 'reg.deleteRepositoryConfirm': 'Delete {0}, with every artifact and tag in it?',
    'reg.repositoryDeleted': '{0} deleted.', 'reg.noArtifacts': 'Nothing in this repository.',
    'reg.untagged': 'untagged', 'reg.never': 'never',
    'reg.referrerCount': '{0} about it', 'reg.referrersHelp': 'Signatures, SBOMs and other artifacts about this one',
    'reg.copyPull': 'Copy pull', 'reg.tag': 'Tag', 'reg.addTag': 'Add a tag',
    'reg.tagHelp': 'Letters, digits and . _ -, up to 128; a tag already in use moves here.',
    'reg.tagged': 'Tagged {0}.', 'reg.removeTag': 'Remove the tag {0}', 'reg.removeTagShort': 'Remove tag',
    'reg.removeTagConfirm': 'Remove the tag {0}? The artifact stays.', 'reg.tagRemoved': 'Tag {0} removed.',
    'reg.deleteArtifact': 'Delete', 'reg.deleteArtifactConfirm': 'Delete {0}? Its tags go with it, and the signatures and SBOMs about it.', 'reg.artifactDeleted': 'Artifact deleted.',
    'reg.deleteNote': 'Deleting takes an artifact out of its repository; the space its layers alone take is given back by garbage collection.',
    'reg.kind.image': 'image', 'reg.kind.index': 'multi-arch', 'reg.kind.helm': 'Helm chart', 'reg.kind.signature': 'signature',
    'reg.kind.sbom': 'SBOM', 'reg.kind.artifact': 'artifact', 'reg.kind.attestation': 'attestation', 'reg.lastPush': 'Pushed again',
    'reg.digest': 'Digest', 'reg.mediaType': 'Media type', 'reg.artifactType': 'Artifact type', 'reg.created': 'Built',
    'reg.manifestSize': 'manifest {0}', 'reg.lastPullAgo': 'last {0} ago', 'reg.commit': 'Commit', 'reg.subject': 'About',
    'reg.children': 'Platforms', 'reg.labels': 'Labels', 'reg.layers': 'Layers', 'reg.manifest': 'Manifest',
    'reg.referrers': 'Signatures, SBOMs and other artifacts about it',
    'reg.robotsHint': 'Robot accounts sign in to the image registry only, for CI and for the nodes that pull: robot$name, with a secret shown once.',
    'reg.newRobot': 'New robot account', 'reg.noRobots': 'No robot accounts yet.', 'reg.disabled': 'disabled', 'reg.expired': 'expired',
    'reg.rotate': 'New secret', 'reg.rotateConfirm': 'Give {0} a new secret? The old one stops working at once.',
    'reg.deleteRobot': 'Delete', 'reg.deleteRobotConfirm': 'Delete {0}? Whatever signs in with it stops working.',
    'reg.robotDeleted': '{0} deleted.', 'reg.robotSaved': '{0} saved.',
    'reg.robotsNote': 'Only a digest of each secret is kept: a lost secret is replaced, never shown again.',
    'reg.robotName': 'Name', 'reg.robotNameHelp': 'Lower-case letters, digits and . _ -; it signs in as robot$name.',
    'reg.robotGrantsHelp': 'One per line: role@registry:project, such as operator@registry:team-a (push and pull) or viewer@registry:* (pull everything).',
    'reg.expiresHelp': 'Empty for never; it stops working at the end of that day (UTC).',
    'reg.secretTitle': 'The secret of {0}', 'reg.secretOnce': 'Copy it now: it is not shown again.',
    'reg.secretDocker': 'To sign in with docker (or keep the two among your CI’s secrets):',
    'reg.secretKube': 'For a cluster’s nodes to pull, as an imagePullSecret:', 'reg.secretSaved': 'I have kept it',
    'reg.immutable': 'Immutable tags', 'reg.immutableTag': 'Immutable: this tag stays on this artifact, which stays too',
    'reg.immutableHelp': 'Patterns, such as v*, release-*: such a tag, once pushed, is not moved or removed, and its artifact is not deleted.',
    'reg.quota': 'Quota (GiB)', 'reg.quotaShort': 'Quota', 'reg.quotaUse': '{0} of {1} ({2}%)',
    'reg.quotaHelp': 'How much the project may hold, each layer counted once; empty for no limit. The registry’s admins set it.',
    regjobs: 'Jobs', 'reg.job.gc': 'Garbage collection', 'reg.job.verify': 'Blob check',
    regsources: 'Sources', 'reg.newSource': 'New source', 'reg.noSources': 'No sources yet.',
    'reg.migrate': 'Move from here…', 'reg.migrateTitle': 'Move projects from {0}', 'reg.loadingProjects': 'Listing its projects…',
    'reg.migrateHint': 'Each project picked is made here (public as it is there, where the source tells, as Harbor does), and a rule copies all its repositories now. Repositories without a project part (nginx alone) are left out.',
    'reg.migrateSync': 'Keep copying every hour, while people move over', 'reg.migrateStart': 'Move', 'reg.pickProjects': 'Pick a project.',
    'reg.noProjectsThere': 'It has no projects to move.', 'reg.col.here': 'Here', 'reg.hereAlready': 'already here', 'reg.madeHere': 'made',
    'reg.toReplication': 'See the rules',
    regreplication: 'Replication', 'reg.job.replication': 'Replication', 'reg.newRule': 'New rule', 'reg.noRules': 'No replication rules yet.',
    'reg.replHint': 'Each rule copies images from a source into a project: what is here already is left, the rest is copied from the bottom up, every digest checked, the tags last. Run again, a rule goes on where it stopped.',
    'reg.needSource': 'Add a source to copy from first:', 'reg.col.from': 'From', 'reg.col.into': 'Into', 'reg.manual': 'by hand',
    'reg.withinDays': 'pushed in the last {0} days', 'reg.keepPath': 'path kept', 'reg.overwrite': 'overwrites', 'reg.withReferrers': 'signatures and SBOMs',
    'reg.runRule': 'Run', 'reg.runRuleConfirm': 'Copy what {0} picks into {1} now?', 'reg.deleteRule': 'Delete',
    'reg.deleteRuleConfirm': 'Delete the rule {0}? What it copied stays.', 'reg.ruleDeleted': 'Rule deleted.', 'reg.ruleSaved': 'Rule saved.',
    'reg.replRuns': 'Runs', 'reg.ruleSource': 'Source', 'reg.ruleProject': 'Into the project',
    'reg.ruleReposHelp': 'The source’s repositories, whole names: team-a/web, team-a/* (one level), team-a/** (all below), ** (all). One name alone is read without listing, as Docker Hub needs.',
    'reg.ruleTagsHelp': 'A pattern of tags: ** for all, v*, 1.*.', 'reg.ruleWithin': 'Pushed within (days)',
    'reg.ruleWithinHelp': 'Where the source tells when (Harbor, Nexus); empty for any time.',
    'reg.keepPathHelp': 'Keep the source’s whole path (library/nginx becomes <project>/library/nginx), not just what follows its first part',
    'reg.namedAs': 'For example {0} becomes {1}.', 'reg.overwriteHelp': 'Move a tag here that points at another image (an immutable one stays)',
    'reg.referrersCopyHelp': 'Copy their signatures and SBOMs too', 'reg.rulePlatforms': 'Platforms',
    'reg.rulePlatformsHelp': 'Of a multi-arch image, keep these only, such as linux/amd64; empty for all. An index of fewer platforms is a new one, of another digest.',
    'reg.ruleConcurrency': 'Images at once', 'reg.ruleBandwidth': 'KiB a second (empty: no limit)',
    'reg.ruleCronHelp': 'Empty to run by hand only; 0 * * * * is every hour, in the registry’s time zone.',
    'reg.progress': '{0} of {1} done, {2}', 'reg.stopJob': 'Stop', 'reg.stopConfirm': 'Stop this job? What it did stays; run again, it goes on.',
    'reg.stopped': 'Stopping.', 'reg.allPresent': 'Everything was here already.', 'reg.queued': 'Waiting for other replications to end',
    'reg.col.vulns': 'Vulnerabilities', 'reg.col.severity': 'Severity', 'reg.col.vuln': 'Vulnerability', 'reg.col.package': 'Package',
    'reg.col.installed': 'Installed', 'reg.col.fixed': 'Fixed in', 'reg.col.title': 'What it is',
    'reg.scan.queued': 'waiting to be scanned', 'reg.scan.scanning': 'being scanned', 'reg.scan.failed': 'scan failed',
    'reg.scan.clean': 'none known', 'reg.scan.none': 'not scanned', 'reg.scan.ofImages': '{0} of {1} images scanned',
    'reg.sev.critical': 'critical', 'reg.sev.high': 'high', 'reg.sev.medium': 'medium', 'reg.sev.low': 'low', 'reg.sev.unknown': 'unknown',
    'reg.sevShort.critical': 'C', 'reg.sevShort.high': 'H', 'reg.sevShort.medium': 'M', 'reg.sevShort.low': 'L', 'reg.sevShort.unknown': '?',
    'reg.scanNow': 'Scan', 'reg.scanQueued': 'The scan is queued.', 'reg.vulns': 'Vulnerabilities',
    'reg.sbomDownload': 'Download the SBOM (CycloneDX)', 'reg.lastScanFailed': 'The last scan failed: {0}',
    'reg.scanWaiting': 'A scan is waiting or under way; refresh to see what it finds.', 'reg.notScannedYet': 'Not scanned yet.',
    'reg.sevAll': 'All severities', 'reg.sevAtLeast': '{0} and worse', 'reg.vulnSearch': 'CVE, package, version…',
    'reg.vulnCount': '{0} of {1}', 'reg.noFix': 'no fix yet', 'reg.vulnMore': '{0} more; narrow the list to see them',
    'reg.packages': '{0} packages', 'reg.dbOf': 'vulnerability DB from {0} ago', 'reg.scannedAgo': 'scanned {0} ago',
    'reg.fixableOnly': 'only those with a fix', 'reg.noVulns': 'The scan found no known vulnerabilities.',
    'reg.secrets': 'Secrets in its files', 'reg.noSecrets': 'The scan found no secrets in the image’s files.',
    'reg.secretsNotScanned': 'This scan did not look for secrets in the image’s files; a scan with a newer scanner does.',
    'reg.secretsHint': 'Found: {0}. Whoever may pull the image can read them, even those a later step of the build deleted: change them, and give them to the app from a Secret or a vault instead. The values are masked.',
    'reg.secretsChipHelp': '{0} secrets in the image’s files', 'reg.scanSecrets': '{0} with secrets',
    'reg.matchHidden': 'not shown: something else on the line looks like a secret',
    'reg.secretsOmitted': 'The {0} most severe are listed; {1} more were left out of the report.',
    'reg.col.secret': 'Secret', 'reg.col.file': 'File', 'reg.col.found': 'Found',
    'reg.secretRule.kartal-connection-string-password': 'Password in a connection string',
    'reg.secretRule.kartal-json-secret': 'Secret in a JSON configuration (appsettings.json)',
    'reg.secretRule.kartal-app-setting-secret': 'Secret in an app setting (web.config)',
    'reg.secretRule.kartal-machine-key': 'ASP.NET machine key',
    'reg.secretRule.kartal-env-secret': 'Secret in an environment or properties file',
    'reg.scanner': 'Vulnerability scanner', 'reg.dbBuilt': 'built {0} ago', 'reg.dbFetched': 'fetched {0} ago', 'reg.noDB': 'not fetched yet',
    'reg.scannerProblem': 'The scanner could not be asked: {0}', 'reg.dbUpdating': 'The databases are being updated; scans wait meanwhile.',
    'reg.dbUpdateFailed': 'The last update of the databases failed: {0}', 'reg.scannerVersion': 'Scanner',
    'reg.scannerDB': 'Vulnerability DB', 'reg.scannerJavaDB': 'Java DB', 'reg.scannerDBFrom': 'Databases from',
    'reg.dbFromTrivy': 'Trivy’s own (ghcr.io)', 'reg.scannerQueue': 'Queue',
    'reg.scannerQueueText': '{0} images waiting or being scanned · {1} of {2} scanner workers busy',
    'reg.scannerPulls': 'Pulls images from', 'reg.updateDB': 'Update the databases', 'reg.dbUpdateStarted': 'The update started; it takes a few minutes.',
    'reg.scanSummary': '{0} images scanned, {1} failed; {2} with critical and {3} with high vulnerabilities',
    'reg.dbNotUpdated': 'the vulnerability DB was not updated', 'reg.dbNotUpdatedWhy': 'The vulnerability DB was not updated, so the old one was used: {0}',
    'reg.scanAll': 'Scan every image', 'reg.scanAllConfirm': 'Update the scanner’s databases and scan every image of the registry again? It runs in the background, a few images at a time.',
    'reg.scanAlarm': '{0} of {1} images could not be scanned', 'reg.job.scan': 'Vulnerability scan',
    'reg.scanOnPushHelp': 'Scan each image pushed or copied here for known vulnerabilities, and for secrets in its files',
    'reg.scansOnPush': '🔍 Images pushed here are scanned for vulnerabilities.',
    'reg.action.scanner-db': 'scanner databases updated',
    'reg.trivyTemplate': 'Mirror Trivy’s databases',
    'reg.trivyTemplateHelp': 'For a scanner that cannot reach the internet: two rules copy Trivy’s vulnerability DB (aquasecurity/trivy-db:2) and Java DB (aquasecurity/trivy-java-db:1) here every night, overwriting the tag. Point the scanner’s KARTAL_SCANNER_DB_REPOSITORY and KARTAL_SCANNER_JAVA_DB_REPOSITORY at them.',
    'reg.trivySourceHelp': 'A source of the Distribution API for the host ghcr.io, without a password: Trivy publishes them there.',
    'reg.trivyProjectHelp': 'A public project, such as trivy, so that the scanner reads them without signing in.',
    'reg.trivyMade': 'The rules are made; they copy into {0} every night at 04:00, or now with Run.',
    'reg.store.moveProject': 'Move to another store', 'reg.store.moveTo': 'To the blob store', 'reg.store.moveRun': 'Move',
    'reg.store.moveTitle': '{0} → {1}', 'reg.store.noOther': 'There is no other blob store; add one first.',
    'reg.store.moveHint': 'The blobs of {0} are copied from {1} to the store picked, each checked, while it is pulled and pushed as ever; then the project keeps its blobs there. What is left in {1} is collected as garbage.',
    'reg.store.moving': 'Moving from {0} to {1}: what {1} lacks is read from {0} until the move ends.', 'reg.store.goOn': 'Go on',
    'reg.job.move': 'Move to a store',
    'reg.moveSummary': '{0} moved from {1} to {2}: {3} blobs, {4} copied ({5}), {6} there already, {7} missing',
    'reg.moveDrySummary': '{0} would move from {1} to {2}: {3} blobs, {4} to copy ({5}), {6} there already, {7} missing',
    regstores: 'Blob stores', 'reg.store.new': 'New blob store', 'reg.store.kind.file': 'directory', 'reg.store.kind.s3': 'S3',
    'reg.store.col.name': 'Name', 'reg.store.col.kind': 'Kind', 'reg.store.col.where': 'Where', 'reg.store.col.projects': 'Projects',
    'reg.store.col.used': 'Holds', 'reg.store.col.state': 'State', 'reg.store.default': 'the registry’s own, on its volume',
    'reg.store.blobs': '{0} blobs', 'reg.store.ok': 'answered {0} ago', 'reg.store.delete': 'Delete the store',
    'reg.store.deleteConfirm': 'Delete the blob store {0}? What is in it stays where it is; the registry forgets it.', 'reg.store.deleted': 'The blob store is deleted.',
    'reg.store.hint': 'Where projects keep their blobs: the registry’s own volume, another directory, or a bucket of S3, MinIO or Ceph. Collecting garbage and checking the blobs go store by store.',
    'reg.store.note': 'A store’s quota is soft: past 90% there is an alert, nothing is refused (a project’s quota refuses). What a store holds is counted from the metadata, each blob once.',
    'reg.store.dialogHint': 'It is tried out before it is kept: an S3 store has a small object written, read and deleted below its prefix. Pointing a store elsewhere moves nothing of what is in it; to move a project, use Move to another store.',
    'reg.store.nameHelp': 'Lowercase letters, digits and dashes; a project names its store by it.',
    'reg.store.path': 'Directory', 'reg.store.pathHelp': 'An absolute path the registry may write, best a volume of its own.',
    'reg.store.endpoint': 'Endpoint', 'reg.store.endpointHelp': 'The service’s address, with its scheme, http or https.',
    'reg.store.bucket': 'Bucket', 'reg.store.region': 'Region', 'reg.store.prefix': 'Prefix',
    'reg.store.prefixHelp': 'Where in the bucket the blobs go; empty for its root.', 'reg.store.access': 'Access key', 'reg.store.secret': 'Secret key',
    'reg.store.pathStyle': 'The bucket in the path (MinIO, Ceph), not in the host', 'reg.store.quota': 'Soft quota (GiB)',
    'reg.store.quotaHelp': 'Past 90% of it there is an alert; empty for none.', 'reg.store.testOK': 'It works: written, read and deleted.',
    'reg.store.saved': 'The blob store is kept.', 'reg.store.ofProject': 'Blob store',
    'reg.store.projectHelp': 'Where the project’s blobs go. The registry’s admins choose it.',
    'reg.store.moveHelp': 'A project with repositories stays where it is; an empty one moves.', 'reg.store.kept': 'Its blobs are kept in the blob store {0}.',
    reglogs: 'Access log', 'reg.tab.logs': 'Access log', 'reg.col.where': 'From', 'reg.col.client': 'Client',
    'reg.acc.hint': 'Who pulled, pushed, tagged and deleted which image: when, from where and with what. The scanner’s pulls are not here, nor those of an image’s parts, which come with it.',
    'reg.acc.allActions': 'All actions', 'reg.acc.period': 'Period', 'reg.acc.search': 'User, image, IP, client… (Enter)',
    'reg.acc.pull': 'pull', 'reg.acc.push': 'push', 'reg.acc.pull-denied': 'pull refused', 'reg.acc.tag': 'tagged', 'reg.acc.untag': 'untagged',
    'reg.acc.delete': 'deleted', 'reg.acc.repository-delete': 'repository deleted',
    'reg.acc.period.1h': 'Last hour', 'reg.acc.period.24h': 'Last 24 hours', 'reg.acc.period.7d': 'Last 7 days', 'reg.acc.period.30d': 'Last 30 days', 'reg.acc.period.90d': 'Last 90 days',
    'reg.acc.anonymous': 'anonymous', 'reg.acc.viaKartal': 'Kartal Gözü', 'reg.acc.through': 'through {0}',
    'reg.acc.count': '{0} shown', 'reg.acc.before': 'before {0}', 'reg.acc.older': 'Older', 'reg.acc.newest': 'Back to the newest',
    'reg.acc.none': 'Nothing in this period.',
    regrunning: 'Vulnerable images that run', 'reg.col.cluster': 'Cluster', 'reg.col.namespace': 'Namespace', 'reg.col.workload': 'Workload',
    'reg.col.pods': 'Pods', 'reg.col.image': 'Image', 'reg.col.unallowed': 'Critical, not allowed',
    'reg.unallowedHelp': 'Its critical vulnerabilities that its project does not allow: each such image that runs is an alert.',
    'reg.runningHint': 'The registry’s images that pods run, where you may look, with what their last scan found, the worst first.',
    'reg.noScannerRunning': 'The registry has no vulnerability scanner, so no image here was scanned.',
    'reg.noRunning': 'No pod you may see runs an image of the registry.', 'reg.onlyVulnerable': 'only those with critical or high vulnerabilities, or secrets',
    'reg.runningNote': 'A pod’s image is matched by the digest it was pulled by; by its tag only on this registry’s host, before it has one.',
    'reg.blockSeverity': 'Refuse pulls of images with vulnerabilities of', 'reg.blockNone': 'no severity: let every image be pulled',
    'reg.blockHelp': 'An image with a vulnerability of this severity or worse that the allowlist does not name cannot be pulled (images not scanned yet can). Careful: this stops the clusters pulling it too.',
    'reg.allowlist': 'Allowed vulnerabilities', 'reg.allowlistHelp': 'IDs that never refuse a pull, such as CVE-2026-1234, separated by commas or lines.',
    'reg.blocksPulls': '⛔ Pulls of images with {0} or worse vulnerabilities are refused.', 'reg.allowedCount': 'Allowed vulnerabilities: {0}.',
    'reg.blocked': 'pulls refused', 'reg.blockedHelp': 'Pulls of it are refused: {0} of its vulnerabilities are of the severity the project refuses, and not allowed.',
    'reg.allowedChip': 'allowed', 'reg.allow': 'Allow', 'reg.disallow': 'Stop allowing',
    'reg.allowedNow': '{0} is allowed in this project.', 'reg.disallowedNow': '{0} is no longer allowed.',
    'reg.replSummary': '{0} tags picked: {1} copied ({2}), {3} here already, {4} kept, {5} failed',
    'reg.replDrySummary': '{0} tags picked: {1} would be copied, {3} here already, {4} kept, {5} failed',
    'reg.item.copied': 'copied', 'reg.item.would copy': 'would copy', 'reg.item.kept': 'kept', 'reg.item.failed': 'failed', 'reg.item.present': 'here already',
    'reg.action.rule-add': 'rule added', 'reg.action.rule-change': 'rule changed', 'reg.action.rule-delete': 'rule deleted', 'reg.action.replicate': 'replicated',
    'reg.sourcesHint': 'Registries to copy images from: Harbor, Nexus, or any registry of the Distribution API (Docker Hub, GitLab, another of these). Their passwords are sealed, and never shown again.',
    'reg.col.name': 'Name', 'reg.col.url': 'Address', 'reg.col.username': 'User',
    'reg.kindSrc.harbor': 'Harbor', 'reg.kindSrc.nexus': 'Nexus', 'reg.kindSrc.registry': 'Docker registry (v2)', 'reg.sourceKind': 'Kind',
    'reg.sourceURLHelp': 'Harbor’s and other registries’ host, such as https://harbor.example.org; for Nexus, its own address, such as https://nexus.example.org.',
    'reg.sourceRepo': 'Docker repository', 'reg.sourceRepoHelp': 'The Nexus repository with the images; its Docker API is read below /repository/<name>/ (path based routing).',
    'reg.sourceUser': 'User name', 'reg.sourcePass': 'Password or token', 'reg.sourcePassKeep': 'unchanged',
    'reg.sourceCA': 'CA certificate (PEM)', 'reg.sourceCAHelp': 'When its certificate is from a private authority.',
    'reg.sourceInsecure': 'Skip checking its certificate (testing only)', 'reg.testSource': 'Test', 'reg.testing': 'Testing…',
    'reg.testOK': 'It answers ({0} s){1}', 'reg.testProjects': ', {0} projects', 'reg.sourceSaved': 'Source saved.',
    'reg.deleteSource': 'Delete', 'reg.deleteSourceConfirm': 'Delete the source {0}?', 'reg.sourceDeleted': 'Source deleted.',
    'reg.action.source-add': 'source added', 'reg.action.source-change': 'source changed', 'reg.action.source-delete': 'source deleted',
    'reg.retention': 'Retention', 'reg.job.retention': 'Retention', 'reg.retentionAllDry': 'Retention: dry run',
    'reg.retentionHint': 'Each rule picks artifacts and keeps some of them; what a rule picks and none keeps is deleted when retention runs (on its schedule, on the Jobs page). What runs in a cluster, and what has an immutable tag, stays.',
    'reg.noRetention': 'No rules: retention deletes nothing here.', 'reg.editRetention': 'Edit rules', 'reg.retentionDry': 'Dry run',
    'reg.retentionRun': 'Apply now', 'reg.retentionConfirm': 'Apply the retention rules of {0} now? What they pick and none keeps is deleted.',
    'reg.addRule': '+ Rule', 'reg.template': 'Template: the 5 latest and those newer than 180 days',
    'reg.rule.repos': 'Repositories', 'reg.rule.tags': 'Tags', 'reg.rule.untagged': 'and the untagged', 'reg.rule.keep': 'Keeps',
    'reg.keep.latestPushed': 'keeps the {0} latest pushed', 'reg.keep.latestPulled': 'keeps the {0} latest pulled',
    'reg.keep.pushedWithin': 'keeps those pushed in the last {0} days', 'reg.keep.pulledWithin': 'keeps those pulled in the last {0} days',
    'reg.keep.always': 'keeps them all',
    'reg.keepOpt.latestPushed': 'the latest pushed', 'reg.keepOpt.latestPulled': 'the latest pulled',
    'reg.keepOpt.pushedWithin': 'pushed within (days)', 'reg.keepOpt.pulledWithin': 'pulled within (days)', 'reg.keepOpt.always': 'all',
    'reg.rulePicks': '{0}, tagged {1}', 'reg.rulePicksUntagged': '{0}, untagged', 'reg.rulePicksBoth': '{0}, tagged {1} or untagged',
    'reg.allRepos': 'every repository', 'reg.rulesHelp': 'Patterns as for immutable tags: * is any run of characters (charts/*, v1.*), charts/** all below it, ** every repository or tag; an empty tag pattern picks the untagged only.',
    'reg.retentionSaved': 'Rules saved.', 'reg.retentionResult': 'Retention of {0}', 'reg.waitJob': 'Running…', 'reg.removedNone': 'Nothing to delete.',
    'reg.retentionSummary': '{0} picked, {1} kept, {2} protected (running or immutable), {3} deleted',
    'reg.retentionDrySummary': '{0} picked, {1} kept, {2} protected (running or immutable); {3} would be deleted',
    'reg.retentionUnknown': 'Clusters that said nothing now, taken at their last word: {0}',
    'reg.retentionNever': 'These clusters never said what they run, so nothing is deleted until they do (or are taken out of the server’s agents): {0}',
    'reg.deleteIndexNote': 'Its images go too, but for those with a tag of their own or another index that lists them.',
    'reg.jobsHint': 'Garbage collection deletes what no artifact uses, sparing what is newer than two hours for the pushes under way; the check reads every blob again. Schedules are read in {0}.',
    'reg.gcDry': 'Collect garbage: dry run', 'reg.gcNow': 'Collect garbage', 'reg.verifyNow': 'Check the blobs', 'reg.jobStarted': 'Started.',
    'reg.gcConfirm': 'Collect garbage now? What no artifact uses, older than two hours, is deleted for good.',
    'reg.schedules': 'Schedules', 'reg.scheduleOff': 'off', 'reg.dryRun': 'dry run', 'reg.bySchedule': 'schedule',
    'reg.noJobs': 'No job has run yet.', 'reg.col.job': 'Job', 'reg.col.cron': 'Schedule', 'reg.col.next': 'Next', 'reg.col.lastRun': 'Last run',
    'reg.col.by': 'By', 'reg.col.started': 'Started', 'reg.col.took': 'Took', 'reg.col.status': 'Status',
    'reg.state.running': 'running', 'reg.state.done': 'done', 'reg.state.failed': 'failed', 'reg.state.alarm': 'found problems',
    'reg.gcSummary': '{0} links and {1} blobs ({2}) collected, {3} uploads removed, {4} blobs spared',
    'reg.gcDrySummary': 'would collect {0} links and {1} blobs ({2}) and {3} uploads; {4} blobs spared',
    'reg.verifySummary': '{0} blobs ({1}) checked: {2} corrupt, {3} missing',
    'reg.verifyAlarm': '{0} blobs are not their digest any more, and {1} that artifacts use are gone: those artifacts do not pull.',
    'reg.editSchedule': 'Schedule of the {0}', 'reg.scheduleOn': 'Run on this schedule', 'reg.scheduleSaved': 'Schedule saved.',
    'reg.cronHelp': 'Five fields, minute hour day month weekday, in {0}: 0 3 * * * is every night at 03:00, 0 4 * * 0 every Sunday at 04:00; @daily and @weekly too.',
    'reg.action.gc': 'garbage collected', 'reg.action.verify': 'blobs checked', 'reg.action.schedule': 'schedule changed',
    dashboards: 'Dashboards', exAddToDash: 'Add to dashboard', exApplyPanel: 'Apply to the panel',
    exEditingPanel: 'Editing the queries of the panel “{0}” of the dashboard {1}. Variables have the values picked there.',
    dbHint: 'Saved pages of charts, numbers, tables and logs of the store and the data sources. Each panel shows what the person looking may see.',
    dbNew: 'New dashboard', dbImport: 'Import', dbCreate: 'Create', dbTitle: 'Title', dbDescription: 'Description', dbPanels: 'Panels',
    dbOwner: 'Made by', dbUpdated: 'Changed', dbNone: 'No dashboard yet.',
    dbNoneMaker: 'No dashboard yet. Make one, import one (Grafana’s JSON too), or add a chart from Explore.',
    dbAddPanel: 'Panel', dbSettings: 'Settings', dbExport: 'Export', dbCopy: 'Save a copy', dbCopyOf: '{0} (copy)', dbCopied: 'Copy saved.',
    dbEditHelp: 'Editing: drag a panel by its title to move it, by its lower right corner to resize it.', dbUnsaved: 'Not saved yet.',
    dbSaved: 'Dashboard saved.', dbConflictTitle: 'Changed meanwhile', dbConflictCopy: 'Save your version as a new dashboard?', dbSaveCopy: 'Save as new',
    dbDiscardTitle: 'Discard changes', dbDiscardConfirm: 'Your changes to this dashboard will be lost.', dbDiscard: 'Discard',
    dbRemove: 'Remove dashboard', dbRemoveTitle: 'Remove dashboard', dbRemoveConfirm: 'Remove the dashboard {0}, for everyone?', dbRemoved: 'Dashboard removed.',
    dbRemovePanel: 'Remove panel', dbRemovePanelConfirm: 'Remove the panel {0}?', dbTooMany: 'A dashboard has at most 60 panels.',
    dbEmpty: 'This dashboard has no panels yet.', dbEmptyEdit: 'Add a panel here, or add a chart from Explore.',
    dbAll: 'All', dbSearchValues: 'Search values', dbNoValues: 'No values in this range.',
    dbExplore: 'Explore', dbView: 'View large', dbDuplicate: 'Duplicate', dbResize: 'Drag to resize',
    dbNoQueries: 'No query yet.', dbNoData: 'No data', dbLogsOnly: 'A logs panel shows Elasticsearch queries in logs mode.',
    dbUntitled: 'untitled', dbPanelGone: 'That panel is no longer on the dashboard.',
    dbEditPanel: 'Edit panel', dbNewPanel: 'New panel', dbPanelTitle: 'Title', dbType: 'Type',
    'dbType.graph': 'Graph', 'dbType.stat': 'Number', 'dbType.table': 'Table', 'dbType.logs': 'Logs', 'dbType.text': 'Text',
    dbWidth: 'Width (of 12)', dbHeight: 'Height (rows)', dbReduce: 'Value',
    'dbReduce.last': 'last', 'dbReduce.now': 'now (nothing older)', 'dbReduce.mean': 'mean', 'dbReduce.max': 'maximum', 'dbReduce.min': 'minimum', 'dbReduce.sum': 'sum',
    dbWarn: 'Warning at', dbCrit: 'Critical at', dbText: 'Text',
    dbTextHelp: 'Lines starting with # are headings, with - list items; **bold**, `code` and [links](address) work.',
    dbQueries: 'Queries', dbInExplore: 'Edit the queries in Explore', dbESHint: 'its form is in Explore',
    dbRange: 'Range', dbRefresh: 'Refresh', dbVariables: 'Variables', dbAddVar: 'Add variable',
    dbVarHelp: 'Use them in queries as $name. Their values are a label’s, of the store’s or a Prometheus’s series; the series may use the variables before.',
    dbVarName: 'name', dbVarTitle: 'shown as', dbVarLabel: 'label', dbVarMatch: 'series, such as up{namespace="$ns"}', dbVarMulti: 'several', dbVarAll: 'All',
    dbVarBad: 'Variable names are letters, digits and _, each once, not starting with __; each needs a label name.', dbNeedTitle: 'Give the dashboard a title.',
    dbImportHelp: 'Paste a dashboard exported here, or a Grafana dashboard’s JSON: its PromQL panels, their sizes, units and thresholds, and its label_values variables are taken over.',
    dbImportPaste: 'Dashboard JSON', dbImportBad: 'This is not a dashboard: {0}', dbImportBig: 'The file is larger than 4 MiB.',
    dbImportSource: 'Grafana’s queries read', dbImportSourceHelp: 'The store has what Kartal Gözü collects; a Prometheus data source, all that Prometheus has.',
    dbImported: 'Dashboard imported.', dbImportedSkipped: 'Imported; {0} left out: {1}',
    dbJSON: 'JSON', dbSavedLeftOut: 'Saved; {0} left out: {1}',
    dbJSONHelp: 'The dashboard as Export gives it: change it here, or paste another one in its place, a Grafana dashboard’s JSON too. Saving replaces the dashboard, with the changes you made so far; a change someone saved meanwhile is not overwritten.',
    dbPanelJSON: 'Panel JSON', dbPanelJSONHelp: 'The panel as the dashboard keeps it. It goes into the dashboard being edited, and is saved with it.',
    dbJSONBad: 'This is not JSON: {0}', dbJSONField: 'The panel’s “{0}” is not valid.', dbJSONIgnored: 'Left out, not known: {0}',
    dbAddTitle: 'Add to a dashboard', dbWhich: 'Dashboard', dbNewOne: 'a new dashboard', dbNewTitle: 'Title of the new dashboard', dbAdded: 'Added to {0}.',
    dbHalf: 'half the width', dbFull: 'the whole width', dbThird: 'a third of it',
  },
  tr: {
    overview: 'Genel bakış', workloads: 'İş yükleri', pods: 'Podlar', services: 'Servisler',
    ingresses: 'Ingress’ler', configmaps: 'ConfigMap’ler', secrets: 'Secret’lar', volumeclaims: 'PVC’ler',
    jobs: 'Job’lar', cronjobs: 'CronJob’lar', events: 'Olaylar', nodes: 'Node’lar', resources: 'Tüm kaynaklar',
    deployments: 'Deployment’lar', statefulsets: 'StatefulSet’ler', daemonsets: 'DaemonSet’ler',
    helm: 'Helm release’leri', alerts: 'Uyarılar', audit: 'Denetim kaydı',
    releases: 'Sürümler', changes: 'Değişiklikler', onlyDifferences: 'Sadece farklar', 'col.app': 'Uygulama', 'col.what': 'Ne',
    'col.change': 'Değişiklik', 'col.by': 'Yapan', versionsHint: 'Her uygulamanın imajları, her cluster’da; sürümleri farklı olan satırlar işaretlenir.',
    changesHint: 'Agent’ların gördüğü değişiklikler ve (operatörler için) Kartal Gözü’nden yapılanlar. Bellekte tutulur: son 5000.',
    noChanges2: 'Henüz değişiklik görülmedi: sunucu açıldıktan sonraki ilk snapshot yalnızca başlangıç noktasıdır.',
    'what.created': 'oluşturuldu', 'what.deleted': 'silindi', 'what.image': 'yeni imaj', 'what.replicas': 'ölçeklendi',
    'what.template': 'pod şablonu değişti (yeniden başlatma ya da yeni ayar)', 'what.schedule': 'yeni zamanlama', 'what.cordoned': 'cordon edildi',
    'what.uncordoned': 'uncordon edildi', 'what.ready': 'yeniden hazır', 'what.not-ready': 'hazır değil', 'what.suspended': 'askıya alındı',
    'what.resumed': 'devam ettirildi', 'what.restart': 'yeniden başlatıldı', 'what.scale': 'ölçeklendi', 'what.rollback': 'geri alındı', 'what.delete': 'silindi',
    'what.cordon': 'cordon edildi', 'what.uncordon': 'uncordon edildi', 'what.suspend': 'askıya alındı', 'what.resume': 'devam ettirildi',
    'what.trigger': 'hemen çalıştırıldı', 'what.exec': 'komut çalıştırıldı', 'what.apply': 'YAML kaydedildi', 'tab.changes': 'Değişiklikler', allClusters: 'Tüm cluster’lar',
    drift: 'Son kubectl apply’dan beri değişenler', driftNone: 'Son kubectl apply ile aynı.', 'col.field': 'Alan',
    'col.applied': 'Uygulanan', 'col.now': 'Şu an', driftHint: 'Bunlar son kubectl apply’dan sonra değişti (kubectl edit, scale, başka bir araç); bir sonraki apply onları geri alır.',
    grpNetwork: 'Ağ', grpConfig: 'Yapılandırma', grpStorage: 'Depolama', grpCluster: 'Cluster',
    grpApps: 'Uygulamalar', grpOps: 'Operasyon',
    navSearch: 'Menüde ara…', navFavorites: 'Sık kullanılanlar', navFavAdd: 'Sık kullanılanlara ekle', navFavRemove: 'Sık kullanılanlardan çıkar',
    navCollapse: 'Bu grubu kapat', navExpand: 'Bu grubu aç', navNeedsAttention: '{0} tanesi ilgi bekliyor',
    sizing: 'Kaynak önerisi', rollouts: 'Dağıtımlar', probes: 'Probe’lar', netmap: 'Ağ haritası',
    logsearch: 'Arama', logpatterns: 'Desenler', logpods: 'Pod’lara göre', logsources: 'Kaynaklar',
    spaceLogs: 'Loglar', spaceLogsTitle: 'Loglar', spaceLogsHelp: 'Her pod’un ve cluster dışındaki sunucuların saklanan satırları: arama, desenler, pod’lara göre.',
    'lg.stored': 'Kayıtlı loglar', 'lg.storedHint': 'Bu pod’un log deposundaki son bir günlük satırları, önceki container’larınki de',
    'lg.placeholder': 'Satırlarda ara: kelimeler, "bir ifade", -hariç, /regex/, status=500', 'lg.text': 'Arama metni', 'lg.range': 'Zaman',
    'lg.last': 'Son {0}', 'lg.since': '{0} sonrası', 'lg.search': 'Ara', 'lg.live': 'Canlı', 'lg.liveHint': 'Yeni satırları geldikçe göster, iki saniyede bir', 'lg.liveRange': 'Canlı akış şimdiye kadar süren bir zamanı izler: son dakikalardan ya da saatlerden birini seçin',
    'lg.level.error': 'hata', 'lg.level.warn': 'uyarı', 'lg.level.info': 'bilgi', 'lg.level.debug': 'debug', 'lg.level.none': 'seviyesiz',
    'lg.filters': 'Filtreler', 'lg.findIn': '{0} içinde ara', 'lg.picked': '{0} seçili', 'lg.values': '{0} değer', 'lg.f.level': 'Seviye', 'lg.f.source': 'Kaynak', 'lg.f.namespace': 'Namespace', 'lg.f.workload': 'İş yükü', 'lg.f.pod': 'Pod',
    'lg.f.container': 'Container', 'lg.f.node': 'Node', 'lg.f.host': 'Sunucu', 'lg.f.file': 'Dosya',
    'lg.remove': 'Kaldır', 'lg.clear': 'Aramayı temizle', 'lg.syntax': 'Nasıl aranır',
    'lg.syn.words': 'ikisinin de geçtiği satırlar, ikincisi ifade olarak; büyük/küçük harf fark etmez', 'lg.syn.not': 'kelimenin geçmediği satırlar',
    'lg.syn.regex': 'düzenli ifade (regex)', 'lg.syn.field': 'JSON ya da logfmt bir satırın alanı, eşit ya da değil',
    'lg.syn.number': 'sayı olarak karşılaştırılan alanlar (1.5s, 1.5 sayılır)', 'lg.syn.match': 'bir ifadeye uyan alan',
    'lg.badQuery': 'Arama okunamadı',
    'lg.truncated': 'Bu arama okuyabileceği kadarını okudu: sayılar zamanın en yeni kısmına ait. Zamanı ya da etiketleri daraltın.',
    'lg.total': '{0} satır', 'lg.took': '{0} ms', 'lg.download': 'İndir', 'lg.none': 'Satır yok.', 'lg.older': 'Daha eski satırlar',
    'lg.lines': 'satır', 'lg.zoom': 'Bir çubuğa tıklayın, yalnızca onun zamanı aransın', 'lg.errors': 'hata satırı', 'lg.more': '{0} tane daha', 'lg.fewer': 'Daha az',
    'lg.byField': 'Bu alana göre ara', 'lg.onlyThis': 'Yalnızca bu satırlar', 'lg.copy': 'Kopyala', 'lg.context': 'Öncesi ve sonrası', 'lg.contextAgain': 'Yenile',
    'lg.patternCount': '{1} satırda {0} desen',
    'lg.patternsHint': 'Yalnızca sayıları, kimlikleri, adresleri ve tırnaklı değerleri farklı olan satırlar birlikte sayılır, en sık olan önce. Birine tıklayın, en yeni satırı görünsün.',
    'lg.count': 'Satır', 'lg.levels': 'Seviyeler', 'lg.pattern': 'Desen', 'lg.where': 'Nerede', 'lg.lastSeen': 'Son', 'lg.showLines': 'Satırlarını göster',
    'lg.streams': '{0} akış, {1} satır', 'lg.byLines': 'En çok satır', 'lg.byErrors': 'En çok hata', 'lg.byLast': 'En yeni',
    'lg.sources': 'Kaynaklar', 'lg.source': 'Kaynak', 'lg.kind': 'Tür', 'lg.perMinute': 'Dakikada satır', 'lg.sinceStart': 'Depo açıldığından beri',
    'lg.lastPush': 'Son gönderim', 'lg.dropped': 'Atılan', 'lg.droppedHint': 'Saklama süresinden eski satırlar; depo bunları almaz',
    'lg.kindCluster': 'cluster', 'lg.kindServers': 'sunucular', 'lg.notSince': 'depo açıldığından beri gelmedi',
    'lg.noSources': 'Henüz hiçbir kaynak satır göndermedi. kartal-logship’i (deploy/logship) KARTAL_LOGS_TOKENS’taki bir token’la kurun.',
    'lg.storage': 'Depolama', 'lg.used': 'Kullanılan', 'lg.streamCount': 'Akış', 'lg.oldest': 'En eski satır', 'lg.retention': 'Saklama', 'lg.days': '{0} gün',
    'lg.waiting': 'Bellekte, henüz yazılmamış', 'lg.addServer': 'Cluster dışındaki bir sunucu',
    'lg.addServerHint': 'kartal-logship bir sunucunun dosyalarını izleyip HTTPS ile gönderir: kartal-logs’un KARTAL_LOGS_TOKENS’ında ona ayrı bir kaynak verin ve bu ayarlarla çalıştırın (Windows’ta NSSM ile servis ya da zamanlanmış görev olarak).',
    'lg.tokenOf': 'kaynağın token’ı',
    'nm.colEntry': 'Giriş', 'nm.colRoute': 'Yönlendirme', 'nm.colService': 'Servis', 'nm.colBackend': 'Arkasında',
    'nm.kindEntry': 'giriş noktası', 'nm.kindClass': 'Ingress sınıfı', 'nm.kindAddress': 'adres',
    'nm.hint': 'Trafiğin pod’lara nasıl ulaştığı, soldan sağa: nereden girdiği (Traefik’in giriş noktaları, NodePort ve LoadBalancer servisleri), yönlendirmeler, servisler ve arkalarındakiler. Bir kutunun üstüne gelin ya da tıklayın, yolu görünsün. Kırmızı hiçbir şeyin geçmediği, sarı bir kısmının geçmediği yerdir.',
    'nm.outbound': 'Kubernetes hangi pod’un hangi veritabanına bağlandığını kaydetmez: yalnızca tanımlı olanlar görünür; ExternalName servisleri, adresleri elle verilmiş servisler ve TCP yönlendirmeleri gibi. Veritabanları portlarından tahmin edilir.',
    'nm.noEndpoints': 'Bu cluster’ın agent’ı servislerin arkasında ne olduğunu bildirmiyor: bu sayfadan eski, ya da deploy/agent/rbac.yaml’daki EndpointSlice izni yok. Harita servislerde biter.',
    'nm.noTraefik': 'Argümanlarında giriş noktaları yazan bir Traefik bulunamadı (ya da görmediğiniz bir namespace’te); yönlendirmeler giriş noktalarına göre denetlenmiyor.',
    'nm.broken': '{0} kopuk', 'nm.toLook': '{0} bakılacak', 'nm.allFine': 'Her yönlendirme hazır bir pod’a ulaşıyor',
    'nm.empty': 'Çizilecek bir şey yok: burada yönlendirme ya da servis yok.', 'nm.counts': '{0} yönlendirme · {1} servis',
    'nm.shown': '{1} ad alanından ilk {0} tanesi çizildi.', 'nm.more': '…ve {0} tane daha', 'nm.default': '(varsayılan)', 'nm.dbGuess': 'Veritabanı, portundan tahmin', 'nm.middleware': 'Middleware',
    'nm.defaultBackend': 'varsayılan backend', 'nm.defaultBackendHelp': 'Ingress’in varsayılan backend’i: hiçbir kuralın almadığını alır.',
    'nmf.address': 'port {0}', 'nmf.addressUnknown': 'portu bilinmiyor', 'nmf.allEntryPoints': 'tüm giriş noktaları',
    'nmf.traefik': 'Traefik {0}', 'nmf.hostPort': '{1} üzerinde hostPort {0}', 'nmf.hostNetwork': '{1} node’unun kendi {0} portu (hostNetwork)', 'nmf.viaLoadBalancer': 'LoadBalancer {0}: {1}',
    'nmf.viaNodePort': 'NodePort {0}: her node’un {1} portu', 'nmf.viaService': 'Servis {0}:{1}', 'nmf.watches': 'yalnızca {0} yönlendirmeleri',
    'nmf.passthrough': 'TLS olduğu gibi geçer', 'nmf.tlsSecret': 'TLS: {0}', 'nmf.certResolver': 'TLS {0} ile',
    'nmf.tlsDefault': 'TLS, varsayılan sertifika', 'nmf.class': 'sınıf {0}', 'nmf.type': '{0}', 'nmf.externalName': '{0} adını gösterir',
    'nmf.headless': 'headless', 'nmf.clusterIP': '{0}', 'nmf.noSelector': 'selector yok: adresler elle verilmiş',
    'nmf.pods': '{0}/{1} pod hazır', 'nmf.nodes': '{0} üzerinde', 'nmf.ports': 'port {0}', 'nmf.hidden': 'görmediğiniz bir namespace’te',
    'nmp.noRules': 'Hiç kuralı yok.', 'nmp.noTarget': 'Trafiği hiçbir yere göndermiyor.', 'nmp.noService': '{0} servisi yok.',
    'nmp.noPort': '{0} servisinin {1} portu yok.', 'nmp.noPortNamed': '{0} servisinin hangi portu olduğunu söylemiyor; servisin birden çok portu var.',
    'nmp.notWatched': 'Hiçbir Traefik {0} yönlendirmelerini almıyor.', 'nmp.notWatchedBy': '{0} giriş noktası {1} Traefik’inin; o {2} yönlendirmelerini almıyor.',
    'nmp.unknownEntryPoint': 'Hiçbir Traefik’te {0} giriş noktası yok.', 'nmp.missing': 'Cluster’da yok.',
    'nmp.lbPending': 'Henüz adres verilmedi.', 'nmp.noEndpoints': 'Selector’ı hiçbir pod’la eşleşmiyor.', 'nmp.noAddresses': 'Arkasında adres verilmemiş.',
    'nmp.noneReady': '{0} pod’unun hiçbiri hazır değil.', 'nmp.someNotReady': '{1} pod’undan {0} tanesi hazır.',
    'nmp.noPodReady': 'Hiçbir pod hazır değil.', 'nmp.podsNotReady': '{1} pod’dan {0} tanesi hazır.', 'nmp.podNotReady': 'Hazır değil.',
    prHint: 'Her iş yükünün container’ları ve probe’ları. Readiness probe’u olmayan pod, cevap veremeden trafik alır; bu her deploy’da olur. Liveness probe’u olmayan pod takılırsa yeniden başlatılmaz. Startup probe’u, yavaş açılan bir uygulama açılana kadar diğerlerini bekletir.',
    prReadiness: 'readiness', prLiveness: 'liveness', prStartup: 'startup', prContainer: 'Container',
    prMissing: '{0} iş yükünde readiness, {1} iş yükünde liveness probe’u yok', prAllFine: 'Her container’ın readiness ve liveness probe’u var.',
    prOld: 'Bu cluster’ın agent’ı probe’ları bildirmiyor; güncellenene kadar {0} iş yükü listede yok.',
    'sz.none': 'yok', szNoMetrics: 'Bu cluster kullanım bildirmiyor (metrics-server yok): öneri yapılamaz.',
    szRisky: '{0} iş yükü risk altında', szNoRisk: 'risk altında iş yükü yok', szFree: '{0} CPU ve {1} bellek geri verilebilir',
    szLearning: '{0} henüz öğreniliyor',
    szHint: 'Her iş yükünün pod’larının dakika dakika kullanımı, en çok 7 gün ({0}). Öneri: istek, 95. yüzdelik artı %10 (CPU) ya da %15 (bellek); bellek limiti en yüksek kullanımın %30 üstü; CPU limiti yalnızca şu an limiti olanlara.',
    szKept: 'metrik deposunun yanında saklanır', szMemory: 'bellekte tutulur: yeniden başlatınca sıfırlanır',
    'sz.col.namespace': 'Namespace', 'sz.col.workload': 'İş yükü', 'sz.col.cpu': 'CPU', 'sz.col.memory': 'Bellek', 'sz.col.issues': 'Durum',
    szPods: '{0} pod', 'sz.request': 'istek', 'sz.limit': 'limit', szUse: 'kullanım: p95 {0} · en çok {1}',
    'sz.oom': 'bellekten öldürüldü', 'sz.memory-near-limit': 'bellek limitine yakın', 'sz.no-requests': 'istek yok',
    'sz.memory-under': 'bellek isteği az', 'sz.cpu-near-limit': 'CPU kısılıyor', 'sz.cpu-under': 'CPU isteği az',
    'sz.memory-over': 'bellek isteği fazla', 'sz.cpu-over': 'CPU isteği fazla', 'sz.little-data': 'öğreniliyor',
    szSince: '{0} süredir izleniyor', szCopy: 'YAML kopyala', szAllFine: 'Değişiklik gereken iş yükü yok.', szNothing: 'Burada iş yükü yok.',
    szPerPod: 'Değerler pod başınadır. Birden çok container’lı pod’da bunları container’lar arasında paylaştırın.',
    'ro.done': '{0} içinde çıktı', 'ro.wasStuck': 'takılmıştı', 'ro.progressing': '{0} · {1}/{2} hazır', 'ro.stuck': '{0} süredir takılı · {1}/{2} hazır', 'ro.outdated': '{0} pod hâlâ eski sürümde',
    'ro.replaced': 'yerine daha yeni sürüm geldi', 'ro.deleted': 'iş yükü silindi',
    'ro.manual': 'OnDelete ya da partition: yeni pod’lar eskiler elle silindikçe gelir',
    'ro.paused': 'Duraklatılmış: yeni pod’lar biri devam ettirince gelir',
    roNone: 'Henüz dağıtım görülmedi. Sunucu her yeni sürümü onu gösteren ilk snapshot’tan izler; açılıştan sonraki ilk snapshot yalnızca başlangıçtır.',
    'ro.col.started': 'Başladı', 'ro.col.namespace': 'Namespace', 'ro.col.workload': 'İş yükü', 'ro.col.version': 'Sürüm',
    'ro.col.state': 'Dağıtım', 'ro.col.by': 'Yapan', 'ro.template': 'yeni pod’lar', 'ro.new': 'yeni:',
    roHint: 'Her replika yeni sürümü çalıştırıp hazır olduğunda dağıtım biter; 10 dakika içinde bitmezse takılmış sayılır ve uyarı üretir. Bellekte tutulur: son 2000.',
    hostsTitle: 'TLS ile sunulan host’lar',
    hostsHint: 'Ingress’lerin ve Traefik IngressRoute’larının host’ları ve cluster’ın söyleyebildiği kadarıyla onları sunan sertifika: adı verilen Secret ya da adları host’u kapsayan bir sertifika. Bir resolver’dan ya da load balancer’dan gelen sertifikayı yalnızca URL kontrolü görür.',
    'hosts.col.host': 'Host', 'hosts.col.servedBy': 'Sunan', 'hosts.col.certificate': 'Sertifika', 'hosts.col.expires': 'Bitiş',
    'hosts.col.urlCheck': 'URL kontrolü', 'hosts.secret': '(adıyla)', 'hosts.names': '(adı kapsıyor)',
    hostsResolver: '{0} resolver’ından', hostsUnknown: 'cluster’da yok', hostsAddCheck: 'Kontrol ekle',
    placement: 'Yerleşim', netcheck: 'Bağlantı testi', 'what.net-check': 'bağlantı testi',
    placeKey: 'Node gruplama etiketi', placeSystem: 'kube-* namespace’leri', placeSummary: '{0} namespace karışık · {1} iş yükü yerinin dışında',
    placeLooseCount: '{0} sabitlenmemiş',
    placeHint: 'Node’lar {0} etiketine göre gruplanır. Bir namespace tek gruba bağlı kalmalı: pod’ları namespace’inin grubu dışında çalışan iş yükleri işaretlenir; nodeSelector ya da affinity ile grup istemeyenler de, çünkü zamanlayıcı onları her yere koyabilir.',
    placeNoLabel: '{0} etiketi yok', placeNodes: '{0} node', placeNamespaces: 'Namespace’ler', placeWhere: 'Pod’ların yeri', placeMixed: 'karışık',
    placeWorkload: 'İş yükü', placePinned: 'İstediği', placeAffinity: 'node affinity', placeLoose: 'her yer',
    placeOff: '{0} pod {1} dışında', placeLooseHint: 'nodeSelector’da {0} yok', placeNsFine: 'Her namespace tek gruba bağlı.',
    placeWlFine: 'Her iş yükü namespace’inin grubunda ve bunu istiyor.',
    placeNoKeys: 'Node’larda gruplanacak etiket yok (env=test gibi). Önce node’ları etiketleyin, sonra iş yüklerini nodeSelector ile sabitleyin.',
    ncTargets: 'Denenecek adresler', ncTargetsHelp: 'host:port, her satıra bir tane (en çok 32). Yalnızca TCP bağlantısı açılıp kapatılır; veri gönderilmez.',
    ncFrom: 'Nereden', ncAgent: 'Agent pod’u', ncAllNodes: 'Tüm node’lar', ncNoNodes: 'Hiçbiri',
    ncNodesHelp: 'Seçilen her node’da kısa ömürlü bir pod açılır; bağlantıları node’dan her pod’unki gibi çıkar. Pod’lar sonra silinir.',
    ncRun: 'Dene', ncCopy: 'Metin olarak kopyala', ncResults: 'Sonuçlar', ncTarget: 'Adres',
    ncWaiting: '{0} node bekleniyor: pod’lar açılıyor (ilk seferde imaj çekilir).',
    ncLegend: 'zaman aşımı: yanıt yok, büyük olasılıkla bir firewall düşürüyor · reddedildi: sunucu yanıt verdi ama portta dinleyen yok · DNS: ad orada çözülemedi.',
    ncNoAnswer: 'yanıt yok', ncNoTargets: 'Denenecek en az bir host:port yazın.', ncChooseFrom: 'Nereden deneneceğini seçin: agent pod’u, node’lar ya da ikisi.',
    ncOff: 'Bu cluster’ın agent’ı bağlantı testi yapmıyor. KARTAL_NETWORK_CHECKS’i "true" yapın ve deploy/agent/rbac-network-checks.yaml’ı uygulayın.',
    'nc.ok': 'açık', 'nc.timeout': 'zaman aşımı', 'nc.refused': 'reddedildi', 'nc.dns': 'DNS', 'nc.unreachable': 'yol yok', 'nc.error': 'hata',
    security: 'Güvenlik taraması',
    secOff: 'Bu cluster’ın agent’ı güvenlik taraması yapmıyor. Deployment’ında KARTAL_SECURITY_SCAN’i "true" yapın; rol ve bağlama (binding) kontrolleri için deploy/agent/rbac-security.yaml’ı da uygulayın.',
    secHint: 'İş yüklerinin nasıl kurulduğu (node’larına neler yapabildikleri, hangi kullanıcıyla çalıştıkları), açıkta tutulan parola ve token’lar, cluster dışından nelere erişilebildiği ve rollerin kime ne verdiği. Agent yalnızca Kubernetes API’sini okur: konteynerlerde hiçbir şey çalıştırılmaz. Gizli bilgiler cluster’dan çıkmadan maskelenir: burada kimse onları tam görmez.',
    secScan: 'Şimdi tara', secScanning: '{1} başlatılan tarama {0} sürüyor…', secStarted: 'Tarama başladı. Cluster’ın büyüklüğüne göre birkaç saniyeden birkaç dakikaya kadar sürer.',
    secNever: 'Henüz taranmadı.', secScanned: '{0} önce {1} tarandı', secBy: '{0} tarafından', secBySchedule: 'zamanlayıcıyla', secTook: '{0} sürdü',
    secFailed: '{0} önce başlayan son tarama başarısız oldu: {1}', secEvery: 'Sunucu bu cluster’ı {0} arayla kendiliğinden tarar.',
    secEveryOff: 'Sunucu yalnızca istenince tarar (KARTAL_SECURITY_SCAN_EVERY kapalı).',
    secLooked: 'Bakılan: {0}', 'secLooked.pods': '{0} pod', 'secLooked.workloads': '{0} iş yükü', 'secLooked.configMaps': '{0} ConfigMap',
    'secLooked.services': '{0} Service', 'secLooked.ingresses': '{0} Ingress', 'secLooked.namespaces': '{0} namespace', 'secLooked.roleBindings': '{0} rol bağlaması',
    secChecks: 'Kontroller', secAllChecks: 'Tüm kontroller', secAll: 'Tümü', secShowSystem: 'Cluster’ın kendi bileşenlerini göster', secShowAccepted: 'Kabul edilenleri göster',
    secShowSystemHelp: 'kube-system ve benzerleri: cluster’ın kendi bileşenleri çoğu zaman uygulamaların sahip olmaması gerekenlere ihtiyaç duyar.',
    secHidden: 'Gösterilmeyen: {0}.', secHiddenSystem: 'cluster’ın kendi bileşenlerinden {0}', secHiddenAccepted: 'kabul edilen {0}', secNothing: '✓ Tarama bir şey bulmadı.', secNothingShown: 'Bu filtrelerle gösterilecek bir şey yok.',
    'sec.col.severity': 'Önem', 'sec.col.where': 'Nerede', 'sec.col.finding': 'Bulgu', 'sec.col.count': 'Bulunan',
    'sec.col.scope': 'Ne', 'sec.col.reason': 'Neden', 'sec.col.by': 'Kim', 'sec.col.until': 'Ne zamana kadar',
    secLine: '{0}. satır', secContainer: '{0} konteyneri', secWindows: 'Windows', secSystemBadge: 'cluster’ın kendi', secAcceptedBadge: 'kabul edildi',
    secFingerprint: 'Değerin parmak izi: aynı değerin parmak izi de aynıdır, burada da diğer bulgularda da.',
    secMore: '{1} bulgudan {0} tanesi gösteriliyor: listeyi filtrelerle ya da aramayla daraltın.', secTruncated: 'Bir rapora sığandan fazlası bulundu: en az önemli bulgular dışarıda kaldı.',
    secSkipped: 'Kontrol edilemeyenler', 'secDetail.unless the image sets a user': 'imaj bir kullanıcı belirlemiyorsa',
    secAccept: 'Kabul et', secAcceptTitle: 'Bulguyu kabul et',
    secAcceptHelp: 'Kabul edilen bulgu listede işaretli olarak kalır ve alarm üretmez. Sonra okuyacak kişi için nedenini yazın.',
    secScope: 'Kabul edilen', secScopeExact: 'yalnızca bu bulgu ({0})', secScopeObject: '{0} için bu kontrol', secScopeNamespace: '{0} namespace’inde bu kontrol',
    secScopeCluster: 'tüm cluster’da bu kontrol', secReason: 'Neden', secReasonHint: 'örneğin: GPU sürücüsü bunu gerektiriyor', secUntil: 'Ne zamana kadar',
    secUntilHelp: 'Boş: kaldırılana kadar.', secForever: 'kaldırılana kadar', secAcceptSaved: 'Kabul edildi.', secNeedReason: 'Neden kabul edildiğini yazın.',
    secAccepted: 'Kabul edilenler ({0})', secUnaccept: 'Kaldır', secUnacceptTitle: 'Kabulü kaldır',
    secUnacceptConfirm: 'Kapsadığı bulgular yeniden sayılır ve alarm üretebilir.', secUnaccepted: 'Kaldırıldı.',
    secNotKept: 'Kabul edilen bulgular yalnızca bellekte tutuluyor: sunucu yeniden başlarsa unutulur.',
    'sec.privileged': 'Ayrıcalıklı konteyner', 'sec.host-process': 'Windows HostProcess konteyneri',
    'sec.host-pid': 'Node’un süreç kimliklerini paylaşıyor (hostPID)', 'sec.host-ipc': 'Node’un IPC’sini paylaşıyor (hostIPC)',
    'sec.host-network': 'Node’un ağını kullanıyor (hostNetwork)', 'sec.host-path': 'Node’un bir dizinini bağlıyor (hostPath)',
    'sec.host-port': 'Node’un bir portunu alıyor (hostPort)', 'sec.capabilities': 'Tehlikeli yetenek (capability) eklenmiş', 'sec.proc-mount': 'Maskelenmemiş /proc',
    'sec.unsafe-sysctl': 'Güvensiz çekirdek ayarı (sysctl)', 'sec.runs-as-root': 'Root olarak çalışıyor', 'sec.runs-as-administrator': 'ContainerAdministrator olarak çalışıyor',
    'sec.privilege-escalation': 'Yetki yükseltmeye izin var', 'sec.seccomp-unconfined': 'Seccomp kapalı', 'sec.apparmor-unconfined': 'AppArmor kapalı',
    'sec.seccomp-not-set': 'Seccomp profili yok', 'sec.capabilities-not-dropped': 'Yetenekler (capabilities) bırakılmamış', 'sec.writable-filesystem': 'Yazılabilir kök dosya sistemi',
    'sec.latest-image': 'Sabit sürümsüz imaj', 'sec.debug-mode': 'Geliştirme ya da hata ayıklama modu',
    'sec.secret-in-env': 'Ortam değişkeninde gizli bilgi', 'sec.secret-in-args': 'Komut satırında gizli bilgi', 'sec.secret-in-configmap': 'ConfigMap’te gizli bilgi',
    'sec.external-ips': 'externalIPs’li Service', 'sec.exposed-service': 'Cluster dışından erişilebiliyor', 'sec.ingress-without-tls': 'TLS’siz Ingress host’u',
    'sec.no-network-policy': 'NetworkPolicy’si olmayan namespace', 'sec.no-pod-security': 'Pod Security seviyesi olmayan namespace',
    'sec.anonymous-access': 'Anonim kullanıcılara verilmiş rol', 'sec.cluster-admin': 'cluster-admin verilmiş', 'sec.powerful-workload': 'Güçlü servis hesaplı iş yükü',
    'secHelp.privileged': 'Ayrıcalıklı bir konteyner node’unda her şeyi yapabilir: diğer konteynerlerin dosyalarını ve gizli bilgilerini okur, çekirdek modülü yükler, node’u ele geçirir. securityContext.privileged’ı kaldırın; yalnızca gereken yetenekleri (capabilities) ekleyin.',
    'secHelp.host-process': 'HostProcess konteyneri Windows node’unun kendi süreci olarak, konteyner yalıtımı olmadan çalışır. Bunu node ajanlarına bırakın; uygulamalara normal bir Windows konteyneri verin.',
    'secHelp.host-pid': 'Node’un süreç kimlikleriyle konteyner node’daki her süreci görür; onlara sinyal gönderebilir, onları izleyebilir ve ortam değişkenlerini okuyabilir. hostPID’i kaldırın.',
    'secHelp.host-ipc': 'Node’un IPC’siyle konteyner node’daki diğer süreçlerin paylaşılan belleğini okuyabilir. hostIPC’yi kaldırın.',
    'secHelp.host-network': 'Node’un ağında konteyner node’un adreslerinde dinler, trafiğini görür ve NetworkPolicy’ler onu tutmaz. hostNetwork’ü kaldırın; ona bir Service ile ulaşın.',
    'secHelp.host-path': 'Node’un bir dizini konteynerin node’un dosyalarını okumasına, çoğu zaman değiştirmesine izin verir; konteyner çalışma ortamının soketi ya da / konteynerden dışarı çıkış yoludur. Yerine bir Kubernetes birimi kullanın: emptyDir, PersistentVolumeClaim, ConfigMap.',
    'secHelp.host-port': 'hostPort, Service’leri ve NetworkPolicy’leri atlayarak node’un kendi adresinde bir port açar. Konteynere bunun yerine bir Service ile ulaşın.',
    'secHelp.capabilities': 'SYS_ADMIN, NET_ADMIN ya da SYS_PTRACE gibi yetenekler konteynere node’un çekirdeği üzerinde root’un gücünün çoğunu verir. ALL’ı bırakın (drop), yalnızca gerekeni geri ekleyin, örneğin NET_BIND_SERVICE.',
    'secHelp.proc-mount': 'Maskelenmemiş /proc node’un çekirdek ayarlarını gösterir ve konteynerin bazılarını değiştirmesine izin verir. procMount’u Default bırakın.',
    'secHelp.unsafe-sysctl': 'Kubernetes bu çekirdek ayarını güvenli saymaz: pod’un dışına, node’a ve diğer pod’larına uzanır. Kaldırın ya da node’da ayarlayın.',
    'secHelp.runs-as-root': 'Konteynerinde root olarak çalışan bir süreç, dışarı kaçarsa node’da da root’tur. runAsNonRoot: true ve bir runAsUser verin (.NET 8 ve sonrası imajlarda app kullanıcısı vardır, UID 1654; birçok başka imajda da benzeri bulunur).',
    'secHelp.runs-as-administrator': 'ContainerAdministrator, Windows konteynerinin yöneticisidir. securityContext.windowsOptions.runAsUserName: ContainerUser verin.',
    'secHelp.privilege-escalation': 'allowPrivilegeEscalation false olmadıkça bir süreç setuid programlarla başladığından fazla yetki kazanabilir. false yapın.',
    'secHelp.seccomp-unconfined': 'Seccomp konteynerin yapabileceği çekirdek çağrılarını sınırlar; Unconfined bunu kapatır. RuntimeDefault kullanın.',
    'secHelp.apparmor-unconfined': 'AppArmor konteynerin node’unda erişebileceklerini sınırlar; unconfined bunu kapatır. Çalışma ortamının varsayılan profilini kullanın.',
    'secHelp.seccomp-not-set': 'Seccomp profili olmadan konteyner her çekirdek çağrısını yapabilir; çoğuna hiç ihtiyacı yoktur. Pod için seccompProfile.type: RuntimeDefault verin.',
    'secHelp.capabilities-not-dropped': 'Konteynerler varsayılan olarak bir yetenek kümesi alır; örneğin NET_RAW sahte ağ paketi üretmelerine izin verir. ALL’ı bırakın, yalnızca gerekeni geri ekleyin.',
    'secHelp.writable-filesystem': 'Kendi dosyalarına yazabilen bir konteyner, saldırganın programlarını değiştirmesine ve geride araç bırakmasına izin verir. readOnlyRootFilesystem: true verin; yazdıkları için bir emptyDir bağlayın (/tmp; ASP.NET Core için veri koruma anahtarları da).',
    'secHelp.latest-image': 'Sabit sürümü olmayan bir imaj (:latest ya da etiketsiz) aynı adla değişebilir: neyin çalıştığı bilinmez, iki node farklı sürüm çalıştırabilir. Bir sürüme, daha iyisi bir digest’e sabitleyin.',
    'secHelp.debug-mode': 'Geliştirme ya da hata ayıklama ayarı hataları yığın izi ve yapılandırmayla birlikte, onlara yol açan herkese gösterir: ASP.NET Core’un geliştirici hata sayfası, Flask’ın ya da Django’nun kod da çalıştırabilen hata ayıklayıcıları. Ortamı Production yapın.',
    'secHelp.secret-in-env': 'Pod’un ortamına yazılmış bir parola ya da token onun tanımındadır: iş yükünü, sürümlerini ya da olaylarını okuyabilen herkes onu da okur. Bir Secret’a koyun ve valueFrom.secretKeyRef ile verin; görüldüğü için değerini de değiştirin.',
    'secHelp.secret-in-args': 'Komut satırındaki bir parola ya da token pod’un tanımında ve node’un süreç listesinde görünür. Bir Secret’tan, dosya ya da ortam değişkeni olarak okuyun.',
    'secHelp.secret-in-configmap': 'ConfigMap’ler gizli bilgi için değildir: namespace’in yapılandırmasını okuyabilen herkes okur, çoğu zaman Git’te de durur. Bir Secret’a taşıyın (appsettings.json için: Secret’tan gelen ConnectionStrings__Db gibi bir ortam değişkeni dosyadakini ezer) ve değerini değiştirin.',
    'secHelp.external-ips': 'externalIPs’li bir Service bu adreslerin trafiğini her node’da alır: Service oluşturabilen biri başkasının adresini böyle ele geçirebilir (CVE-2020-8554). LoadBalancer ya da Ingress kullanın; externalIPs’i bir admission kuralıyla reddedin.',
    'secHelp.exposed-service': 'NodePort ya da yük dengeleyiciyle cluster dışından erişilebiliyor. Bunun istendiğinden emin olun; yük dengeleyiciyi loadBalancerSourceRanges ile sınırlayın.',
    'secHelp.ingress-without-tls': 'Bu host’lar düz HTTP ile sunuluyor: kullanıcıların gönderdikleri, parolalar ve oturum çerezleri dahil, ağda okunabilir halde gider. Sertifikalı bir tls bölümü ekleyin (cert-manager üretebilir).',
    'secHelp.no-network-policy': 'NetworkPolicy olmadan cluster’daki her pod bu namespace’in pod’larına ulaşabilir, onlar da her yere. Yalnızca gelmesi gerekeni içeri alan bir kural ekleyin.',
    'secHelp.no-pod-security': 'Pod Security seviyesi olmadan bu namespace’teki bir pod’un ayrıcalıklı olmasını ya da node’un dosyalarını bağlamasını engelleyen bir şey yok. Namespace’i pod-security.kubernetes.io/enforce=baseline ile etiketleyin (iş yükleri izin veriyorsa restricted).',
    'secHelp.anonymous-access': 'Bu rol oturum açmamış kullanıcılara verilmiş: API sunucusuna ulaşabilen herkes ona sahip. Bağlamayı (binding) kaldırın.',
    'secHelp.cluster-admin': 'cluster-admin her namespace’te her şeyi yapabilir. Kişilere ve servis hesaplarına yaptıkları işe uyan roller verin.',
    'secHelp.powerful-workload': 'Bu iş yükünün pod’ları çok şey yapabilen bir servis hesabının token’ını taşıyor: konteynerlerinden birini ele geçiren de o kadarını yapabilir. Hesaba daha küçük bir rol verin; API’yi çağırmıyorsa automountServiceAccountToken: false yapın.',
    appscan: 'Uygulama taraması',
    appHint: 'Uygulamaya bir tarayıcı gibi bakar: başlıkları, çerezleri ve sertifikası, açıkta bırakılmış dosyalar, sayfalarındaki gizli bilgiler ve kişisel veriler; kullanıcı token’larıyla da oturum açmadan neyi yanıtladığı. Kümenin agent’ı üzerinden, saniyede birkaç istekle.',
    appOff: 'Bu kümenin agent’ı uygulama taramıyor: izin vermek için agent’ta KARTAL_APP_SCAN=true ayarlayın.',
    appAdd: 'Uygulama ekle', appNewTitle: 'Taranacak uygulama ekle', appEditTitle: 'Uygulamayı değiştir', appSave: 'Kaydet',
    appSaved: 'Kaydedildi.', appRemoved: 'Kaldırıldı.', appRemove: 'Kaldır', appRemoveTitle: 'Uygulamayı kaldır',
    appRemoveConfirm: 'Bulguları ve kullanıcılarının token’ları unutulur.',
    appStarted: 'Tarama başladı: birkaç dakika sürebilir.', appScanBtn: 'Tara', appEditBtn: 'Değiştir',
    appNone: 'Henüz uygulama yok: taramak için bir tane ekleyin.',
    'app.col.name': 'Uygulama', 'app.col.where': 'Adres', 'app.col.users': 'Kullanıcılar', 'app.col.last': 'Son tarama', 'app.col.found': 'Bulunan',
    appAnyone: 'yalnızca herkes', appNoToken: 'token yok', appActiveBadge: 'aktif', appEvery: 'her {0}', appManual: 'elle',
    appRunning: 'taranıyor', appNever: 'Henüz taranmadı.', appClean: 'bir şey bulunmadı',
    appKind: 'Erişim', 'appKind.service': 'Service', 'appKind.pod': 'Pod', 'appKind.url': 'Adres (URL)',
    appName: 'Ad', appNameHelp: 'Harf, rakam, . _ -', appURL: 'Adres', appNamespace: 'Namespace',
    'appObject.service': 'Service', 'appObject.pod': 'Pod', appPort: 'Port', appHTTPS: 'HTTPS konuşuyor',
    appPaths: 'Başlanacak yollar', appPathsHelp: 'Satır başına bir tane, en çok 100; tarama bağlantıları, robots.txt, sitemap.xml ve OpenAPI belgelerini de izler.',
    appExclude: 'Dokunulmayacak yollar', appExcludeHelp: 'Satır başına bir tane, en çok 50; logout ya da delete gibi kelimeler içeren adresler hiç istenmez.',
    appUsers: 'Kullanıcılar', appUsersHelp: 'En çok 5 kullanıcı: token’ın gittiği başlık ve iki noktasından sonraki her şey (Authorization ve Bearer eyJ…, ya da Cookie ve session=…); Authorization’a yalnız token verilirse başına Bearer eklenir. Test kullanıcıları kullanın: tarama onların görebildiğini ister. Token’lar sunucuda saklanır ve bir daha gösterilmez.',
    appUserName: 'Kullanıcı', appHeader: 'Başlık', appToken: 'Token', appKeep: 'saklı; boş bırakın', appAddUser: 'Kullanıcı ekle',
    appTokenExpired: 'token’ın süresi {0} önce doldu', appTokenBeforeNext: 'token {0} sonra bitiyor, sonraki taramadan önce', appTokenEnds: 'token {0} sonra bitiyor',
    appSavedTokenShort: 'Kaydedildi. {0} kullanıcısının token’ı {1} sonra bitiyor: hemen tarayın ya da daha uzun süreli bir token verin.',
    appSavedTokenExpired: 'Kaydedildi. {0} kullanıcısının token’ının süresi dolmuş: yenisini verin ve hemen ardından tarayın.',
    appActive: 'Aktif kontroller',
    appActiveHelp: 'Uygulamaya zararsız test değerleri de gönderir: değiştirilmiş ya da imzasız bir token, uydurma bir etiket, bir tırnak, yönlendirilecek dış bir adres, adreste token (uygulama bunu loglayabilir). Yalnızca bu şekilde test etme izniniz olan uygulamalar için.',
    appMaxRequests: 'En çok istek', appPerSecond: 'Saniyede istek', appEveryHours: 'Sıklık (saat)', appEveryHelp: '0: yalnızca elle',
    appFindingsOf: '{0} bulguları', appScanning: '{0} önceden beri taranıyor{1}.',
    appLooked: '{0} istek, {1} adres, {2} içinde.', appNothing: 'Tarama bir şey bulmadı.',
    appWhole: 'uygulamanın tamamı', appCount: 've buna benzer {0} adres', appAs: '{0} olarak',
    appScopePath: 'bu uygulamanın {0} yolunda', appScopeApp: '{0} uygulamasının bu kontroldeki tümü', appScopeAll: 'her yerde, kümenin tüm uygulamalarında',
    'appCheck.app-no-https': 'Düz HTTP ile sunuluyor',
    'appCheck.app-http-not-redirected': 'Düz HTTP, HTTPS’e yönlendirilmiyor',
    'appCheck.app-no-hsts': 'Strict-Transport-Security başlığı yok',
    'appCheck.app-hsts-short': 'Strict-Transport-Security 180 günden kısa',
    'appCheck.app-cert-expired': 'Sertifikanın süresi dolmuş',
    'appCheck.app-cert-expiring': 'Sertifikanın süresi yakında doluyor',
    'appCheck.app-cert-untrusted': 'Sertifikaya güvenilmiyor',
    'appCheck.app-cert-name': 'Sertifika başka bir ad için',
    'appCheck.app-old-tls': 'TLS 1.0 ya da 1.1 kabul ediyor',
    'appCheck.app-no-csp': 'Content-Security-Policy yok',
    'appCheck.app-csp-unsafe': 'Content-Security-Policy satır içi betiklere izin veriyor',
    'appCheck.app-no-nosniff': 'X-Content-Type-Options: nosniff yok',
    'appCheck.app-clickjacking': 'Başka siteler sayfalarını çerçeveye alabilir',
    'appCheck.app-cookie-httponly': 'Oturum çerezi betiklerce okunabiliyor',
    'appCheck.app-cookie-secure': 'Oturum çerezi düz HTTP üzerinden de gönderiliyor',
    'appCheck.app-cookie-samesite': 'Oturum çerezinde SameSite yok',
    'appCheck.app-cors-credentials': 'Her site yanıtlarını oturum açmış kullanıcı olarak okuyabilir',
    'appCheck.app-cors-reflects': 'Her sitenin cross-origin isteklerine yanıt veriyor',
    'appCheck.app-version': 'Yazılım sürümünü söylüyor',
    'appCheck.app-error-details': 'Hata ayrıntıları gösteriliyor',
    'appCheck.app-dir-listing': 'Dizin listeleme',
    'appCheck.app-source-map': 'Source map’ler yayında',
    'appCheck.app-secret': 'Yanıtta gizli bilgi',
    'appCheck.app-personal-data': 'Kişisel veri herkese gösteriliyor',
    'appCheck.app-password-over-http': 'Düz HTTP üzerinde parola formu',
    'appCheck.app-api-description': 'API tanımı yayında',
    'appCheck.app-env-file': '.env dosyası yayında',
    'appCheck.app-git': 'Git deposu yayında',
    'appCheck.app-config-file': 'Yapılandırma dosyası yayında',
    'appCheck.app-backup': 'Yedek ya da veritabanı dökümü yayında',
    'appCheck.app-credentials-file': 'Kimlik bilgisi dosyası yayında',
    'appCheck.app-actuator': 'Spring Boot Actuator açık',
    'appCheck.app-actuator-env': 'Actuator ortamı ve ayarları gösteriyor',
    'appCheck.app-heapdump': 'Bellek dökümü indirilebiliyor',
    'appCheck.app-http-trace': 'Son istekler başlıklarıyla birlikte gösteriliyor',
    'appCheck.app-debug-page': 'Debug ya da durum sayfası açık',
    'appCheck.app-error-log': 'Hata logu açık',
    'appCheck.app-graphql-introspection': 'GraphQL şeması herkese açık',
    'appCheck.app-metrics-open': 'Metrikler herkese açık',
    'appCheck.app-admin-console': 'Yönetim konsolu ya da veritabanı açık',
    'appCheck.app-ds-store': '.DS_Store yayında',
    'appCheck.app-no-auth': 'Oturum gerektireni oturum açmadan yanıtlıyor',
    'appCheck.app-jwt-none': 'Token imzasız (alg none)',
    'appCheck.app-jwt-no-expiry': 'Token’ın süresi hiç dolmuyor',
    'appCheck.app-jwt-long': 'Token bir günden uzun geçerli',
    'appCheck.app-jwt-secret-claim': 'Token’ın içinde gizli bilgi',
    'appCheck.app-jwt-signature-unchecked': 'İmzası değiştirilmiş token kabul edildi',
    'appCheck.app-jwt-alg-none-accepted': 'İmzasız token kabul edildi',
    'appCheck.app-jwt-expired-accepted': 'Süresi dolmuş token kabul edildi',
    'appCheck.app-token-in-query': 'Token adreste kabul ediliyor',
    'appCheck.app-reflected-input': 'Girdi kodlanmadan geri gösteriliyor',
    'appCheck.app-sql-error': 'Tırnakla SQL hatası',
    'appCheck.app-open-redirect': 'Her siteye yönlendiriyor',
    'appHelp.app-no-https': 'Kullanıcıların gönderdiği her şey, parolalar ve oturum çerezleri dahil, ağda okunabilir gider. HTTPS ile sunun (tls bölümü olan bir Ingress; sertifikaları cert-manager yapar).',
    'appHelp.app-http-not-redirected': 'Adresi https olmadan yazan kullanıcılar düz HTTP’de kalır. 301 ya da 308 ile HTTPS’e gönderin (çoğu ingress controller tls ayarlanınca bunu yapar).',
    'appHelp.app-no-hsts': 'Strict-Transport-Security olmadan tarayıcı önce düz HTTP adresine yönlendirilebilir; oturum orada çalınabilir. Strict-Transport-Security: max-age=31536000 gönderin.',
    'appHelp.app-hsts-short': 'Kısa bir max-age tarayıcıların HTTPS kullanmayı çabuk unutmasına yol açar. En az 180 gün, tercihen bir yıl kullanın.',
    'appHelp.app-cert-expired': 'Tarayıcılar uygulamayı reddeder. Sertifikayı yenileyin; cert-manager kullanılıyorsa neden yenilemediğine bakın.',
    'appHelp.app-cert-expiring': 'Süresi dolmadan yenileyin; cert-manager kullanılıyorsa neden henüz yenilemediğine bakın.',
    'appHelp.app-cert-untrusted': 'Sertifikayı bilinen bir otorite vermemiş: tarayıcılar uyarır ve kullanıcılar uyarıları geçmeye alışır. Bilinen bir otoriteden ya da şirketin kendi bilgisayarlarına kurulu kendi otoritesinden alın.',
    'appHelp.app-cert-name': 'Sertifika uygulamanın adresinden başka adlar için: tarayıcılar uyarır. Adresi sertifikaya ekleyin.',
    'appHelp.app-old-tls': 'TLS 1.0 ve 1.1’in bilinen zayıflıkları var ve güncel hiçbir tarayıcı onlara ihtiyaç duymaz. Yalnızca TLS 1.2 ve 1.3’e izin verin.',
    'appHelp.app-no-csp': 'Content-Security-Policy tarayıcıya bir sayfanın hangi betikleri çalıştırabileceğini söyler: cross-site scripting’i köreltir. default-src \'self\' ile başlayıp uygulamanın ihtiyacı kadar gevşetin.',
    'appHelp.app-csp-unsafe': '\'unsafe-inline\' enjekte edilen betiklerin çalışmasına izin verir, ki politika tam bunun için vardır. Betikleri dosyalara taşıyın ya da nonce veya hash kullanın.',
    'appHelp.app-no-nosniff': 'nosniff olmadan tarayıcı başka bir türde gönderilen bir yanıtı betik olarak çalıştırabilir. X-Content-Type-Options: nosniff gönderin.',
    'appHelp.app-clickjacking': 'Başka bir site uygulamayı gizli bir çerçevede gösterip kullanıcılara orada tıklatabilir. Content-Security-Policy: frame-ancestors \'self\' (ya da X-Frame-Options: DENY) gönderin.',
    'appHelp.app-cookie-httponly': 'Betikler, enjekte edilmiş olan dahil, oturum çerezini okuyup oturumu ele geçirebilir. Çereze HttpOnly koyun.',
    'appHelp.app-cookie-secure': 'Secure olmadan tarayıcı oturum çerezini düz HTTP üzerinden de gönderir; orada okunabilir. Çereze Secure koyun.',
    'appHelp.app-cookie-samesite': 'SameSite olmadan eski tarayıcılar çerezi başka sitelerin yaptığı isteklerle de gönderir (cross-site request forgery). SameSite=Lax ya da Strict koyun.',
    'appHelp.app-cors-credentials': 'Uygulama her sitenin, kullanıcının çerezleriyle yanıtlarını okumasına izin veriyor: kullanıcının açtığı bir sayfa onun verilerini okuyabilir. Yalnızca uygulamanın kendi origin’lerine izin verin.',
    'appHelp.app-cors-reflects': 'Uygulama her origin’e izin veriyor. Çerez olmadan daha az önemli, ama yalnızca gereken origin’lere izin verin.',
    'appHelp.app-version': 'Tam sürüm saldırganlara hangi bilinen açıkları deneyeceklerini söyler. Gizleyin (Server, X-Powered-By, X-AspNet-Version) ve yazılımı güncel tutun.',
    'appHelp.app-error-details': 'Stack trace’ler ve hata sayfaları kodu, yolları, sürümleri, bazen ayarları gösterir. Üretimde sade bir hata sayfası gösterin; ayrıntıları loglayın.',
    'appHelp.app-dir-listing': 'Listeleme klasördeki her dosyayı, bulunması istenmeyenleri de gösterir. Dizin listelemeyi kapatın.',
    'appHelp.app-source-map': 'Source map’ler uygulamanın özgün kaynak kodunu, yorumlarıyla birlikte geri verir. Üretimde yayınlamayın ya da oturum arkasında tutun.',
    'appHelp.app-secret': 'Herkese ya da bir kullanıcıya gönderilen bir yanıtta parola, anahtar ya da token var. Sayfadan ya da dosyadan çıkarın ve görüldüğü için değiştirin.',
    'appHelp.app-personal-data': 'Kişisel veri (TC kimlik no, kart numarası, IBAN, e-posta, telefon) oturum açmadan gösteriliyor. Oturum arkasına alın ya da maskeli gösterin.',
    'appHelp.app-password-over-http': 'Düz HTTP sayfasındaki bir parola formu parolaları okunabilir gönderir. Sayfayı ve formunu HTTPS ile sunun.',
    'appHelp.app-api-description': 'OpenAPI ya da Swagger tanımı API’nin her uç noktasını listeler. Herkese açık API’lerde sorun değil; değilse oturum arkasında ya da üretim dışında tutun.',
    'appHelp.app-env-file': '.env dosyası uygulamanın ayarlarını, çoğu zaman parolalarını ve anahtarlarını tutar. Yayınlanan klasörün dışında tutun ve içindekileri değiştirin.',
    'appHelp.app-git': '.git ile herkes kaynak kodu ve bütün geçmişini, bir zamanlar commit’lenmiş gizli bilgiler dahil, indirebilir. .git’i yayınlanan klasörün dışında tutun.',
    'appHelp.app-config-file': 'Bir yapılandırma dosyası (appsettings.json, web.config, application.yml …) sunuluyor: bağlantı cümleleri ve anahtarlar içinde olabilir. Yayınlanan klasörün dışında tutun; gizli bilgilerini değiştirin.',
    'appHelp.app-backup': 'Bir yedek ya da veritabanı dökümü sunuluyor: herkes veriyi indirebilir. Yayınlanan klasörden kaldırın.',
    'appHelp.app-credentials-file': 'Bir kimlik bilgisi dosyası (özel anahtar, .aws/credentials, .docker/config.json, .npmrc, .htpasswd …) sunuluyor. Kaldırın ve kimlik bilgilerini değiştirin: çalınmış sayılmalılar.',
    'appHelp.app-actuator': 'Spring Boot Actuator uç noktaları herkese açık. Yalnızca health’i açın (management.endpoints.web.exposure.include=health) ya da başka bir portta oturum arkasına alın.',
    'appHelp.app-actuator-env': 'Actuator uygulamanın ortamını ve ayarlarını, Spring’in maskelemediği değerlerle gösteriyor. env ve configprops’u açmayın.',
    'appHelp.app-heapdump': 'Bellek dökümü uygulamanın bellekteki her şeyini tutar: parolalar, token’lar, kullanıcı verileri. heapdump’ı açmayın. Tarama onu indirmedi.',
    'appHelp.app-http-trace': 'Son istekler başlıklarıyla gösteriliyor: çerezleri ve token’ları herkesin kullanıcı oturumlarını almasına yeter. httpexchanges ve httptrace’i açmayın.',
    'appHelp.app-debug-page': 'Debug ya da durum sayfası uygulamanın içini gösterir, bazıları (Werkzeug, H2) kod çalıştırır. Üretimde kapatın ya da oturum arkasına alın.',
    'appHelp.app-error-log': 'Hata logu açık: hatalar yolları, sorguları, bazen verileri taşır. Oturum arkasına alın.',
    'appHelp.app-graphql-introspection': 'Herkes GraphQL şemasının tamamını isteyebiliyor. API herkese açık değilse üretimde introspection’ı kapatın.',
    'appHelp.app-metrics-open': 'Uygulamanın metrikleri kümenin dışından erişilebilir: neyin çalıştığını ve ne kadar yoğun olduğunu söyler. Yalnızca küme içinde sunun.',
    'appHelp.app-admin-console': 'Bir yönetim konsolu ya da veritabanı herkese yanıt veriyor. Oturum arkasına alın ya da dışarı açmayın.',
    'appHelp.app-ds-store': 'macOS .DS_Store dosyası klasördeki dosyaların adlarını verir. Kaldırın.',
    'appHelp.app-no-auth': 'Bir adres, başka adresler herkesten oturum açmasını isterken, oturum açmış kullanıcının aldığını herkese veriyor. Gizli olması gerekiyorsa orada da kullanıcıyı denetleyin.',
    'appHelp.app-jwt-none': 'Token imzalı değil: herkes bir tane yapabilir. Token’ları imzalayın ve alg none’ı reddedin.',
    'appHelp.app-jwt-no-expiry': 'exp’i olmayan bir token çalınınca sonsuza dek çalışır. Token’lara kısa ömür verip yenileyin.',
    'appHelp.app-jwt-long': 'Uzun ömürlü bir token bir hırsızın işine uzun süre yarar. Erişim token’larını dakikalar ya da saatlerle sınırlayın; yenileyin.',
    'appHelp.app-jwt-secret-claim': 'JWT’nin payload’u yalnızca kodlanmıştır: token’ı olan okur. İçine gizli bilgi koymayın.',
    'appHelp.app-jwt-signature-unchecked': 'Uygulama imzası değiştirilmiş bir token’ı kabul etti: imzaları denetlemiyor, herkes herkes olabilir. Her istekte imzayı, sabit bir algoritmayla denetleyin.',
    'appHelp.app-jwt-alg-none-accepted': 'Uygulama imzasız (alg none) bir token’ı kabul etti: herkes token yapabilir. Yalnızca imzaladığınız algoritmayı kabul edin.',
    'appHelp.app-jwt-expired-accepted': 'Uygulama bir kullanıcının token’ını süresi (exp) dolduktan çok sonra kabul etti: bir kez çalınan token geçerli kalır. Her istekte exp’i denetleyin, en çok bir dakikalık payla.',
    'appHelp.app-token-in-query': 'Uygulama token’ı adreste de alıyor; adresleri loglar, proxy’ler ve tarayıcı geçmişleri saklar. Yalnızca başlıkta alın. Tarama token’ı bir kez oraya koyup gönderdi: şimdi uygulamanın loglarında olabilir.',
    'appHelp.app-reflected-input': 'Adreste gönderilen bir değer sayfaya işaretleme olarak geri geldi: hazırlanmış bir bağlantı kullanıcı adına betik çalıştırabilir (cross-site scripting). Geri gösterileni kodlayın; Content-Security-Policy ekleyin.',
    'appHelp.app-sql-error': 'Bir değere eklenen tırnak veritabanını hataya düşürdü: değer SQL’e kaçışsız girebilir (SQL injection). Parametreli sorgular kullanın.',
    'appHelp.app-open-redirect': 'Uygulama kullanıcıları kendisine verilen her adrese gönderiyor: uygulamanınmış gibi görünen bağlantılar bir oltalama sayfasına götürebilir. Yalnızca uygulamanın kendi yollarına ya da bir listeye yönlendirin.',
    'appDetail.a token whose signature was changed was answered as the right one: anyone can make tokens': 'imzası değiştirilmiş bir token doğrusu gibi yanıtlandı: herkes token yapabilir',
    'appDetail.a token without a signature (alg none) was answered as the right one: anyone can make tokens': 'imzasız (alg none) bir token doğrusu gibi yanıtlandı: herkes token yapabilir',
    'appDetail.the token is taken from ?access_token= too: logs and browsers\' histories keep addresses': 'token ?access_token= ile de alınıyor: loglar ve tarayıcı geçmişleri adresleri saklar',
    'appDetail.it sends to any address given: links that seem to be the app\'s lead elsewhere': 'verilen her adrese gönderiyor: uygulamanınmış gibi görünen bağlantılar başka yere götürür',
    'appDetail.a made-up tag sent in it came back as a tag: a link could run scripts in the app\'s pages': 'içinde gönderilen uydurma bir etiket etiket olarak geri geldi: bir bağlantı uygulamanın sayfalarında betik çalıştırabilir',
    'appDetail.a quote added to it made the database fail: what is sent may be run as SQL': 'eklenen bir tırnak veritabanını hataya düşürdü: gönderilen SQL olarak çalıştırılabilir',
    'appDetail.it has no exp: one stolen works for ever': 'exp’i yok: çalınan biri sonsuza dek çalışır',
    'appDetail.the token\'s payload is only encoded: anyone who has the token reads it': 'token’ın payload’u yalnızca kodlanmış: token’ı olan herkes okur',
    'appDetail.script-src allows \'unsafe-inline\' without a nonce or a hash': 'script-src nonce ya da hash olmadan \'unsafe-inline\'a izin veriyor',
    'appDetail.Access-Control-Allow-Origin repeats any Origin, with Access-Control-Allow-Credentials: true': 'Access-Control-Allow-Origin her Origin’i tekrarlıyor, Access-Control-Allow-Credentials: true ile',
    'appDetail.Access-Control-Allow-Origin repeats any Origin': 'Access-Control-Allow-Origin her Origin’i tekrarlıyor',
    'appDetail.the Actuator names heapdump; it was not downloaded': 'Actuator heapdump’ı listeliyor; indirilmedi',
    'appDetail.anyone can download the code and its history': 'herkes kodu ve geçmişini indirebilir',
    'appDetail.it names the files of the folder': 'klasördeki dosyaların adlarını veriyor',
    'appDetail.password hashes, which can be guessed at': 'parola hash’leri; tahminle kırılabilir',
    'appDetail.Elasticsearch, open to anyone': 'Elasticsearch, herkese açık',
    'appDetail.Go expvar: the command line and memory': 'Go expvar: komut satırı ve bellek',
    'appDetail.Go pprof: profiles and goroutines': 'Go pprof: profiller ve goroutine’ler',
    'appDetail.H2 database console': 'H2 veritabanı konsolu',
    'appDetail.Werkzeug debugger console: it runs code': 'Werkzeug debugger konsolu: kod çalıştırır',
    'appDetail.Apache server information': 'Apache sunucu bilgisi',
    'appDetail.Apache server status': 'Apache sunucu durumu',
    'appDetail.nginx status': 'nginx durumu',
    'appNote.budget': 'tarama izin verilen {0} isteği yaptı: kalanlara bakılmadı; daha fazlasına izin verin ya da bakılacak yolları yazın',
    'appNote.limited': 'uygulama {0} isteği, yeniden sorulduğunda da, 429 (çok fazla istek) ile yanıtladı: istenenlere bakılamadı; saniyede daha az isteğe izin verin',
    'appNote.timeout': 'taramanın süresi {0} sonra doldu: kalanlara bakılmadı; saniyede daha fazla isteğe izin verin ya da daha az yol yazın',
    'appNote.compared': 'oturum açmış kullanıcılara yanıtlanan adreslerin yalnızca ilk {0} tanesi herkes olarak yeniden istendi',
    'appNote.refused': 'uygulama {0} kullanıcısının token’ını reddetti (401): yanlış ya da süresi dolmuş olabilir',
    'appNote.anyone': 'uygulama {0} kullanıcısını herkesi yanıtladığı gibi yanıtladı: token’ı yanlış olabilir ya da taramanın bulduğu hiçbir şey oturum gerektirmiyor',
    'appNote.expiredBefore': '{0} kullanıcısının token’ının süresi tarama başlamadan, {1} tarihinde dolmuştu: yenisini girin ve hemen ardından tarayın',
    'appNote.expiredDuring': '{0} kullanıcısının token’ının süresi tarama sırasında, {1} tarihinde doldu: o andan sonra {0} olarak istenenler reddedildi; daha uzun süreli bir token verin ya da girdikten hemen sonra tarayın',
    'appNote.expiredAt': 'süresi tarama başlamadan önce, {0} tarihinde dolmuştu',
    'appNote.crawl': 'sonraki kontrollere istek bırakmak için tarama {0} adrese bakmadan durdu: daha fazla isteğe izin verin ya da bakılacak yolları yazın',
    'appNote.crawlPages': 'tarama bakabildiği {0} sayfada durdu, {1} adrese bakılmadı: bakılacak yolları yazın, bakılması gerekmeyenleri dışarıda bırakın',
    'appNote.proxy': 'sertifika ve TLS sürümleri denetlenmedi: uygulamaya bir proxy üzerinden erişiliyor',
    'appNote.noAuth': 'herkese {0} ile, {2} kullanıcısıyla aynı {1} bayt yanıtlanıyor; başka adresler ise herkesten oturum açmasını istiyor',
    'appNote.redirect': '{0} düz HTTP’de HTTPS’e göndermek yerine {1} yanıtlıyor',
    'appNote.ended': '{0} tarihinde sona erdi',
    'appNote.ends': '{0} tarihinde sona eriyor',
    'appNote.validDays': '{0} gün geçerli',
    'appNote.accepts': '{0} kabul ediyor',
    'appNote.certFor': '{0} için, {1} için değil',
    'appNote.authority': 'bilinen bir otorite vermemiş ({0}); şirketin kendi bilgisayarlarına kurulu kendi otoritesi değilse tarayıcılar uyarır',
    'appNote.endpoints': 'uç noktalar: {0}',
    npHint: 'Bağlantı yolda düşürüldü: bir NetworkPolicy API sunucusunu engelliyor olabilir.', npLook: 'NetworkPolicy’lere bak',
    npTitle: '{0} pod’larına {1} portundan kim ulaşabilir', npPod: 'Pod {0}', npNoPod: 'Bu iş yükünün çalışan pod’u bulunamadı.',
    'np.none': 'Bu pod’a kimin ulaşacağını sınırlayan bir NetworkPolicy yok. Başka yere bakın: node’daki firewall ya da pod’un {0} portunu dinleyip dinlemediği.',
    'np.blocked': 'Aşağıdaki NetworkPolicy’ler {0} portuna yalnızca pod’ların ulaşmasına izin veriyor. API sunucusu metrikleri node ağından okuduğu için dışarıda kalıyor.',
    'np.maybe': '{0} portuna yalnızca belirli adres aralıkları ulaşabiliyor: bunlar node’ları ve API sunucusunu kapsamıyorsa bağlantı düşürülür.',
    'np.open': 'Bir NetworkPolicy {0} portuna her kaynaktan izin veriyor; neden başka yerde, örneğin node’daki firewall.',
    'npAdmits.all': 'herkese açık', 'npAdmits.ranges': 'adres aralıkları', 'npAdmits.pods': 'yalnızca pod’lar', 'npAdmits.nothing': 'bu port kapalı',
    npNoRules: 'Kural yok: hiçbir bağlantıya izin verilmez.',
    npSuggest: 'Bu politika bu pod’ların {0} portuna her kaynaktan izin verir. Politikalar toplanır: diğerleri olduğu gibi kalır.',
    chooseNamespace: 'Tüm görünümlerin gösterdiği namespace’i seç',
    pinned: 'Sabitlenenler', namespaces: 'Namespace’ler', namespace: 'Namespace',
    allNamespaces: 'Tüm namespace’ler', filterNamespaces: 'Namespace ara',
    pin: 'Üste sabitle', unpin: 'Sabitlemeyi kaldır', podsIn: '{0} içindeki podlar',
    eventsIn: '{0} içindeki uyarı olayları', logsOf: '{0} logları', unhealthyPods: '{0} sorunlu pod',
    noMatch: 'Eşleşen bir şey yok.', loading: 'Yükleniyor…', menu: 'Menü', navEdit: 'Menüyü düzenle', navEditHint: 'Sürükleyerek ya da oklarla sırala; sayfalar gruplara girip çıkabilir.', navReset: 'Varsayılan sıra', moveUp: 'Yukarı taşı', moveDown: 'Aşağı taşı',
    search: 'Ara',
    searchTitle: 'Namespace, görünüm ya da nesneye git', language: 'English', themeTitle: 'Tema: {0} (sonraki: {1})',
    'theme.dark': 'koyu', 'theme.light': 'açık', 'theme.auto': 'sistemle aynı', densityTitle: 'Satırlar: {0} (sonraki: {1})',
    'density.comfortable': 'rahat', 'density.compact': 'sık',
    logout: 'Çıkış yap', 'status.online': 'Bağlı', 'status.offline': 'Bağlantı yok',
    'status.never-seen': 'Hiç bağlanmadı', lastSeen: 'son görülme {0} önce', clusterWide: 'Cluster geneli',
    problemsOnly: 'Sadece sorunlular', filterRows: 'Filtrele  ( / )', refresh: 'Yenile', dataFrom: 'Veri: {0}',
    scopeTo: 'Sadece {0} göster',
    noClusters: 'Tanımlı cluster yok. KARTAL_AGENT_TOKENS ile ekleyin.', noItems: 'Burada bir şey yok.',
    waitingAgent: 'Bu cluster’ın agent’ı bekleniyor',
    waitingHelp: 'Henüz veri gelmedi. kartal-agent’ın cluster’da çalıştığını ve bu sunucuya erişebildiğini kontrol edin.',
    offlineBanner: 'Agent {0} süredir sessiz; gösterilen, gönderdiği son veri.',
    failed: 'İstek başarısız', showing: '{1} kayıttan {0} tanesi gösteriliyor.', showMore: 'Daha fazla göster',
    ready: 'hazır', notReady: 'Hazır değil', nUnhealthy: '{0} sorunlu', allHealthy: 'hepsi sağlıklı',
    nDegraded: '{0} eksik', allReady: 'hepsi hazır', warnings: 'Uyarılar', warningEvents: 'uyarı olayı',
    cpu: 'CPU', memory: 'Bellek', cores: 'çekirdek', usedOf: '{0} / {1}', noMetrics: 'metrics-server yok',
    used: 'Kullanılan', requested: 'Ayrılan', clusterUsage: 'Cluster kullanımı, son bir saat',
    attention: 'İlgilenilmesi gerekenler', allGood: 'Her şey sağlıklı görünüyor.', recentWarnings: 'Son uyarılar',
    collectionErrors: 'Toplanamayanlar', nodeNotReady: '{0} node’u hazır değil', nodePressure: '{0} node’unda kaynak sıkıntısı', nodeDiskFull: '{0} node’unun diski doluyor', diskUsed: 'disk %{0} dolu', replaced: 'yenisi açıldı',
    replacedPods: 'Geride kalan eski pod: {0}', replacedHint: 'Deployment, StatefulSet ya da DaemonSet’in yerine yenisini açtığı, evict edilmiş ya da düşmüş podlar. Kubernetes bunları biri silene kadar tutar.',
    readyOf: '{1} replikadan {0} hazır',
    nRestarts: '{0} yeniden başlama', andMore: 've {0} tane daha', yes: 'evet', no: 'hayır', none: 'yok',
    'col.name': 'Ad', 'col.kind': 'Tür', 'col.namespace': 'Namespace', 'col.status': 'Durum',
    'col.ready': 'Hazır', 'col.restarts': 'Yeniden başlama', 'col.cpu': 'CPU', 'col.memory': 'Bellek', 'col.disk': 'Disk',
    'col.node': 'Node', 'col.age': 'Yaş', 'col.updated': 'Güncel', 'col.images': 'İmajlar', 'col.type': 'Tip',
    'col.clusterIP': 'Cluster IP', 'col.ports': 'Portlar', 'col.class': 'Sınıf', 'col.rules': 'Kurallar',
    'col.tls': 'TLS', 'col.capacity': 'Kapasite', 'col.storageClass': 'Storage class', 'col.access': 'Erişim',
    'col.volume': 'Volume', 'col.completions': 'Tamamlanan', 'col.failed': 'Başarısız', 'col.started': 'Başlangıç',
    'col.duration': 'Süre', 'col.schedule': 'Zamanlama', 'col.suspended': 'Askıda', 'col.active': 'Aktif',
    'col.lastSchedule': 'Son çalışma', 'col.lastSuccess': 'Son başarılı', 'col.lastSeen': 'Son görülme',
    'col.object': 'Nesne', 'col.reason': 'Neden', 'col.message': 'Mesaj', 'col.count': 'Adet',
    'col.roles': 'Roller', 'col.version': 'Sürüm', 'col.ip': 'IP', 'col.pods': 'Pod', 'col.workloads': 'İş yükü',
    'col.warnings': 'Uyarı', 'col.chart': 'Chart', 'col.appVersion': 'Uygulama sürümü', 'col.revision': 'Revizyon',
    'col.deployed': 'Yüklenme', 'col.description': 'Açıklama', 'col.time': 'Zaman', 'col.user': 'Kullanıcı',
    'col.action': 'İşlem', 'col.cluster': 'Cluster', 'col.result': 'Sonuç', 'col.severity': 'Önem',
    'col.problem': 'Sorun', 'col.since': 'Başlangıç', 'col.detail': 'Ayrıntı', 'col.notified': 'Bildirim',
    'col.channel': 'Kanal', 'col.title': 'Başlık', 'col.source': 'Kaynak', 'col.firstSeen': 'İlk görülme',
    'col.changeCause': 'Değişiklik nedeni', 'col.replicas': 'Replika', 'col.key': 'Anahtar', 'col.size': 'Boyut',
    'col.port': 'Port', 'col.target': 'Hedef', 'col.nodePort': 'Node portu', 'col.protocol': 'Protokol',
    'col.host': 'Host', 'col.path': 'Yol', 'col.backend': 'Backend', 'col.resource': 'Kaynak',
    'col.allocatable': 'Ayrılabilir', 'col.requests': 'İstek', 'col.limits': 'Limit', 'col.usage': 'Kullanım',
    'col.image': 'İmaj', 'col.state': 'Durum', 'col.lastTermination': 'Son sonlanma', 'col.effect': 'Etki',
    'col.value': 'Değer', 'col.resources': 'Kaynaklar',
    logs: 'Loglar', scale: 'Ölçekle', restart: 'Yeniden başlat', restartTitle: 'İş yükünü yeniden başlat',
    restartConfirm: '{0} için yeni podlar başlatılsın mı?', scaleTitle: 'İş yükünü ölçekle', replicas: 'Replika',
    badReplicas: 'Replika sayısı 0 ya da daha büyük bir tam sayı olmalı.', cancel: 'Vazgeç', done: 'Tamam',
    container: 'Container', lastN: 'son {0} satır', follow: 'Canlı takip', wrap: 'Satır kaydır',
    download: 'İndir', close: 'Kapat', noLogs: 'Log satırı yok.', clusterScoped: 'cluster geneli',
    discoveryErrors: 'Bazı API grupları cevap vermedi', allTypes: 'Tüm türler',
    paletteHint: 'Namespace, görünüm ya da nesneye git…', paletteKeys: '↑ ↓ gez · Enter aç · Esc kapat',
    view: 'Görünüm', cluster: 'Cluster', action: 'İşlem', toggleTheme: 'Açık / koyu temaya geç', toggleDensity: 'Rahat ve sık satırlar arasında geç',
    token: 'Erişim anahtarı', tokenHelp: 'Bu sunucu için anahtarın (KARTAL_USERS ya da KARTAL_ADMIN_TOKEN). Yalnızca bu tarayıcıda kalır.',
    remember: 'Bu cihazda hatırla', signIn: 'Giriş yap', badToken: 'Bu anahtar kabul edilmedi.',
    userName: 'Kullanıcı adı', password: 'Şifre', passwordHelp: 'Bilgisayarınıza girdiğiniz kurum hesabı.',
    useToken: 'Bunun yerine erişim anahtarıyla gir', usePassword: 'Kullanıcı adı ve şifreyle gir',
    sessionEnded: 'Oturumunuz sona erdi; lütfen yeniden giriş yapın.',
    details: 'Detay', copy: 'Kopyala', copied: 'Kopyalandı.', edit: 'Düzenle', preview: 'Değişiklikleri önizle', save: 'Kaydet',
    editHint: 'YAML’ı düzenle, API sunucusunun ne kaydedeceğini önizle, sonra kaydet. Nesnenin daha yeni bir sürümünün üstüne asla yazılmaz.',
    secretNoEdit: 'Secret’lar burada düzenlenemez: değerleri hiç gösterilmez.', noChanges: 'Değişiklik yok.',
    saved: 'Kaydedildi.', diffTooBig: 'Satır satır gösterilemeyecek kadar çok değişiklik var.', unchanged: '{0} satır değişmedi',
    previewFirst: 'Önce değişiklikleri önizle.', resize: 'Boyutlandırmak için sürükle', stale: 'Yenilenemedi: {0}',
    gone: 'Silindi', goneHint: 'Artık cluster’da yok. Gösterilen, son hali.', itsPods: 'Şimdiki podları göster',
    oldLines: 'Yukarıdaki satırlar önceki okumadan.',
    colResize: 'Sütunu genişletmek ya da daraltmak için sürükle; çift tık eski genişliğine döndürür',
    discardTitle: 'Değişiklikler atılsın mı?', discardConfirm: 'Düzenlediğin YAML kaydedilmedi.', discard: 'At',
    'tab.summary': 'Özet', 'tab.yaml': 'YAML', 'tab.events': 'Olaylar', 'tab.pods': 'Podlar', 'tab.logs': 'Loglar',
    'tab.history': 'Geçmiş', 'tab.metrics': 'Grafik', 'tab.console': 'Konsol', 'tab.jobs': 'Job’lar', 'tab.compare': 'Karşılaştır',
    cmpHint: 'Görebildiğiniz diğer namespace ve cluster’lardaki {1} adlı {0}’lar yan yana: imajlar, ortam değişkenleri, kaynaklar, probe’lar, volume’lar ve yerleşim.',
    cmpNone: 'Görebildiğiniz namespace ve cluster’larda {1} adlı başka bir {0} yok.', cmpOnlyDiff: 'Yalnızca farklar', cmpSame: 'Hepsi aynı.',
    cmpSetting: 'Ayar', cmpThis: 'bu', cmpFirst: '{1} taneden ilk {0} tanesi.', cmpUnread: 'okunamadı: {0}',
    'f.created': 'Oluşturulma', 'f.labels': 'Etiketler', 'f.annotations': 'Açıklamalar (annotation)', 'f.owner': 'Yöneten',
    'f.node': 'Node', 'f.podIP': 'Pod IP', 'f.qos': 'QoS sınıfı', 'f.serviceAccount': 'Service account',
    'f.restartPolicy': 'Yeniden başlatma', 'f.priority': 'Öncelik sınıfı', 'f.started': 'Başlama',
    'f.replicas': 'Replika', 'f.strategy': 'Güncelleme stratejisi', 'f.selector': 'Seçici', 'f.revision': 'Revizyon',
    'f.conditions': 'Koşullar', 'f.containers': 'Container’lar', 'f.initContainers': 'Init container’lar',
    'f.type': 'Tip', 'f.clusterIP': 'Cluster IP', 'f.externalIPs': 'Dış IP’ler', 'f.ports': 'Portlar',
    'f.sessionAffinity': 'Oturum yakınlığı', 'f.class': 'Sınıf', 'f.tls': 'TLS host’ları', 'f.rules': 'Kurallar',
    'f.data': 'Veri', 'f.keys': 'Anahtarlar', 'f.schedule': 'Zamanlama', 'f.timeZone': 'Saat dilimi', 'f.suspend': 'Askıda',
    'f.concurrency': 'Eşzamanlılık', 'f.lastSchedule': 'Son çalışma', 'f.lastSuccess': 'Son başarılı',
    'f.completions': 'Tamamlanma', 'f.parallelism': 'Paralellik', 'f.backoffLimit': 'Tekrar sınırı',
    'f.succeeded': 'Başarılı', 'f.failed': 'Başarısız', 'f.active': 'Aktif', 'f.completed': 'Bitiş',
    'f.duration': 'Süre', 'f.capacity': 'Kaynaklar', 'f.taints': 'Taint’ler', 'f.addresses': 'Adresler',
    'f.os': 'İşletim sistemi', 'f.kernel': 'Çekirdek', 'f.runtime': 'Container runtime', 'f.kubelet': 'Kubelet',
    'f.unschedulable': 'Zamanlanamaz', 'f.phase': 'Durum', 'f.storage': 'Depolama', 'f.requestedStorage': 'İstenen',
    'f.accessModes': 'Erişim', 'f.volume': 'Volume', 'f.volumeMode': 'Volume modu', 'f.status': 'Durum',
    'f.seeYaml': 'Bu türün kendi özeti yok; YAML sekmesi her şeyi gösterir.', 'f.showAll': 'tümünü göster',
    hidden: 'gizli', running: 'çalışıyor', waiting: 'bekliyor', terminated: 'sonlandı',
    previous: 'Önceki container', allContainers: 'Tüm container’lar', timestamps: 'Zaman damgası',
    onlyMatches: 'Sadece eşleşenler', searchLogs: 'Loglarda ara', noMatches: 'eşleşme yok',
    restartedHint: 'Bu container {0} kez yeniden başladı; nedeni genellikle önceki instance’ın loglarında görünür.',
    showPrevious: 'Önceki logları göster',
    consoleHint: 'Her komut kendi başına, terminal olmadan çalışır; bu yüzden vi ya da top çalışmaz. Çalışma dizini korunur.',
    run: 'Çalıştır', clear: 'Temizle', exitCode: 'çıkış kodu {0}', truncated: 'çıktı kısaltıldı',
    noShell: 'Bu imajda sh yok; içinde komut çalıştırılamaz.',
    revision: 'Revizyon', current: 'şu anki', rollbackTo: 'Geri dön', rollbackTitle: 'Geri al',
    rollbackConfirm: '{0}, {1}. revizyona geri alınsın mı? Yeni bir rollout başlar.',
    last1h: '1 saat', last6h: '6 saat',
    noHistory: 'Henüz geçmiş yok: metrics-server veri verdikçe her dakika bir nokta eklenir.',
    request: 'istek', limit: 'limit', allocatable: 'ayrılabilir',
    deletePod: 'Sil', deleteTitle: 'Pod’u sil', deleteConfirm: '{0} silinsin mi? Yöneten controller yerine yenisini başlatır.',
    cordon: 'Cordon', uncordon: 'Uncordon', cordonTitle: 'Node’u cordon et',
    cordonConfirm: '{0} üzerine yeni pod yerleştirilmesi durdurulsun mu? Çalışan podlar kalır.',
    uncordonConfirm: '{0} üzerine yeniden pod yerleştirilsin mi?',
    runNow: 'Şimdi çalıştır', runNowTitle: 'CronJob’u çalıştır', runNowConfirm: '{0} için şimdi bir Job başlatılsın mı?',
    suspend: 'Askıya al', resume: 'Devam ettir', suspendConfirm: '{0} zamanlaması durdurulsun mu?',
    resumeConfirm: '{0} zamanlaması devam etsin mi?',
    'capMissing.write': 'Bu cluster’ın agent’ı değişikliğe izin vermiyor (KARTAL_ALLOW_WRITE=false).',
    'capMissing.exec': 'Bu cluster’ın agent’ı komut çalıştırmıyor (KARTAL_ALLOW_EXEC=false).',
    'capMissing.edit': 'Bu cluster’ın agent’ı nesne düzenlemiyor (KARTAL_ALLOW_EDIT=false).',
    'role.viewer': 'izleyici', 'role.operator': 'operatör', 'role.admin': 'yönetici',
    alertsActive: 'Aktif sorunlar', alertsRecent: 'Son değişiklikler', alertsChannels: 'Bildirim kanalları',
    noChannels: 'Henüz kanal ayarlanmamış. Yöneticiler e-postayı buradan ayarlayabilir; Teams ve webhook sunucuda ayarlanır (KARTAL_ALERT_TEAMS_URL, KARTAL_ALERT_WEBHOOK_URL).',
    alertsOff: 'Bu sunucuda uyarılar kapalı.', testNotify: 'Test bildirimi gönder', testSent: 'Test gönderildi: {0}',
    mailSettings: 'E-posta ayarları', mailEnabled: 'Uyarıları e-postayla gönder', mailServer: 'SMTP sunucusu',
    mailServerHelp: 'host:port. 587 portu STARTTLS, 465 portu baştan TLS kullanır.', mailFrom: 'Gönderen', mailTo: 'Alıcılar',
    mailToHelp: 'Adresleri virgülle ayırın.', mailUser: 'Kullanıcı adı (sunucu istiyorsa)', mailPassword: 'Şifre',
    mailPasswordKeep: 'Kayıtlı bir şifre var; korumak için boş bırakın.', mailPasswordClear: 'Kayıtlı şifreyi kaldır',
    mailFixed: 'Bu ayarlar sunucunun ortam değişkenlerinden (KARTAL_SMTP_*) geliyor; yalnızca orada değiştirilebilir.',
    mailWhere: '{0} içinde saklanır.', mailNotKept: 'Bu sunucu ayarları yalnızca yeniden başlayana kadar tutar. Kalıcı olması için KARTAL_SETTINGS_SECRET ya da KARTAL_SETTINGS_FILE ayarlayın.',
    mailLoadError: 'Kayıtlı ayarlar okunamadı: {0}', mailSaved: 'E-posta ayarları kaydedildi.', sending: 'Gönderiliyor…',
    sendTest: 'Test e-postası gönder',
    notified: 'bildirildi', waitingNotify: 'bekliyor', noAlerts: 'Aktif sorun yok.',
    alertsAfter: 'Bir sorun {0} sürerse bildirilir; birlikte başlayan ya da biten sorunlar tek mesajda gider.',
    deliveries: 'Son gönderimler', resolvedAt: 'çözüldü', startedAt: 'başladı',
    'alert.AgentOffline': 'Agent çevrimdışı', 'alert.NodeNotReady': 'Node hazır değil', 'alert.NodePressure': 'Node’da kaynak sıkıntısı', 'alert.NodeDiskFilling': 'Node diski doluyor', 'alert.PodFailing': 'Pod hata veriyor',
    'alert.WorkloadDegraded': 'İş yükü eksik', 'alert.JobFailed': 'Job başarısız', 'alert.VolumeClaimUnbound': 'PVC bağlanmadı',
    'alert.VolumeFilling': 'Disk doluyor', 'alert.CertificateExpiring': 'Sertifikanın süresi doluyor', 'alert.URLDown': 'Adres cevap vermiyor',
    'alert.MetricLimit': 'Metrik sınırı aştı', 'alert.RolloutStuck': 'Dağıtım takıldı',
    silences: 'Susturmalar', silence: 'Sustur', silNew: 'Bakım penceresi', silTitle: 'Uyarıları sustur', silencedBadge: 'susturuldu',
    silHelp: 'Kapsadığı uyarılar burada görünmeye devam eder, ama bitene kadar kimseye bildirilmez; o zaman hâlâ süren uyarılar bildirilir. Boş bir alan hepsini kapsar; * ile biten bir namespace ya da nesne, o adla başlayanları kapsar.',
    silCluster: 'Cluster', silAllClusters: 'tüm cluster’lar ve URL kontrolleri', silNamespace: 'Namespace', silAnyNs: 'tüm namespace’ler',
    silKind: 'Sorun', silAnyKind: 'tüm sorunlar', silObject: 'Nesne', silStarts: 'Başlangıç', silStartsHelp: 'Boş: şimdi.', silEnds: 'Bitiş',
    silComment: 'Neden', silCommentHint: 'deploy ya da kayıt numarası gibi', silEndBefore: 'Bitiş başlangıçtan sonra olmalı.',
    silSaved: 'Susturuldu, bitiş: {0}.', silEnd: 'Bitir', silEndTitle: 'Susturmayı bitir', silEndConfirm: 'Kapsadığı uyarılar bir sonraki kontrolden itibaren yeniden bildirilir.',
    silEnded: 'Susturma bitti.', silOn: 'açık', silAhead: 'ileride', silNone: 'Açık ya da ileride bir susturma yok.', silCovers: 'Kapsam', silWhen: 'Zaman', silBy: 'Kuran',
    'alert.LogLimit': 'Log satırları sınırı aştı', 'alert.SLOBurn': 'Hata bütçesi hızla tükeniyor',
    'alert.AgentVersion': 'Agent sürümü farklı',
    'alert.RegistryUnreachable': 'İmaj deposuna ulaşılamıyor', 'alert.RegistryMetadata': 'İmaj deposu metadata’sını kaydedemiyor',
    'alert.RegistryJobFailed': 'İmaj deposu görevi başarısız', 'alert.RegistryDamaged': 'İmaj deposunda bozuk blob’lar',
    'alert.RegistryQuota': 'İmaj deposu projesi kotasına yakın',
    'alert.RegistryVulnerableRunning': 'Zafiyetli imaj çalışıyor', 'alert.RegistryStoreFull': 'İmaj deposunun blob store’u doluyor',
    'alert.RegistryStoreProblem': 'İmaj deposunun blob store’u yanıt vermiyor', 'alert.SecurityFinding': 'Güvenlik bulgusu', 'alert.AppFinding': 'Uygulama taraması bulgusu',
    'alert.BackupFailed': 'Veritabanı yedeği alınamadı', 'alert.BackupLate': 'Veritabanının yeni yedeği yok', 'alert.RestoreFailed': 'Veritabanı yedeği geri dönmüyor',
    'alert.ReplicaBehind': 'Veritabanı replikası geride', 'alert.ReplicaMissing': 'Veritabanı replikası eksik', 'alert.DatabaseUnwatched': 'Veritabanı izlenemiyor',
    updates: 'Güncellemeler ve güvenlik',
    updHint: 'Çalışan sürümler ve daha yenileri. GitHub’a ve açık kaynak zafiyet veritabanı OSV.dev’e tarayıcınız kendisi sorar, çünkü sunucunun internete çıkışı olmayabilir. Yalnızca depoların adları (Kartal Gözü’nün ve Kubernetes’in) ve sürüm numaraları gönderilir.',
    updOff: 'Bu sunucuda yeni sürüm sorgusu kapalı (KARTAL_VERSION_LOOKUPS=false): sürümler yalnızca birbiriyle karşılaştırılıyor.',
    updAgain: 'Tekrar bak', updLooking: 'Sorgulanıyor…', updChecked: '{0} önce bakıldı', updFailed: 'Sorgulanamadı: {0}',
    updServer: 'Bu sunucu', updFrom: '{0} deposundan derlenmiş', updLicenses: 'Lisanslar', updCurrent: 'güncel', updBehind: '{0} yeni değişiklik var', updOneBehind: '1 yeni değişiklik var',
    updMore: 've {0} tane daha', updAll: 'Tüm değişiklikler GitHub’da', updDirty: 'commit edilmemiş değişikliklerle derlenmiş',
    'upd.noVersion': 'Bu sunucu sürüm bilgisi olmadan derlenmiş, karşılaştırılamıyor: VERSION vererek derleyin (make image bunu yapar).',
    'upd.notRecent': '{0}, deponun en yeni {1} commit’i arasında yok: ya daha eski bir derleme ya da depoda olmayan değişikliklerden derlenmiş.',
    'upd.notInRepo': 'Depoda {0} adında bir etiket ya da commit yok.',
    'upd.notComparable': '{0} bir commit ya da sürüm adı değil, depoyla karşılaştırılamıyor.',
    updAgents: 'Agent’lar', updAgentSame: 'sunucuyla aynı', updAgentDiffers: 'sunucunun sürümü ({0}) değil', updAgentNone: 'henüz raporlamadı',
    updAgentHint: 'Sunucudan farklı sürümdeki bir agent, sunucunun istediği her şeyi raporlamayabilir. Fark 30 dakika sürerse alarm olur.',
    updKube: 'Kubernetes', updWhereAPI: 'API sunucusu', updOneNode: '1 node', updNodes: '{0} node', updNoVulns: 'bilinen açık yok',
    updRelNewest: 'En yeni Kubernetes {0}, {1} önce çıktı', updRelEnded: 'Kubernetes {0} artık yama almıyor',
    updRelEndedHint: 'Bundan sonra bulunan açıklar onun için düzeltilmeyecek. Hâlâ yama alanlar {0} ve sonrası: oraya her seferinde bir minor sürüm atlayarak yükseltin.',
    updRelLast: 'Son yaması {0}, bu sürümden yeni.', updRelEndedPill: 'destek dışı', updRelBehind: '{1} için daha yeni bir yama çıktı: {0}', updRelBehindPill: 'yeni yama',
    updRelCurrent: 'Kubernetes {0} serisinin en son yaması', updRelCurrentPill: 'en son yama', updRelUnknown: 'Kubernetes {0} sorgulanan sürümler arasında yok',
    updVulns: '{0} bilinen açık, {1} tanesi yeni bir sürümde düzeltilmiş', updNotYet: 'henüz sorgulanmadı', updNoFix: 'henüz düzeltme yok',
    updFixedIn: '{0} sürümünde düzeltildi', updNoKube: 'Henüz hiçbir cluster sürümünü raporlamadı.',
    updDistro: 'Paketlenmiş Kubernetes dağıtımları (EKS, GKE, AKS, k3s, RKE2, OpenShift…) düzeltmeleri kendi sürümlerine de alabilir; son sözü onların duyuruları söyler. Sürümler, karşılık geldikleri upstream sürümüyle eşleştirilir.',
    'sev.CRITICAL': 'kritik', 'sev.HIGH': 'yüksek', 'sev.MODERATE': 'orta', 'sev.MEDIUM': 'orta', 'sev.LOW': 'düşük', 'sev.unknown': 'önemi bilinmiyor',
    viaMCP: 'MCP üzerinden, bir yapay zekâ asistanı ya da agent yaptı',
    alertsAfterBoth: 'Kritik bir sorun {0}, diğerleri {1} sürerse bildirilir; birlikte başlayan ya da biten sorunlar tek mesajda gider.',
    logRules: 'Log kuralları', lrAdd: 'Log kuralı', lrNew: 'Yeni log kuralı', lrEdit: 'Log kuralını düzenle', lrNone: 'Henüz log kuralı yok.',
    lrHint: 'Her kural, bir Elasticsearch veri kaynağında sorgusuna uyan log satırlarını son bir süre için dakikada bir sayar; izin verdiğinden fazlası uyarı olur. Pod’lar çalışmaya devam ederken bozulan şeyleri yakalar.',
    lrNoSource: 'Önce Keşfet’te bir Elasticsearch veri kaynağı bağlayın.',
    lrName: 'Ad', lrSource: 'Veri kaynağı', lrIndex: 'İndeks', lrIndexHint: 'veri kaynağınınki', lrQuery: 'Sorgu',
    lrQueryHelp: 'Keşfet’teki gibi Lucene sözdizimi: log.level:ERROR AND kubernetes.namespace:shop',
    lrWindow: 'Sayılacak süre: son', lrAbove: 'Şundan fazlaysa uyar', lrAboveHelp: 'satır; 0, tek satırda bile uyarır.', lrSeverity: 'Önem',
    lrLast: 'Son sayım', lrLimit: 'Sınır', lrIn: '{1} içinde {0} satırdan fazla', lrState: 'Durum',
    lrFiring: 'sınırı aştı', lrOk: 'sınırın altında', lrWaiting: 'henüz sayılmadı', lrFailed: 'sayılamadı',
    lrTry: 'Şimdi say', lrTried: 'Son {1} içinde {0} satır.', lrSaved: 'Log kuralı kaydedildi.',
    lrRemoveTitle: 'Log kuralını kaldır', lrRemoveConfirm: '{0} log kuralı uyarısıyla birlikte kaldırılsın mı?', lrRemoved: 'Log kuralı kaldırıldı.',
    slos: 'SLO ve hata bütçesi', sloAdd: 'SLO', sloNew: 'Yeni SLO', sloEdit: 'SLO’yu düzenle', sloNone: 'Henüz SLO yok.',
    sloHint: 'SLO, bir servisin isteklerinin birkaç günlük sürede ne kadarının başarılı olacağına dair sözdür; geri kalanı hata bütçesidir. Dakikada bir ölçülür, bütçe fazla hızlı tükenirse uyarı olur.',
    sloBoard: 'SLO panosu', sloName: 'Ad', sloService: 'Servis', sloTarget: 'Hedef (%)', sloWindow: 'Pencere', sloSource: 'İsteklerin sayıldığı yer',
    sloStore: 'Traefik (kendi metriklerimiz)', sloProm: 'Traefik ({0})', sloAPM: 'Elastic APM ({0})', sloMinIO: 'MinIO (kendi metriklerimiz)',
    sloServiceMinIO: 'MinIO’nun namespace’i ve iş yükü, örneğin storage/minio; yalnızca bir cluster’daki için production/storage/minio. Metrikleri toplanıyor olmalı: MinIO’yu açıp /minio/v2/metrics/cluster yolu için Sürekli topla deyin. 5xx yanıtlar hatalı istektir; cluster içindeki uygulamaların istekleri de sayılır.',
    sloServiceTraefik: 'Traefik metriklerindeki adı. *, iki tire arasında ne varsa onun yerine geçer; örneğin yönlendirme kuralıyla birlikte değişen hash. 5xx yanıtlar hatalı istektir.',
    sloServiceAPM: 'APM’deki adı (service.name). Sonucu failure olan işlemler hatalı sayılır; sonucu unknown olanlar hesaba katılmaz.',
    sloAllows: 'Her 10.000 istekten {0} tanesi hata verebilir.', sloNoCritical: 'Hedef bu kadar düşükken burn rate 14,4’ü hiç aşamaz: yalnızca uyarı çıkar, kritik çıkmaz.',
    sloNoAlert: 'Hedef bu kadar düşükken burn rate 6’yı hiç aşamaz: uyarı çıkmaz.',
    sloLeft: 'Kalan hata bütçesi', sloBurn: 'Burn rate', sloOver: '{1} için {0}', sloOf: '{1} istekten {0} tanesi hatalı',
    sloNoData: 'veri yok', sloNoDataHelp: 'Pencerede hiç istek yok: servis hakkında bir şey söylenemez, çalıştığı bile.',
    sloShort: 'Yalnızca son {0} için veri var; pencere {1}.', sloFailed: 'ölçülemedi', sloWaiting: 'henüz ölçülmedi',
    sloOk: 'bütçesi içinde', sloSpent: 'bütçe bitti', sloBurning: 'fazla hızlı tükeniyor', sloDays: '{0} gün', sloDay: '1 gün',
    sloTry: 'Şimdi ölç', sloTried: 'SLI {0}, hata bütçesinden kalan {1}.', sloSaved: 'SLO kaydedildi.',
    sloRemoveTitle: 'SLO’yu kaldır', sloRemoveConfirm: '{0} SLO’su uyarısıyla birlikte kaldırılsın mı?', sloRemoved: 'SLO kaldırıldı.',
    sloNoSource: 'Bu sunucu metrik saklamıyor: önce Keşfet’te bir Prometheus ya da Elasticsearch veri kaynağı bağlayın.',
    appmetrics: 'Metrikler', 'tab.scrape': 'Metrikler', 'capMissing.scrape': 'Bu cluster’ın agent’ı podların metriklerini okumuyor (KARTAL_POD_METRICS=false).',
    scrapeHint: 'Uygulamalar çoğu zaman istek, hata ya da kuyruk uzunluğu gibi kendi metriklerini :9100/metrics gibi bir adreste yayınlar. Portu seçip okuyun.',
    readMetrics: 'Oku', port: 'Port', path: 'Yol', metricsFilter: 'Metriklerde ara', nSeries: '{0} seri', moreSeries: '… ve {0} seri daha',
    truncatedMetrics: 'Pod burada gösterilenden fazlasını yayınlıyor.', noMetricsHere: 'Pod hiç metrik yayınlamadı.', moreMetrics: '{0} metrik daha göster',
    watch: 'İzle', watchTitle: 'Metriği izle', editWatch: 'İzlemeyi değiştir', watchTarget: 'Podlar', allPodsOf: '{0} altındaki tüm podlar',
    onlyThisPod: 'Yalnızca bu pod ({0})', watchSeries: 'Seri', allSeries: '{0}: tüm seriler', watchMetric: 'Metrik', watchLabels: 'Etiketler',
    watchLabelsHelp: 'Yalnızca bu etiketlere sahip seriler, örneğin code=500. Boş bırakılırsa hepsi.', watchRate: 'Saniyedeki artışı göster (sayaçlar için)',
    watchAggregate: 'Podlar üzerinden birleştirme', 'agg.sum': 'toplam', 'agg.avg': 'ortalama', 'agg.max': 'en yüksek', 'agg.min': 'en düşük',
    watchAbove: 'Şunun üstünde uyar', watchBelow: 'Şunun altında uyar', watchLimitHelp: 'İsteğe bağlı: değer bu sınırı geçtiği sürece uyarı verilir.',
    watchSaved: 'İzleme kaydedildi; grafiği Metrikler sayfasında.', watchRemoved: 'İzleme kaldırıldı.', removeWatch: 'Kaldır',
    removeWatchTitle: 'İzlemeyi kaldır', removeWatchConfirm: '{0} artık izlenmesin mi? Geçmişi silinir.', badLabels: 'Etiketleri virgülle ayrılmış ad=değer olarak yazın.',
    watchesHint: 'Sunucu bu metrikleri 30 saniyede bir podlardan okur ve bir günlüğünü bellekte tutar. Eklemek için bir pod ya da iş yükü açıp Metrikler sekmesine geçin.',
    noWatches: 'Henüz izlenen metrik yok. Yukarıdaki “Metrik yayınlayanları bul” ile başlayın ya da bir iş yükü açıp Metrikler sekmesine geçin; İzle ile eklediğiniz metrikler burada görünür.', noRunningPod: 'Çalışan podu yok; okunacak bir şey yok.', noPointsYet: 'İlk ölçümler bekleniyor.',
    last24h: '24 saat', perSecond: 'saniyede', limitAbove: 'Sınır', limitBelow: 'Alt sınır', podsRead: '{0} pod',
    findSources: 'Metrik yayınlayanları bul', findingSources: 'Her iş yükünün bir podunda metrikler deneniyor…', sourcesTitle: 'Metrik yayınlayanlar: {0}',
    sourcesHint: 'Her iş yükünün çalışan bir podu, olası portlarından soruldu; veritabanı gibi HTTP konuşmayan sunucuların portları atlandı. Birini açıp metriklerini görün; İzle ile eklediğiniz metriğin grafiği burada çıkar.',
    noSources: 'Sorulan {0} iş yükünden hiçbiri metrik döndürmedi.', sourcesUnfinished: 'Hepsine sormaya süre yetmedi; daha yakından bakmak için bir namespace seçin.',
    openMetrics: 'Metrikleri göster', 'col.address': 'Adres', 'col.metrics': 'Metrik', 'col.workload': 'İş yükü',
    certificates: 'Sertifikalar', uptime: 'URL kontrolleri', fromServer: 'Kartal Gözü sunucusundan denetlenir',
    'col.subject': 'Sertifika adı', 'col.issuer': 'Veren', 'col.expires': 'Bitiş', 'col.used': 'Doluluk', 'col.check': 'Kontrol',
    'col.last24h': 'Son 24 saat', 'col.uptime': 'Erişilebilirlik', 'col.response': 'Yanıt', 'col.certificate': 'Sertifika',
    expiresIn: '{0} sonra', expiredAgo: '{0} önce doldu', inodesUsed: 'inode: %{0} dolu', diskRoot: 'kök', diskImages: 'imajlar',
    diskHint: 'Bilinmiyor. Agent, KARTAL_VOLUME_STATS açıkken kubelet’lere sorar (rbac-volumes.yaml).',
    volumeUseHint: 'Bilinmiyor. Agent, KARTAL_VOLUME_STATS açıkken (rbac-volumes.yaml) çalışan bir pod’un bağladığı disklerin doluluğunu kubelet’lerden okur.',
    certificatesHint: 'kubernetes.io/tls Secret’larının tls.crt’sinden; agent’ta KARTAL_TLS_SECRETS açıkken (rbac-certificates.yaml). Anahtarlar hiç okunmaz. {0} gün içinde dolanlar işaretlenir.',
    checksHint: 'Sunucu her adresi kendisi sorar ve son 24 saatin sonuçlarını bellekte tutar. Cevap vermeyen bir adres ya da süresi yaklaşan bir sertifika uyarı oluşturur.',
    noChecks: 'Henüz URL kontrolü yok.', addCheck: 'Kontrol ekle', removeCheck: 'Kaldır', removeCheckTitle: 'Kontrolü kaldır',
    removeCheckConfirm: '{0} kontrolü kaldırılsın mı? Sonuçları da silinir.', checkSaved: 'Kontrol kaydedildi.', checkRemoved: 'Kontrol kaldırıldı.',
    'check.up': 'Çalışıyor', 'check.down': 'Cevap yok', 'check.waiting': 'Bekleniyor', upFor: '{0} süredir', checkName: 'Ad',
    checkURL: 'Adres', checkURLHelp: 'http ya da https; belirtilmezse https kullanılır. Adresi sunucunun kendisi sorar, oradan erişilebilir olmalı.',
    checkInterval: 'Sıklık', checkTimeout: 'Zaman aşımı (saniye)', checkStatus: 'Beklenen durum kodu', checkStatusHelp: 'Boş: 400’ün altındaki her kod.',
    checkContains: 'Cevapta geçmesi gereken metin', checkInsecure: 'Sertifikayı doğrulama (bitiş tarihi yine izlenir)',
    tryCheck: 'Şimdi dene', trying: 'Soruluyor…', tryOK: '✓ {1} ms içinde {0} döndü', certUntil: 'sertifika {0} tarihine kadar geçerli',
    hourFailed: '{0}: {2} istekten {1} tanesi başarısız', hourNone: '{0}: sonuç yok', newCheck: 'Yeni URL kontrolü', editCheck: 'URL kontrolü',
    critical: 'kritik', warning: 'uyarı',
    auditEmpty: 'Kartal Gözü üzerinden henüz bir değişiklik yapılmadı.',
    auditHint: 'Son 1000 değişiklik bellekte tutulur; sunucu logu hepsini saklar.', ok: 'tamam',
    storeTitle: 'Metrik deposu', storeDays: '{0} gün', storeSeries: 'bugün {0} seri', storeEvery: '{0} arayla',
    keptForever: 'silinene kadar saklanır', keptDays: '{0} gün saklanır', storeSettings: 'Ayarlar', storeDelete: 'Aralık sil',
    storeHint: 'Bu iş yüklerinin tüm metrikleri düzenli aralıklarla okunur ve sunucunun diskinde saklanır. Eklemek için bir iş yükünün Metrikler sekmesinde Sürekli topla’yı seçin ya da yukarıda bulunan kaynakları kullanın.',
    noTargets: 'Henüz toplanan bir şey yok.', collectAlways: 'Sürekli topla', collectTitle: 'Tüm metrikleri sürekli topla',
    collectHelp: 'Hedefin çalışan podlarının bu adreste yayınladığı tüm metrikler her turda cluster, namespace, pod ve workload etiketleriyle saklanır; siz silene kadar kalır.',
    collectInclude: 'Yalnızca eşleşen metrikler', collectExclude: 'Hariç tutulan metrikler',
    collectPatternHelp: 'Metrik adına uyan bir düzenli ifade, örneğin http_.*|process_.*; boşsa hepsi alınır.',
    collectSaved: 'Toplanıyor; ilk okuma birkaç saniye içinde gelir.', collectRemove: 'Durdur', collectRemoveTitle: 'Toplamayı durdur',
    collectRemoveConfirm: '{0} artık toplanmasın mı? Saklananlar siz silene kadar kalır.', collectRemoved: 'Artık toplanmıyor.',
    notReadYet: 'Henüz okunmadı', podsFailed: '{0} hatalı', 'col.samples': 'Örnek', 'col.lastRead': 'Son okuma',
    storeSettingsTitle: 'Metrik deposu ayarları', storeDir: 'Sunucuda {0} içinde saklanır.', storeInterval: 'Okuma aralığı',
    storeRetention: 'Saklama (gün)', storeRetentionHelp: '0: siz silene kadar hepsi saklanır.', storeSaved: 'Kaydedildi.',
    storeDeleteTitle: 'Saklanan metrikleri sil', storeFrom: 'Başlangıç', storeTo: 'Bitiş', storeOlder: '{0} günden eski', storeAll: 'Hepsi',
    storeDeleteHelp: 'Bu iki an arasındaki tüm örnekler, tüm cluster’larınki silinir. Tam günler doğrudan gider; uçlardaki günler yeniden yazılır.',
    storeDeleteConfirm: '{0} – {1} arasındaki tüm saklanan örnekler silinsin mi? Geri alınamaz.', storeDeleted: 'Silindi; {0} boşaldı.',
    storeThisDay: 'Bu gün', storeBadRange: 'Başlangıcı bitişten önce seçin.',
    explore: 'Keşfet', exStoreOff: 'Henüz sorgulanacak bir şey yok: bu sunucuda metrik deposu kapalı (KARTAL_DATA_DIR) ve veri kaynağı tanımlı değil.',
    exHelp: 'Shift+Enter sorguları çalıştırır. Yakınlaştırmak için grafikte sürükleyin. Lejantta bir seriye tıklamak yalnızca onu gösterir, Ctrl+tıklama gizler. $__rate_interval her zaman birkaç örnek içeren bir penceredir.',
    'unitShort.m': 'dk', 'unitShort.h': 'sa', 'unitShort.d': 'g', exApply: 'Uygula', exStep: 'Adım', exAuto: 'otomatik',
    'span.s': '{0} sn', 'span.m': '{0} dk', 'span.h': '{0} sa', 'span.d': '{0} gün', 'span.y': '{0} yıl',
    exRefresh: 'Şu aralıkla yeniden çalıştır', exOff: 'kapalı', exCustom: 'Özel', exZoomOut: 'Uzaklaş', exBack: 'Geri',
    exBrowse: 'Metriklere göz at', exRunning: 'Çalışıyor…', exRun: 'Çalıştır', exAddQuery: 'Sorgu ekle', exQuery: 'Sorgu',
    exPlaceholder: 'Bir sorgu, örneğin sum by (pod) (rate(http_requests_total[$__rate_interval]))', exLegend: 'Lejant, örneğin {{pod}}',
    exBuilder: 'Oluşturucu', exShow: 'Göster', exHide: 'Gizle', exRemove: 'Kaldır', exLabel: 'etiket', exFunction: 'işlev',
    exNone: 'yok', exPercentile: '{0}. yüzdelik', exMetric: 'Metrik', exFn: 'İşlev', exAgg: 'Topla', exAny: 'hepsi',
    exBy: 'Grupla', exSearch: 'Metriklerde ara', 'col.series': 'Seri', exNoMetrics: 'Bu zaman aralığında henüz saklanan bir şey yok.',
    exBrowseTitle: 'Saklanan metrikler', exBrowseHint: 'Grafiğini çizmek için birini seçin: sayaçlar hızıyla, histogramlar 95. yüzdelikleriyle çizilir.',
    exSeries: '{0} seri', exGraph: 'Grafik', exTable: 'Tablo', exRangeInfo: '{0} – {1} · adım {2}', exMode: 'Çizim',
    exLines: 'çizgi', exArea: 'alan', exStacked: 'yığılmış', exUnit: 'Birim', 'unit.auto': 'otomatik', 'unit.none': 'sayı',
    'unit.bytes': 'bayt', 'unit.bytesSec': 'bayt/sn', 'unit.seconds': 'saniye', 'unit.ms': 'milisaniye',
    'unit.percentUnit': 'yüzde (0–1)', 'unit.percent': 'yüzde (0–100)', 'unit.perSec': 'saniyede', exCSV: 'CSV',
    exEmpty: 'Yukarıya bir sorgu yazın, oluşturucuyu kullanın ya da saklanan metriklere göz atın.', exFailed: 'Sorgular başarısız oldu; yukarıdaki hatalara bakın.',
    exNoData: 'Bu zaman aralığında veri yok. Depoda yalnızca Sürekli topla ile toplanan iş yüklerinin metrikleri bulunur (Metrikler sayfası).',
    exAllHidden: 'Tüm seriler gizli; lejanttan birine tıklayın.', exMean: 'Ort.', exMax: 'Maks.', exMin: 'Min.', exLast: 'Son',
    exLegendHelp: 'Tıklama: yalnızca bu seri. Ctrl+tıklama: gizle ya da göster.', exMore: '{0} seri daha listelenmedi',
    exTooMany: 'Aynı anda en fazla {0} sorgu olabilir.',
    exGrey: 'İlk {1} seriden sonraki {0} seri gri çiziliyor; adları lejantta ve imlecin altında.',
    exStore: 'Kartal Gözü deposu', exSource: 'Kaynak', exSourceGone: 'kaynak bulunamadı', exLogs: 'Loglar', exIndex: 'İndeks',
    exLucene: 'Sorgu (Lucene)', exLogLines: 'Satır', exStat: 'İstatistik', exField: 'Alan', exTop: 'İlk',
    'es.count': 'sayı', 'es.avg': 'ortalama', 'es.sum': 'toplam', 'es.min': 'en az', 'es.max': 'en çok', 'es.cardinality': 'farklı değer sayısı',
    exMoreThan: '{0}’den fazla', exLogsOf: '{0} sorgusunun logları · {1}', exLogsCount: '{1} kayıttan {0} tanesi gösteriliyor', exNoLogs: 'Bu aralıkta belge yok.',
    dsButton: 'Veri kaynakları', dsTitle: 'Veri kaynakları',
    dsHint: 'Explore’un depoyla birlikte sorguladığı Prometheus ve Elasticsearch sunucuları. Onlara sunucunun kendisi sorar ya da yalnızca bir cluster ulaşabiliyorsa o cluster’ın agent’ı; o agent adresi KARTAL_DATASOURCE_URLS’te listelemelidir.',
    dsNone: 'Henüz veri kaynağı yok.', dsAdd: 'Kaynak ekle', dsNew: 'Yeni veri kaynağı', dsEdit: 'Veri kaynağını düzenle', dsName: 'Ad', dsType: 'Tür',
    dsURL: 'Adres', dsURLHelp: 'API’nin altında bulunduğu adres, örneğin http://prometheus-server.monitoring.svc:9090 ya da https://elastic.example.org:9200.',
    dsVia: 'Soran', dsViaServer: 'Kartal Gözü sunucusu', dsViaAgent: '{0} agent’ı', dsViaHelp: 'Agent, yalnızca kendi cluster’ının ulaştığı yere ulaşır.',
    dsCluster: 'Verisi şu cluster’ın', dsClusterNone: 'hiçbiri', dsClusterHelp: 'Verinin ait olduğu cluster. Tüm metrikler gibi kaynakları da yalnızca her cluster ve namespace’te admin olanlar sorgular.',
    dsNsLabel: 'Namespace etiketi ya da alanı', dsNsHelp: 'Namespace’leri ayıran şey: Prometheus’ta namespace, filebeat belgelerinde kubernetes.namespace.',
    dsAuth: 'Kimlik doğrulama', 'dsAuth.none': 'yok', 'dsAuth.basic': 'kullanıcı adı ve şifre', 'dsAuth.bearer': 'bearer token', 'dsAuth.apikey': 'API anahtarı (Elasticsearch)',
    dsUser: 'Kullanıcı adı', dsPassword: 'Şifre', dsToken: 'Token ya da anahtar', dsKeep: 'kayıtlı; değiştirmek için yazın', dsInsecure: 'Sertifikasını doğrulama',
    dsInterval: 'Toplama aralığı (saniye)', dsIntervalHelp: 'Hedeflerini ne sıklıkla okuduğu; $__rate_interval buna göre hesaplanır. Boşsa 30.',
    dsIndex: 'İndeks deseni', dsTimeField: 'Zaman alanı', dsMessageField: 'Mesaj alanı',
    dsTest: 'Dene', dsTesting: 'Soruluyor…', dsTestOK: 'Yanıt veriyor: {0}', dsSaved: 'Veri kaynağı kaydedildi.', dsRemove: 'Kaldır',
    dsRemoveTitle: 'Veri kaynağını kaldır', dsRemoveConfirm: '{0} artık sorgulanmayacak. Kaldırılsın mı?', dsRemoved: 'Veri kaynağı kaldırıldı.',
    users: 'Kullanıcılar', userAdd: 'Kullanıcı ekle', userEdit: 'Kullanıcıyı düzenle', userRole: 'Rol', userGrant: 'Yetki', userBy: 'Ekleyen', userChanged: 'Değişiklik',
    userGrantHelp: 'viewer, operator ya da admin; yalnızca bazı yerlerde: operator@production/payments+staging/*',
    userPasswordHelp: 'En az 10 karakter.', userPasswordKeep: 'Boş bırakılırsa şifre değişmez.', userPasswordAgain: 'Şifre (tekrar)',
    userPasswordsDiffer: 'Şifreler aynı değil.', userAdded: 'Kullanıcı eklendi.', userSaved: 'Kullanıcı kaydedildi; açık oturumları kapandı.',
    userRemoveTitle: 'Kullanıcıyı sil', userRemoveConfirm: '{0} silinsin mi? Açık oturumları kapanır.', userRemoved: 'Kullanıcı silindi.',
    usersHint: 'Kullanıcı adı ve burada tutulan bir şifreyle girenler. Değişiklik hemen geçerli olur ve kişinin açık oturumlarını kapatır.',
    usersNone: 'Henüz kullanıcı yok. Bir tane eklendiğinde giriş ekranı kullanıcı adı ve şifre sorar.',
    usersFixed: 'Sunucunun başlangıç kullanıcıları', usersFixedHint: 'KARTAL_USERS ve admin token’ından gelir; tanımlandıkları yerde değiştirilir.',
    usersDirectory: 'Dizindeki (Active Directory ya da LDAP) kişiler kendi hesaplarıyla girer; rollerini grupları belirler.',
    'admin.users': 'Kullanıcılar',
    'admin.groups': 'Gruplar',
    'admin.access': 'Erişim',
    'admin.sessions': 'Oturumlar',
    'admin.audit': 'Denetim',
    'admin.status': 'Durum',
    'admin.enabled': 'etkin',
    'admin.disabled': 'devre dışı',
    'admin.noAccess': 'erişimi yok',
    'admin.ownGrants': 'Kendi yetkileri',
    'admin.grants': 'Yetkiler',
    'admin.everywhere': 'her yerde',
    'admin.enable': 'Etkinleştir',
    'admin.disable': 'Devre dışı bırak',
    'admin.enableConfirm': '{0} yeniden giriş yapabilsin mi?',
    'admin.disableConfirm': '{0} artık giriş yapamaz, açık oturumları kapanır. Devre dışı bırakılsın mı?',
    'admin.notYourself': 'Kendi hesabınız olamaz; başka bir yönetici yapabilir',
    'admin.enabledDone': '{0} yeniden giriş yapabilir.',
    'admin.disabledDone': '{0} devre dışı; oturumları kapandı.',
    'admin.fullName': 'Ad soyad',
    'admin.email': 'E-posta',
    'admin.grantsHelp': 'Bir cluster ve namespace’te bir rol. “Desen yaz…” ile * ile biten bir ad, o adla başlayanların hepsi (team-*). Node’lar dahil cluster’ın tamamı için “Tüm namespace’ler” kalsın.',
    'admin.allClusters': 'Tüm cluster’lar (*)',
    'admin.typePattern': 'Desen yaz… (team-*)',
    'admin.groupsHelp': 'Kişi bu grupların verdiği yetkileri de alır.',
    'admin.noGroupsYet': 'Henüz grup yok; Gruplar sekmesinden ekleyin.',
    'admin.disabledHelp': 'Devre dışı: giriş yapamaz',
    'admin.saveEndsSessions': 'Kaydetmek kişinin açık oturumlarını kapatır; değişiklik hemen geçerli olur.',
    'admin.addGrant': 'Yetki ekle',
    'admin.clusterGrants': 'Cluster ve namespace’ler', 'admin.registryGrants': 'İmaj deposu projeleri',
    'admin.registryGrantsHelp': 'Bir projede ya da hepsinde (*) rol. Hiçbir cluster’a erişim vermez.',
    'admin.noRegistryGrants': 'Kendine ait bir imaj deposu projesi rolü yok.',
    'admin.everywhereNote': 'Her cluster ve namespace’te (* / *) bir rol her yerde geçerlidir: imaj deposunun projelerinde de.',
    'admin.regRole.viewer': 'Görüntüleyici (pull)', 'admin.regRole.operator': 'Operatör (push, tag, sil)',
    'admin.regRole.admin': 'Yönetici (ayarlar ve üyeler)', 'admin.kind.robot': 'robot hesabı',
    'admin.fromRobot': 'robot hesabı', 'admin.fromRule': '{0} dizin kuralı',
    'admin.accessWhat': 'Nerede', 'admin.accessClusterOpt': 'Bir cluster ya da namespace', 'admin.accessProjectOpt': 'Bir imaj deposu projesi',
    'admin.accessProjectHint': 'İmaj deposunun bir projesinde kimin ne yapabileceği ve nedeni: projenin üyeleri.',
    'admin.addEverywhere': 'Her yerde',
    'admin.addRegistry': 'İmaj deposu projesi', 'admin.allProjects': 'Tüm projeler (*)', 'admin.registryScope': 'İmaj deposu',
    'admin.badProject': '“{0}” bir imaj deposu projesi değil: harf, rakam, . _ - ya da * (tek başına ya da sonda).',
    'admin.noGrants': 'Yetki yok: yalnızca gruplarının verdikleri.',
    'admin.badScope': '“{0}” bir cluster/namespace değil: harf, rakam, . _ - ya da * (tek başına ya da sonda).',
    'admin.directory': 'Dizin (Active Directory / LDAP)',
    'admin.directoryGroup': 'Dizin grubu',
    'admin.noRules': 'KARTAL_LDAP_GROUPS’ta kural yok; yalnızca buradaki gruplara eşlenen dizin grupları giriş yapabilir.',
    'admin.directoryMapHint': 'Bu kurallar KARTAL_LDAP_GROUPS’ta tanımlı. Bir dizin grubuna buradan yetki vermek için Gruplar sekmesinde bir gruba eşleyin.',
    'admin.groupsHint': 'Grup, yetkilerini üyelerine verir: içinde adı geçen kullanıcılara ve ona eşlenen dizin gruplarının üyelerine. Değişiklik açık oturumlarını kapatır.',
    'admin.groupAdd': 'Grup ekle',
    'admin.groupEdit': 'Grubu düzenle',
    'admin.group': 'Grup',
    'admin.description': 'Açıklama',
    'admin.members': 'Üyeler',
    'admin.otherMembers': 'Diğer üyeler',
    'admin.directoryGroups': 'Dizin grupları',
    'admin.otherMembersHelp': 'Yukarıda olmayan kişiler, giriş yaptıkları adla (örneğin dizin kullanıcıları); virgül ya da satırla ayırın.',
    'admin.directoryGroupsHelp': 'Her satıra bir tane: CN (K8s-Operators) ya da tam DN. Üyeleri dizinle girdiklerinde bu grubun yetkilerini alır.',
    'admin.noUsersYet': 'Henüz kullanıcı yok.',
    'admin.groupsNone': 'Henüz grup yok. Grup, aynı yetkileri birçok kişiye birden verir.',
    'admin.groupSaveEndsSessions': 'Kaydetmek, değişiklikten önce ve sonra grubun kapsadığı herkesin açık oturumlarını kapatır.',
    'admin.groupAdded': 'Grup eklendi.',
    'admin.groupSaved': 'Grup kaydedildi; üyelerinin oturumları kapandı.',
    'admin.groupRemoveTitle': 'Grubu sil',
    'admin.groupRemoveConfirm': '{0} silinsin mi? Üyeleri grubun verdiği yetkileri kaybeder, oturumları kapanır.',
    'admin.groupRemoved': 'Grup silindi.',
    'admin.accessHint': 'Bir cluster’ın bir namespace’inde kimin ne yapabildiği ve neden. Cluster’ın tamamı (node’lar, cluster çapındaki nesneler) için namespace’i boş bırakın.',
    'admin.accessNote': 'Dizin kullanıcıları dizin gruplarının verdiğini de alır; kimin hangi grupta olduğunu dizin bilir.',
    'admin.wholeCluster': 'cluster’ın tamamı',
    'admin.somewhere': 'bir yerinde',
    'admin.who': 'Kim',
    'admin.kind': 'Tür',
    'admin.because': 'Nereden',
    'admin.kind.user': 'kullanıcı',
    'admin.kind.fixed': 'başlangıç kullanıcısı',
    'admin.kind.group': 'grup',
    'admin.kind.rule': 'dizin kuralı',
    'admin.kind.dirgroup': 'dizin grubu',
    'admin.fromOwn': 'kendi',
    'admin.fromStart': 'KARTAL_USERS',
    'admin.fromGroup': '{0} grubu',
    'admin.nobodyHere': 'Burada kimsenin yetkisi yok.',
    'admin.accessOf': '{0} erişimi',
    'admin.accessDirectoryNote': 'Dizinle girerse dizin grupları daha fazlasını verebilir.',
    'admin.sessionsHint': 'Şifreyle ya da dizinle giriş yapmış kişiler. Oturumlar sunucunun belleğinde tutulur, sunucu yeniden başlayınca kapanır.',
    'admin.sessionsNone': 'Oturumla giriş yapmış kimse yok.',
    'admin.signedInWith': 'Giriş yolu',
    'admin.viaDirectory': 'dizin',
    'admin.viaPassword': 'şifre',
    'admin.started': 'Başladı',
    'admin.expires': 'Bitiyor',
    'admin.you': 'siz',
    'admin.endSession': 'Oturumu kapat',
    'admin.endConfirm': '{0} bu oturumdan çıkarılsın mı?',
    'admin.endOwnConfirm': 'Bu sizin oturumunuz: çıkış yapacaksınız. Kapatılsın mı?',
    'admin.sessionEnded': '{0} oturumdan çıkarıldı.',
    ownPassword: 'Şifremi değiştir', currentPassword: 'Mevcut şifre', newPassword: 'Yeni şifre', ownPasswordSaved: 'Şifre değiştirildi.',
    spaceCluster: 'Küme', spaceObserve: 'Metrikler', spaceClusterTitle: 'Küme yönetimi', spaceObserveTitle: 'Metrikler',
    spaceClusterHelp: 'Her cluster’ın iş yükleri, node’ları, logları, YAML’ı, sürümleri ve değişiklikleri.',
    spaceObserveHelp: 'Panolar, Keşfet, uygulamaların yayınladığı metrikler, uyarılar ve URL kontrolleri.',
    chooseSpace: 'Neyi açmak istersiniz?',
    spaceRegistry: 'İmajlar', spaceRegistryTitle: 'İmaj deposu',
    spaceAdmin: 'Yönetim', spaceAdminTitle: 'Yönetim',
    spaceAdminHelp: 'Kim neyi yapabilir: kullanıcılar, gruplar ve robot hesapları; bir cluster’a, namespace’e ya da imaj deposu projesine kimin eriştiği.',
    groups: 'Gruplar', access: 'Erişim', sessions: 'Oturumlar', adminlog: 'Denetim', modules: 'Modüller',
    'mod.registry': 'İmaj deposu', 'mod.logs': 'Loglar', 'mod.databases': 'Veritabanları', 'mod.buckets': 'Bucket’lar', 'mod.on': 'açık', 'mod.isOff': 'kapalı', 'mod.missing': 'kurulu değil',
    'mod.turnOn': 'Aç', 'mod.turnOff': 'Kapat', 'mod.open': 'Sayfasına git', 'mod.nowOn': '{0} açıldı.', 'mod.nowOff': '{0} kapatıldı.', 'mod.offTitle': '{0} kapatılsın mı?',
    'mod.about.registry': 'İmajların projeleri, taramaları, temizliği ve kopyalanması; kendi bölümünde.',
    'mod.about.logs': 'Bütün pod’ların ve sunucuların saklanan satırlarında arama; kendi bölümünde.',
    'mod.about.databases': 'PostgreSQL veritabanları: anlık durumları, bucket’a zamanlanmış yedekler ve yedeğin işe yaradığını gösteren geri dönüş denemeleri.',
    'mod.install.registry': 'Önce kartal-registry kurulmalı ve sunucuya KARTAL_REGISTRY_URL verilmeli.',
    'mod.install.logs': 'Önce kartal-logs kurulmalı ve sunucuya KARTAL_LOGS_URL verilmeli.',
    'mod.about.buckets': 'S3 bucket’ları: içlerinde ne olduğu ve ne kadar yer tuttuğu, dosya indirme, bir süre çalışan bağlantılar ve eski dosyaları silen kurallar. Yedeklerin gittiği bucket’lar da burada görünür.',
    'mod.install.databases': 'Bu sunucu onsuz başlatılmış.', 'mod.install.buckets': 'Bu sunucu onsuz başlatılmış.',
    'mod.off.registry': 'Sayfaları, uyarıları ve MCP araçları kalkar. İmaj çekme, gönderme ve robot hesapları çalışmaya devam eder; node’lar ve CI bunlara ihtiyaç duyar. Deponun kendisini durdurmak için kartal-registry’yi 0’a ölçekleyin.',
    'mod.off.logs': 'Sayfaları ve log uyarıları kalkar. Satırlar toplanmaya ve saklanmaya devam eder. Onu durdurmak için kartal-logs’u 0’a ölçekleyin.',
    'mod.off.databases': 'Sayfaları ve uyarıları kalkar, zamanlanmış yedekler yeniden açılana kadar DURUR. Yapılan ayarlar ve bucket’lardaki yedekler kalır.',
    'mod.off.buckets': 'Sayfaları kalkar. Bucket’lar ve kuralları olduğu gibi kalır, yedekler sürer, verilmiş bağlantılar süreleri dolana kadar çalışır.',
    'mod.agents': '{1} cluster’dan {0} tanesinin agent’ında hazır: {2}',
    'mod.hint': 'Kapalı bir modül herkes için kapalıdır. Her açma ve kapatma denetim kaydına yazılır.',
    spaceData: 'Veri', spaceDataTitle: 'Veri', spaceDataHelp: 'PostgreSQL veritabanları ve yedekleri ile dosyaların durduğu S3 bucket’ları.',
    databases: 'Veritabanları', database: 'Veritabanı', buckets: 'Bucket’lar', bucket: 'Bucket',
    'dbx.off': 'Veritabanları modülü kapalı ya da bir cluster’ın tamamında admin değilsiniz. Her şeyin admini onu Yönetim → Modüller’den açar.',
    'dbx.cardRestore': 'Geri dönüş denemeleri', 'dbx.hint': 'Her veritabanının kendi hakkında söyledikleri, cluster’ının agent’ından canlı gelir. Yedekler cluster’ın içinde alınır ve doğrudan sizin bucket’ınıza gider.',
    'dbx.noClusters': 'Hiçbir cluster’ın tamamında admin değilsiniz.',
    'dbx.noneCapable': 'Henüz hiçbir cluster’ın agent’ı veritabanları için ayarlı değil: agent’ın deployment’ında KARTAL_DATABASES (yedekler için KARTAL_DATABASE_BACKUPS) "true" yapılmalı ve rbac-databases.yaml uygulanmalı.',
    'dbx.offline': '{0} agent’ı çevrimdışı.', 'dbx.agentOff': '{0} agent’ı veritabanlarına bakmıyor: deployment’ında KARTAL_DATABASES "true" yapılmalı.',
    'dbx.lookFailed': '{0} yedeklerine bakılamadı:', 'dbx.add': 'Veritabanı ekle', 'dbx.none': 'Henüz veritabanı yok. İlkini ekleyin.', 'dbx.open': 'Aç',
    'dbx.noBackup': 'yedeği yok', 'dbx.running': '{0} önce başladı, yedek alınıyor', 'dbx.failed': 'son yedek {0} önce başarısız oldu', 'dbx.lastGood': '{0} önce', 'dbx.notKnown': 'henüz bakılmadı',
    'dbx.neverBacked': 'henüz yok', 'dbx.byHand': 'elle', 'dbx.daily': 'her gün {0} ({1}), {2} gün saklanır', 'dbx.notTried': 'henüz denenmedi', 'dbx.trying': 'geri yükleniyor…',
    'dbx.restorable': 'geri dönülebilir', 'dbx.notRestorable': 'geri dönmüyor', 'dbx.cameBack': '{0} önce · {1} tablo, {2} satır',
    'dbx.backupNow': 'Şimdi yedekle', 'dbx.drillNow': 'Geri dönmeyi dene', 'dbx.drillTitle': 'Son yedeği geçici bir PostgreSQL’e geri yükler ve gelenleri sayar; veritabanının kendisine dokunulmaz',
    'dbx.backupStarted': '{0} yedeği başladı.', 'dbx.drillStarted': '{0} son yedeği geçici bir veritabanına geri yükleniyor.',
    'dbx.removeTitle': '{0} kaldırılsın mı?', 'dbx.removeText': 'Yalnızca Kartal Gözü onu unutur; veritabanının kendisine dokunulmaz.',
    'dbx.removeWithBackups': 'Zamanlanmış yedekleri DURUR. Veritabanına ve bucket’taki yedeklere dokunulmaz; eski yedekler de artık silinmez.',
    'dbx.orphans': 'Kimsenin istemediği yedekler', 'dbx.orphansHint': 'Bu CronJob’lar bu sunucunun tanımadığı veritabanlarını yedekliyor: ya agent yokken kaldırıldılar ya da başka bir sunucuya aitler.',
    'dbx.orphanRemove': 'CronJob’ı kaldır', 'dbx.orphanText': '{0} silinir ve aldığı yedekler durur. Bucket’taki yedekler kalır.',
    'dbx.col.name': 'Veritabanı', 'dbx.col.schedule': 'Zamanı', 'dbx.col.backup': 'Son sağlam yedek', 'dbx.col.restore': 'Geri dönüş denemesi', 'dbx.col.database': 'Veritabanı', 'dbx.col.size': 'Boyut',
    'dbx.col.sessions': 'Oturum', 'dbx.col.hit': 'Önbellekten', 'dbx.col.commits': 'Commit', 'dbx.col.rollbacks': 'Rollback', 'dbx.col.deadlocks': 'Deadlock', 'dbx.col.temp': 'Geçici dosya',
    'dbx.col.replica': 'Replika', 'dbx.col.client': 'Adres', 'dbx.col.state': 'Durum', 'dbx.col.sync': 'Eşleme', 'dbx.col.behind': 'Geride', 'dbx.col.lag': 'Gecikme', 'dbx.col.slot': 'Slot', 'dbx.col.type': 'Tür',
    'dbx.col.kept': 'Tutulan WAL', 'dbx.col.session': 'Oturum', 'dbx.col.statement': 'Sorgu', 'dbx.col.age': 'Süre', 'dbx.col.total': 'Toplam süre', 'dbx.col.calls': 'Çağrı', 'dbx.col.mean': 'Ortalama',
    'dbx.col.rows': 'Satır', 'dbx.col.table': 'Tablo', 'dbx.col.live': 'Satır', 'dbx.col.dead': 'Ölü satır', 'dbx.col.seq': 'Tam tarama', 'dbx.col.idx': 'İndeks taraması', 'dbx.col.vacuum': 'Son vacuum',
    'dbx.col.when': 'Başladı', 'dbx.col.took': 'Sürdü', 'dbx.col.result': 'Sonuç',
    'dbx.tab.status': 'Durum', 'dbx.tab.sessions': 'Oturumlar ve kilitler', 'dbx.tab.statements': 'En ağır sorgular', 'dbx.tab.tables': 'Tablolar', 'dbx.tab.backups': 'Yedekler', 'dbx.tab.console': 'SQL konsolu',
    'dbx.asked': '{0} itibarıyla ({1} ms)', 'dbx.cannotAsk': 'Veritabanına sorulamadı', 'dbx.wholeStatement': 'Tamamını görmek için tıklayın',
    'dbx.w.connections': '{1} bağlantıdan {0} tanesi kullanımda: yakında yenileri reddedilecek.', 'dbx.w.blocked': '{0} oturum, başkasının tuttuğu bir kilidi bekliyor.',
    'dbx.w.idle': '{0} numaralı oturum ({1}) {2} süredir hiçbir şey yapmadan açık bir transaction tutuyor.', 'dbx.w.long': '{0} numaralı oturum ({1}) {2} süredir tek bir sorgu çalıştırıyor.',
    'dbx.w.slot': '{0} replikasyon slotunu kimse okumuyor ve {1} WAL tutuyor: disk dolacak.', 'dbx.w.replica': '{0} replikası {1} geride.', 'dbx.w.behind': 'Bu replika {0} geride.',
    'dbx.w.xid': '{0} {1} transaction yaşında: 2 milyara varmadan VACUUM FREEZE gerekiyor.',
    'dbx.seesLittle': '{0} kullanıcısı yalnızca kendi oturumlarını ve sorgularını görüyor. Ona pg_monitor rolünü verin.',
    'dbx.connections': 'Bağlantı', 'dbx.active': 'Şu an çalışan', 'dbx.idleInTx': 'Boşta transaction', 'dbx.size': 'Boyut', 'dbx.hit': 'Önbellekten', 'dbx.up': 'Ayakta', 'dbx.attention': 'İlgilenilmesi gerekenler',
    'dbx.databases': 'Bu sunucudaki veritabanları', 'dbx.replication': 'Replikasyon', 'dbx.isReplica': 'Bu sunucu yalnızca okunan bir replika, {0} geride.', 'dbx.slots': 'Replikasyon slotları',
    'dbx.inUse': 'kullanımda', 'dbx.unused': 'okuyan yok', 'dbx.slotsHint': 'Kimsenin okumadığı bir slot WAL’i sonsuza kadar tutar. Replikası bir daha gelmeyecekse pg_drop_replication_slot ile silin.',
    'dbx.skipped': 'Okunamayanlar', 'dbx.signedInAs': '{0} olarak bağlanıldı', 'dbx.encrypted': 'TLS ile', 'dbx.plain': 'TLS’siz',
    'dbx.sessionsHint': 'Şu an bağlı olanlar; önce bekleyenler ve onları bekletenler. Sorgulardaki değerler kişisel olabilir: yalnızca cluster’ın tamamının adminleri görür.',
    'dbx.noSignal': 'Buradan sorgu iptal etmek için kullanıcıya pg_signal_backend rolünü verin.', 'dbx.noWrite': 'Buradan sorgu iptal etmek için agent değişikliğe izin vermeli (KARTAL_ALLOW_WRITE).',
    'dbx.blockedBy': 'PID {0} bekleniyor', 'dbx.holds': '{0} oturumu bekletiyor', 'dbx.xact': 'transaction {0}', 'dbx.cancel': 'Sorguyu iptal et', 'dbx.terminate': 'Bağlantıyı kes', 'dbx.noSessions': 'Bağlı kimse yok.',
    'dbx.cancelTitle': '{0} sorgusu iptal edilsin mi?', 'dbx.cancelText': 'Sorgu durur ve transaction’ı başarısız olur; bağlantı kalır.',
    'dbx.terminateTitle': '{0} bağlantısı kesilsin mi?', 'dbx.terminateText': 'Transaction’ı geri alınır ve bağlantı kapanır. Çoğu uygulama kendiliğinden yeniden bağlanır.',
    'dbx.statements.missing': 'PostgreSQL burada henüz sorgu istatistiği tutmuyor. Veritabanının admini şununla açar:',
    'dbx.statements.unloaded': 'pg_stat_statements yüklü değil: postgresql.conf’a ekleyin, PostgreSQL’i yeniden başlatın, sonra çalıştırın:',
    'dbx.statementsHint': 'İstatistikler son sıfırlandığından beri toplamda en çok süre alan sorgular. Değerlerini PostgreSQL kendisi dışarıda bırakır.', 'dbx.noStatements': 'Henüz sorgu yok.',
    'dbx.tablesHint': 'Bu veritabanının en büyük tabloları. Çok ölü satır, autovacuum’un yetişemediğini; büyük bir tabloda çok tam tarama, bir indeksin eksik olabileceğini gösterir.', 'dbx.never': 'hiç', 'dbx.agoSpan': '{0} önce',
    'dbx.noTables': 'Tablo yok.', 'dbx.noBackupYet': 'Bu veritabanı için yedek ayarlanmamış. Düzenleyip bir bucket ve saat verin.', 'dbx.backupsOff': 'Bu cluster’ın agent’ı yedek almıyor: deployment’ında KARTAL_DATABASE_BACKUPS "true" yapılmalı.',
    'dbx.kept': '{0} yedek, toplam {1}', 'dbx.drillEvery': 'Son yedek {0} günde bir geçici bir veritabanına geri yüklenir.', 'dbx.drillByHand': 'Geri dönüş yalnızca elle denenir.',
    'dbx.done': 'bitti', 'dbx.runs': 'sürüyor', 'dbx.didFail': 'başarısız', 'dbx.broughtBack': '{0} tablo ve {1} satır geri geldi', 'dbx.runsTitle': 'Yedekler', 'dbx.drillsTitle': 'Geri dönüş denemeleri',
    'dbx.noRuns': 'Henüz yedek yok.', 'dbx.noDrills': 'Geri dönüş henüz denenmedi.', 'dbx.backupsHint': 'Dosyalar pg_dump’ın custom biçimindedir. Birini geri yüklemek için: pg_restore --no-owner -d YENI_VERITABANI dosya.dump',
    'dbx.consoleOff': 'Bu veritabanının SQL konsolu kapalı. Açmak için veritabanını düzenleyin.', 'dbx.consoleAgentOff': 'Bu cluster’ın agent’ı sorgu çalıştırmıyor: deployment’ında KARTAL_DATABASE_CONSOLE "true" yapılmalı.',
    'dbx.run': 'Çalıştır', 'dbx.consoleHint': 'Yalnızca okur: tek sorgu, uzarsa kesilir. Denetim kaydına değerleri olmadan yazılır.', 'dbx.rowsIn': '{0} satır, {1} ms', 'dbx.cut': 'devamı var, gösterilmiyor',
    'dbx.addTitle': 'Veritabanı ekle', 'dbx.editTitle': '{0} düzenle', 'dbx.save': 'Kaydet', 'dbx.saved': '{0} kaydedildi.', 'dbx.prepare': 'Önce cluster’da yapılacaklar',
    'dbx.prepareHelp': 'Parolalar buraya hiç yazılmaz: agent onları veritabanının kendi namespace’indeki Secret’lardan okur, yalnızca bu etiketi taşıyanlardan.',
    'dbx.f.name': 'Ad', 'dbx.f.nameHelp': 'Küçük harf, rakam ve tire; sonradan değiştirilemez.', 'dbx.f.cluster': 'Cluster', 'dbx.f.namespace': 'Namespace', 'dbx.f.service': 'Service', 'dbx.f.serviceHelp': 'PostgreSQL’in önündeki Service.',
    'dbx.f.port': 'Port', 'dbx.f.database': 'Veritabanı adı', 'dbx.f.secret': 'Secret', 'dbx.f.secretHelp': 'Parolanın olduğu Secret.', 'dbx.f.passwordKey': 'Parolanın olduğu alan', 'dbx.f.user': 'Kullanıcı',
    'dbx.f.tls': 'TLS', 'dbx.tls.prefer': 'sunuyorsa', 'dbx.tls.require': 'her zaman', 'dbx.tls.disable': 'hiçbir zaman',
    'dbx.f.console': 'SQL konsolu: adminler burada yalnızca okuyan sorgular çalıştırabilir', 'dbx.f.backups': 'Yedekler', 'dbx.f.enabled': 'Her gün yedekle', 'dbx.f.time': 'Saat', 'dbx.f.zone': 'Saat dilimi', 'dbx.f.keep': 'Sakla (gün)',
    'dbx.f.keepHelp': 'En yenisi hiç silinmez.', 'dbx.f.drill': 'Geri dönmeyi dene (kaç günde bir)', 'dbx.f.drillHelp': '0: yalnızca elle.', 'dbx.f.max': 'Kullanabileceği yer (GiB)', 'dbx.f.maxHelp': 'Yedek ve geri dönüş pod’unun diski.',
    'dbx.f.endpoint': 'S3 adresi', 'dbx.f.bucket': 'Bucket', 'dbx.f.prefix': 'Klasör', 'dbx.f.region': 'Bölge', 'dbx.f.pathStyle': 'Bucket adı yolda (MinIO ve çoğu diğeri)', 'dbx.f.bucketSecret': 'Bucket’ın Secret’ı',
    'dbx.f.bucketSecretHelp': 'Aynı namespace’te; accessKey ve secretKey alanları olmalı.', 'dbx.files': 'Bucket’taki dosyalar',
    'dbx.f.replicas': 'Olması gereken replika sayısı', 'dbx.f.replicasHelp': 'Daha azı bağlıysa uyarı verilir. 0: izlenmez.', 'dbx.f.lag': 'Replika en çok kaç saniye geride olabilir', 'dbx.f.lagHelp': 'Daha geride kalırsa uyarı verilir. 0: izlenmez.',
    'dbx.replicasNow': 'replika: {0}', 'dbx.lagNow': 'gecikme {0}', 'dbx.unwatched': 'İzlenemiyor:', 'dbx.isPrimary': 'Bu sunucu birincil.', 'dbx.thisServer': 'Yanıt veren:', 'dbx.logical': 'mantıksal: bazı tablolar, sunucunun kopyası değil', 'dbx.walOnly': 'WAL saklıyor (pg_receivewal, Barman), replika değil',
    'bkt.off': 'Bucket modülü kapalı ya da bir cluster’ın tamamında admin değilsiniz. Her şeyin admini onu Yönetim → Modüller’den açar.',
    'dbx.found': 'Cluster’larda çalışanlar', 'dbx.podsReady': '{0}/{1} hazır', 'dbx.addThis': 'Ekle',
    'dbx.foundHint': 'Cluster’larda çalışan bütün PostgreSQL sunucuları; pod’larından görülür, bunun için şifre gerekmez. İçine bakmak (oturumlar, sorgular, tablolar) ya da yedeğini buradan almak için ekleyin.',
    'dbx.outerHelp': 'Yedek alan bir script bunu kartal_backup_last_success_timestamp_seconds{database="namespace/ad", place="…"} metriğiyle buraya bildirebilir.',
    'dbx.col.server': 'Sunucu', 'dbx.col.use': 'CPU ve bellek', 'dbx.col.disk': 'Disk', 'dbx.col.others': 'Başka yerde alınan yedek', 'dbx.col.service': 'Servis', 'dbx.col.here': 'Buradaki bucket’lar',
    'bkt.foundHint': 'Cluster’larda çalışan bütün S3 servisleri; pod’larından görülür. İçinde hangi bucket’ların olduğunu yalnızca servisin kendisi söyler: bunun için bir kez, anahtarlarının olduğu Secret gerekir.',
    'bkt.showThese': 'Bucket’larını göster', 'bkt.findTitle': '{0} bucket’ları', 'bkt.findHelp': 'Cluster’ın agent’ı servise hangi bucket’ları olduğunu sorar; seçtikleriniz bu sayfaya eklenir.',
    'bkt.f.keysHelp': 'accessKey ve secretKey alanlarıyla. MinIO’nun kendi başlatıldığı Secret da olur (MINIO_ROOT_USER, MINIO_ROOT_PASSWORD); yalnızca okuyabilen anahtarlar daha güvenlidir.',
    'bkt.askThese': 'Bucket’ları sor', 'bkt.addThese': 'Seçilenleri ekle ({0})', 'bkt.itHas': '{0} bucket var:', 'bkt.itHasNone': 'Bu anahtarlar hiçbir bucket görmüyor.',
    'bkt.addedAs': 'zaten burada: {0}', 'bkt.addedAll': 'Eklenen bucket: {0}.', 'bkt.otherNames': '{0} tanesinin adına S3 artık izin vermiyor; onlara bakılamaz.',
    'bkt.noneCapable': 'Henüz hiçbir cluster’ın agent’ı bucket’lar için ayarlı değil: agent’ın deployment’ında KARTAL_BUCKETS (indirme ve bağlantı için KARTAL_BUCKET_FILES, kural değiştirmek için KARTAL_BUCKET_RULES) "true" yapılmalı.',
    'bkt.agentOff': '{0} agent’ı bucket’lara bakmıyor: deployment’ında KARTAL_BUCKETS "true" yapılmalı.',
    'bkt.hint': 'Her bucket’a kendi cluster’ının agent’ı sorar; anahtarlar ondadır. Dosyalar burada yalnızca okunur, yazılmaz ve silinmez.', 'bkt.add': 'Bucket ekle', 'bkt.none': 'Henüz bucket yok. İlkini ekleyin.',
    'bkt.col.bucket': 'Bucket', 'bkt.col.size': 'Boyut', 'bkt.col.files': 'Dosya', 'bkt.col.counted': 'Sayıldı', 'bkt.col.name': 'Ad', 'bkt.col.modified': 'Yazıldı', 'bkt.col.dir': 'Klasör', 'bkt.col.which': 'Dosyalar', 'bkt.col.does': 'Ne olur',
    'bkt.counting': 'sayılıyor…', 'bkt.notCounted': 'henüz sayılmadı', 'bkt.backupsOf': 'Buraya yedeklenenler: {0}', 'bkt.derived': 'Burada olmasının nedeni, şu yedeklerin ona gitmesi: {0}. Ayarları veritabanının ayarlarındadır.',
    'bkt.removeText': 'Yalnızca Kartal Gözü onu unutur; bucket’a ve dosyalarına dokunulmaz.', 'bkt.gone': 'Bu yedeklerin bucket’ı bucket’lar arasında yok.',
    'bkt.f.nameHelp': 'Küçük harf, rakam ve tire.', 'bkt.f.prefixHelp': 'Yalnızca bu klasörün içi gösterilir. Boş: tamamı.', 'bkt.f.namespaceHelp': 'Secret’ının olduğu yer.', 'bkt.f.secretHelp': 'accessKey ve secretKey alanları olmalı.',
    'bkt.f.public': 'Kişiler için adres', 'bkt.f.publicHelp': 'Yukarıdaki adrese yalnızca cluster içinden ulaşılıyorsa: bağlantılar bu adrese verilir.',
    'bkt.prepareHelp': 'Anahtarlar buraya hiç yazılmaz: agent onları bu etiketi taşıyan Secret’tan okur ve yalnızca notundaki (annotation) adreslerde kullanır. Anahtarların bucket’ı listeleme, dosyalarını ve kurallarını okuma izni olmalı; kural değiştirmek s3:PutLifecycleConfiguration ister.',
    'bkt.tab.files': 'Dosyalar', 'bkt.tab.usage': 'Yeri ne tutuyor', 'bkt.tab.rules': 'Eski dosyaları silme', 'bkt.cannotAsk': 'Bucket’a sorulamadı',
    'bkt.filesOff': 'Bu cluster’ın agent’ı dosya okumuyor: indirmek ve paylaşmak için deployment’ında KARTAL_BUCKET_FILES "true" yapılmalı.', 'bkt.sort': 'Gösterilenleri sırala',
    'bkt.tooLarge': '2 GiB’tan büyük dosyalar sunucudan geçmez: onun yerine bağlantı oluşturun.', 'bkt.download': 'İndir', 'bkt.share': 'Paylaş', 'bkt.empty': 'Burada bir şey yok.', 'bkt.shown': '{0} tane gösteriliyor.', 'bkt.more': 'Devamını göster',
    'bkt.shareTitle': 'Dosyaya bağlantı', 'bkt.shareText': 'Bağlantı kimdeyse, süresi dolana kadar giriş yapmadan dosyayı indirebilir. Geri alınamaz. Oluşturulduğu denetim kaydına yazılır, bağlantının kendisi yazılmaz.',
    'bkt.shareBackup': 'Bu bucket’ta yedekler var: birini indiren kişi, veritabanındaki bütün verilere sahip olur.', 'bkt.shareAt': 'Bağlantı {0} adresine gider: açacak kişinin bu adrese ulaşabilmesi gerekir.',
    'bkt.for': 'Geçerlilik süresi', 'bkt.for.hour': '1 saat', 'bkt.for.day': '1 gün', 'bkt.for.days3': '3 gün', 'bkt.for.days7': '7 gün', 'bkt.makeLink': 'Bağlantı oluştur', 'bkt.link': 'Bağlantı', 'bkt.copy': 'Kopyala', 'bkt.until': '{0} tarihine kadar geçerli.',
    'bkt.by': '{0} kendisi saydı', 'bkt.byHint': 'Bu sayıyı {0} kendisi tuttu: dakikalar, bazen saatler öncesine ait olabilir ve eski sürümler de dahildir. Dosyaları tek tek listelemek servisi çok uzun süre meşgul edeceği için en büyük ve en yeni dosyalar gösterilmiyor.',
    'bkt.usageHint': 'Dosyalar altı saatte bir sayılır. Sürüm tutan bir bucket’ın sakladığı eski sürümler buna dahil değildir.', 'bkt.countNow': 'Şimdi say', 'bkt.notAll': 'Bucket’ta sayılabilenden çok dosya var; bunlar sayılabilenler.',
    'bkt.newest': 'En yeni dosya', 'bkt.byDir': 'Klasörlere göre', 'bkt.noDir': 'klasörsüz', 'bkt.moreDirs': '{0} klasör daha var, gösterilmiyor.', 'bkt.largest': 'En büyük dosyalar',
    'bkt.rulesHint': 'Bu kuralları bucket’ın kendisi tutar ve onlara göre siler, genellikle günde bir kez; Kartal Gözü olmasa da işlerler.', 'bkt.versioned': 'Bu bucket eski sürümleri saklıyor: silinen bir dosya, eski sürümü de silinene kadar yer tutmaya devam eder.',
    'bkt.versionUnknown': 'Bu bucket’ın eski sürümleri saklayıp saklamadığı öğrenilemedi.', 'bkt.rulesOff': 'Bu cluster’ın agent’ı kural değiştirmiyor: eklemek ve kaldırmak için deployment’ında KARTAL_BUCKET_RULES "true" yapılmalı.',
    'bkt.noRules': 'Kural yok: hiçbir şey kendiliğinden silinmiyor.', 'bkt.rule.days': 'yazıldıktan {0} gün sonra silinir', 'bkt.rule.old': 'eski sürümler {0} gün sonra silinir', 'bkt.rule.whole': 'bucket’ın tamamı',
    'bkt.rule.harms': 'Yedekleri zamanından önce siliyor. Veritabanları ve yedeklerinin saklanması gereken gün: {0}', 'bkt.rule.removeTitle': 'Kural kaldırılsın mı?', 'bkt.rule.removeText': 'İlgili dosyaları ({0}) artık silmez. Sildikleri geri gelmez.',
    'bkt.rule.add': 'Kural ekle', 'bkt.rule.addTitle': 'Eski dosyaları sil', 'bkt.rule.prefix': 'Klasör', 'bkt.rule.prefixHelp': 'Bucket’ın en üstünden başlayarak, sonunda / ile.', 'bkt.rule.after': 'Kaç gün sonra silinsin',
    'bkt.rule.oldAfter': 'Eski sürümler kaç gün sonra', 'bkt.rule.oldHelp': 'Dosyanın silindiği ya da üzerine yazıldığı günden sayılır.', 'bkt.rule.everything': 'Bucket’taki bütün dosyaları kastediyorum',
    'bkt.rule.says': 'Adı “{0}” ile başlayan dosyalar {1} günlük olunca silinir.', 'bkt.rule.saysAll': 'Bucket’taki BÜTÜN dosyalar {0} günlük olunca silinir.',
    'bkt.rule.warn': 'Bucket, kural kaldırılana kadar ona göre siler; o yaşa çoktan gelmiş dosyalardan başlar, genellikle bir gün içinde. Silinen dosya geri gelmez.',
    spaceRegistryHelp: 'Projeler, repolar ve içlerindeki imajlar: push ve pull, tag’ler, katmanlar, imzalar, robot hesapları.',
    registry: 'Projeler', regproject: 'Proje', regrepo: 'Repo', regartifact: 'Artifact', robots: 'Robot hesapları',
    'role.none': 'rol yok', viaRegistry: 'İmaj deposunda oldu',
    'reg.off': 'İmaj deposu Yönetim → Modüller’den kapatılmış ya da hiç kurulmamış (KARTAL_REGISTRY_URL).',
    'reg.unreachable': 'İmaj deposuna ulaşılamadı; tuttukları burada eksik görünebilir.',
    'reg.cardRepos': 'Repolar, tag’ler ve katmanlar', 'reg.cardPull': 'Kendi girişinizle docker push ve pull',
    'reg.tab.repos': 'Repolar', 'reg.tab.members': 'Üyeler',
    'reg.tab.webhooks': 'Webhook’lar',
    'reg.hooks.hint': 'Webhook, bu projede olanları olur olmaz bir adrese gönderir: ArgoCD Image Updater’a, bir CI’a, bir sohbete. Adresi, başlıkları ve sırrı şifreli saklanır.',
    'reg.hooks.adminOnly': 'Webhook’ları registry’nin admin’leri ekler, değiştirir, dener ve siler.',
    'reg.hooks.add': 'Webhook ekle',
    'reg.hooks.none': 'Henüz webhook yok.',
    'reg.hooks.new': 'Yeni webhook',
    'reg.hooks.address': 'Adres',
    'reg.hooks.format': 'Biçim',
    'reg.hooks.events': 'Olaylar',
    'reg.hooks.last': 'Son gönderim',
    'reg.hooks.off': 'kapalı',
    'reg.hooks.never': 'henüz gönderilmedi',
    'reg.hooks.failing': 'üst üste {0} başarısız',
    'reg.hooks.test': 'Dene',
    'reg.hooks.testOK': 'Gönderildi: HTTP {0}, {1} ms',
    'reg.hooks.testFail': 'Gönderilemedi: {0}',
    'reg.hooks.deliveries': 'Gönderimler',
    'reg.hooks.delete': 'Sil',
    'reg.hooks.deleteConfirm': '{0} webhook’u silinsin mi? Adresine artık bir şey gönderilmez.',
    'reg.hooks.deleted': 'Webhook silindi.',
    'reg.hooks.saved': 'Webhook kaydedildi.',
    'reg.hooks.preset': 'Ne için',
    'reg.hooks.preset.imageupdater': 'ArgoCD Image Updater',
    'reg.hooks.preset.imageupdaterHarbor': 'ArgoCD Image Updater (Harbor uyumlu)',
    'reg.hooks.preset.slack': 'Slack, Mattermost, Rocket.Chat, Google Chat',
    'reg.hooks.preset.teams': 'Microsoft Teams (Workflows)',
    'reg.hooks.preset.discord': 'Discord',
    'reg.hooks.preset.jenkins': 'Jenkins, GitLab, bir betik (JSON)',
    'reg.hooks.preset.cloudevents': 'Knative, Argo Events (CloudEvents)',
    'reg.hooks.preset.distribution': 'Docker registry bildirimlerini alan araçlar',
    'reg.hooks.preset.custom': 'Başka bir şey',
    'reg.hooks.urlHelp': 'Olayların gideceği yer: http ya da https. Slack’inki ve Teams’inki gibi içinde sır olabilir; bir daha gösterilmez.',
    'reg.hooks.urlKeep': 'Boş bırakılırsa adres olduğu gibi kalır.',
    'reg.hooks.fmt.harbor': 'Harbor uyumlu',
    'reg.hooks.fmt.cloudevents': 'CloudEvents 1.0',
    'reg.hooks.fmt.distribution': 'Docker registry bildirimi',
    'reg.hooks.fmt.kartal': 'Kartal Gözü JSON',
    'reg.hooks.fmt.slack': 'Slack mesajı',
    'reg.hooks.fmt.discord': 'Discord mesajı',
    'reg.hooks.fmt.teams': 'Teams kartı',
    'reg.hooks.help.harbor': 'Harbor’ın gönderdiği gibi: ArgoCD Image Updater (/webhook?type=harbor, Authorization başlığı onun HARBOR_WEBHOOK_SECRET’ı), Keel, Jenkins ve Harbor’ınkini alan diğerleri için.',
    'reg.hooks.help.cloudevents': 'CloudEvents 1.0 olayı, yapılandırılmış (application/cloudevents+json). Image Updater ?type=cloudevents ile alır; CLOUDEVENTS_WEBHOOK_SECRET’ı X-Webhook-Secret başlığında (o sır tanımlı değilse herkesinkini alır). Bir imajın her olayını push sayar: ona yalnızca push gönder.',
    'reg.hooks.help.distribution': 'Docker registry bildirimleri: yalnızca push, pull ve silme.',
    'reg.hooks.help.kartal': 'Düz JSON: olay, repo, etiket, digest, imaj, kim; taramanın ya da işin sonucu.',
    'reg.hooks.help.slack': 'Slack, Mattermost, Rocket.Chat ya da Google Chat gelen webhook’una bir mesaj.',
    'reg.hooks.help.discord': 'Bir Discord kanalının webhook’una mesaj.',
    'reg.hooks.help.teams': 'Teams Workflows’taki “Teams webhook isteği alındığında” akışına bir Adaptive Card.',
    'reg.hooks.ev.PUSH_ARTIFACT': 'Push',
    'reg.hooks.ev.PULL_ARTIFACT': 'Pull',
    'reg.hooks.ev.DELETE_ARTIFACT': 'Silme',
    'reg.hooks.ev.SCANNING_COMPLETED': 'Tarama bitti',
    'reg.hooks.ev.SCANNING_FAILED': 'Tarama başarısız',
    'reg.hooks.ev.QUOTA_EXCEED': 'Kota aşıldı',
    'reg.hooks.ev.REPLICATION': 'Replikasyon',
    'reg.hooks.ev.TAG_RETENTION': 'Etiket saklama',
    'reg.hooks.repos': 'Repolar',
    'reg.hooks.reposHelp': 'Proje içindeki adlar için desenler, virgülle (web, api-*, ekip/**); boşsa hepsi.',
    'reg.hooks.tags': 'Etiketler',
    'reg.hooks.tagsHelp': 'Desenler (v*, release-*); boşsa hepsi. Etiket yazılırsa etiketi olmayan olaylar gönderilmez.',
    'reg.hooks.headers': 'Başlıklar',
    'reg.hooks.headersHelp': 'Her olayla gönderilir, şifreli saklanır. Saklı bir değer boş bırakılırsa olduğu gibi kalır.',
    'reg.hooks.addHeader': 'Başlık ekle',
    'reg.hooks.headerName': 'Başlık adı',
    'reg.hooks.headerValue': 'Değer',
    'reg.hooks.headerKept': 'saklı',
    'reg.hooks.secret': 'İmza sırrı',
    'reg.hooks.secretHelp': 'Her gövde bununla imzalanır: X-Kartal-Signature-256: sha256=<HMAC>, GitHub’ın imzaladığı gibi.',
    'reg.hooks.secretKeep': 'saklı; boş bırakılırsa kalır',
    'reg.hooks.secretRemove': 'İmza sırrını kaldır',
    'reg.hooks.insecure': 'Adresin her sertifikasına güven',
    'reg.hooks.enabled': 'Açık',
    'reg.hooks.st.ok': 'gönderildi',
    'reg.hooks.st.failed': 'başarısız',
    'reg.hooks.st.retrying': 'yeniden deneniyor',
    'reg.hooks.deliveriesOf': '{0} gönderimleri',
    'reg.hooks.deliveriesHelp': 'Son 50 gönderim, registry çalıştıkça tutulur. Başarısız olan yaklaşık 6 dakika içinde 4 kez denenir; adres reddederse (4xx) bir kez.',
    'reg.hooks.noDeliveries': 'Henüz bir şey gönderilmedi.',
    'reg.hooks.request': 'Gönderilen',
    'reg.hooks.response': 'Yanıt',
    'reg.hooks.attempts': '{0} deneme',
    'reg.hooks.testTag': 'deneme',
    'reg.members.hint': 'Bu projede rolü olan herkes ve nedeni. Projenin yöneticileri arayüzün kullanıcılarına ve gruplarına burada rol verir: yalnızca bu projenin yetkisi; hiçbir cluster’da ya da başka projede bir şey vermez.',
    'reg.members.add': 'Üye ekle', 'reg.members.col.who': 'Üye', 'reg.members.col.kind': 'Tür', 'reg.members.col.role': 'Buradaki rolü',
    'reg.members.col.because': 'Nedeni', 'reg.members.none': 'Bu projede kimsenin rolü yok.',
    'reg.members.setRole': 'Rolü değiştir', 'reg.members.giveRole': 'Burada rol ver', 'reg.members.setRoleOf': '{0} için buradaki rol',
    'reg.members.remove': 'Çıkar', 'reg.members.removeConfirm': '{0} için {1} projesindeki kendi rolü kaldırılsın mı? Bir grubun ya da registry:* gibi bir desenin verdiği kalır.',
    'reg.members.removeOwn': 'Bu sizin kendi rolünüz: onsuz bu projeyi yönetemeyebilirsiniz.',
    'reg.members.saved': 'Kaydedildi. {0} için açık oturumlar kapatıldı; rol hemen geçerli.', 'reg.members.removed': 'Çıkarıldı.',
    'reg.members.pick': 'Kim', 'reg.members.noCandidates': 'Eklenecek arayüz kullanıcısı ya da grubu yok; yöneticiler Yönetim’den ekler.',
    'reg.members.elsewhere.fixed': 'KARTAL_USERS’ta tanımlı', 'reg.members.elsewhere.robot': 'Robot hesaplarında değişir',
    'reg.members.elsewhere.rule': 'KARTAL_LDAP_GROUPS’ta tanımlı',
    'reg.members.publicNote': 'Proje herkese açık: üye olsun olmasın herkes pull yapabilir.',
    'reg.members.dialogHint': 'Yalnızca {0} projesinde rol: hiçbir cluster’da ya da başka projede bir şey vermez.',
    'reg.members.noProjects': 'Henüz proje yok.',
    'reg.hint': '{0} adresine push ve pull yapın: kullanıcı adınız ve şifrenizle, bir token’la ya da bir robot hesabıyla.',
    'reg.status': '{0} proje, {1} repo, {2} artifact, {3} yer kaplıyor',
    'reg.storeProblem': 'Deponun metadata’sı: {0}',
    'reg.newProject': 'Yeni proje', 'reg.noProjects': 'Görebildiğiniz bir proje henüz yok.',
    'reg.col.project': 'Proje', 'reg.col.access': 'Erişim', 'reg.col.yourRole': 'Rolünüz', 'reg.col.repositories': 'Repolar',
    'reg.col.artifacts': 'Artifact’ler', 'reg.col.size': 'Boyut', 'reg.col.created': 'Oluşturuldu', 'reg.col.repository': 'Repo',
    'reg.col.tags': 'Tag’ler', 'reg.col.updated': 'Güncellendi', 'reg.col.pulls': 'Pull', 'reg.col.artifact': 'Artifact', 'reg.col.kind': 'Tür',
    'reg.col.platform': 'Platform', 'reg.col.pushed': 'Push', 'reg.col.lastPull': 'Son pull', 'reg.col.time': 'Zaman',
    'reg.col.user': 'Kullanıcı', 'reg.col.action': 'İşlem', 'reg.col.what': 'Ne', 'reg.col.step': 'Oluşturan adım', 'reg.col.robot': 'Robot',
    'reg.col.grants': 'Yetkiler', 'reg.col.expires': 'Bitiş',
    'reg.public': 'herkese açık', 'reg.private': 'özel', 'reg.description': 'Açıklama',
    'reg.projectNameHelp': 'Küçük harf, rakam ve . _ -: repolarının adlarının ilk parçası, team-a/web’deki gibi.',
    'reg.publicHelp': 'Herkese açık: giriş yapmadan herkes pull yapabilir',
    'reg.projectSettings': 'Proje ayarları', 'reg.projectSaved': 'Proje kaydedildi.', 'reg.projectMade': '{0} projesi oluşturuldu.',
    'reg.deleteProject': 'Projeyi sil', 'reg.deleteProjectConfirm': '{0} projesi silinsin mi? Yalnızca boş bir proje silinebilir. Üyeleri oradaki rollerini kaybeder; aynı adla sonradan açılan bir proje onlara bir şey vermez.',
    'reg.projectDeleted': '{0} projesi silindi.', 'reg.counts': '{0} repo, {1} artifact, {2}', 'reg.yourRole': 'siz: {0}',
    'reg.noRepositories': 'Henüz repo yok: ilk imajı push edin.', 'reg.events': 'Olanlar',
    'reg.action.push': 'push edildi', 'reg.action.delete': 'silindi', 'reg.action.tag': 'tag’lendi', 'reg.action.untag': 'tag’i kaldırıldı',
    'reg.action.repository-delete': 'repo silindi', 'reg.action.project-create': 'proje oluşturuldu',
    'reg.action.project-update': 'proje değişti', 'reg.action.project-delete': 'proje silindi',
    'reg.repoCounts': '{0} artifact, {1} tag, {2}, {3} kez pull edildi',
    'reg.deleteRepository': 'Repoyu sil', 'reg.deleteRepositoryConfirm': '{0}, içindeki her artifact ve tag’le birlikte silinsin mi?',
    'reg.repositoryDeleted': '{0} silindi.', 'reg.noArtifacts': 'Bu repoda bir şey yok.',
    'reg.untagged': 'tag’siz', 'reg.never': 'hiç',
    'reg.referrerCount': 'hakkında {0}', 'reg.referrersHelp': 'Bu artifact hakkındaki imzalar, SBOM’lar ve diğer artifact’ler',
    'reg.copyPull': 'Pull’u kopyala', 'reg.tag': 'Tag', 'reg.addTag': 'Tag ekle',
    'reg.tagHelp': 'Harf, rakam ve . _ -, en çok 128; kullanımdaki bir tag buraya taşınır.',
    'reg.tagged': '{0} tag’i eklendi.', 'reg.removeTag': '{0} tag’ini kaldır', 'reg.removeTagShort': 'Tag’i kaldır',
    'reg.removeTagConfirm': '{0} tag’i kaldırılsın mı? Artifact kalır.', 'reg.tagRemoved': '{0} tag’i kaldırıldı.',
    'reg.deleteArtifact': 'Sil', 'reg.deleteArtifactConfirm': '{0} silinsin mi? Tag’leri ve hakkındaki imzalar ile SBOM’lar da gider.', 'reg.artifactDeleted': 'Artifact silindi.',
    'reg.deleteNote': 'Silmek bir artifact’i reposundan çıkarır; yalnızca onun kullandığı katmanların yerini çöp toplama geri verir.',
    'reg.kind.image': 'imaj', 'reg.kind.index': 'çok mimarili', 'reg.kind.helm': 'Helm chart', 'reg.kind.signature': 'imza',
    'reg.kind.sbom': 'SBOM', 'reg.kind.artifact': 'artifact', 'reg.kind.attestation': 'attestation', 'reg.lastPush': 'Yeniden push',
    'reg.digest': 'Digest', 'reg.mediaType': 'Media type', 'reg.artifactType': 'Artifact türü', 'reg.created': 'Derlendi',
    'reg.manifestSize': 'manifest {0}', 'reg.lastPullAgo': 'sonuncusu {0} önce', 'reg.commit': 'Commit', 'reg.subject': 'Hakkında',
    'reg.children': 'Platformlar', 'reg.labels': 'Etiketler', 'reg.layers': 'Katmanlar', 'reg.manifest': 'Manifest',
    'reg.referrers': 'Hakkındaki imzalar, SBOM’lar ve diğer artifact’ler',
    'reg.robotsHint': 'Robot hesapları yalnızca imaj deposuna girer, CI ve pull yapan node’lar için: robot$ad, bir kez gösterilen bir secret’la.',
    'reg.newRobot': 'Yeni robot hesabı', 'reg.noRobots': 'Henüz robot hesabı yok.', 'reg.disabled': 'devre dışı', 'reg.expired': 'süresi doldu',
    'reg.rotate': 'Yeni secret', 'reg.rotateConfirm': '{0} için yeni bir secret üretilsin mi? Eskisi hemen çalışmaz olur.',
    'reg.deleteRobot': 'Sil', 'reg.deleteRobotConfirm': '{0} silinsin mi? Onunla giriş yapan her şey çalışmaz olur.',
    'reg.robotDeleted': '{0} silindi.', 'reg.robotSaved': '{0} kaydedildi.',
    'reg.robotsNote': 'Her secret’ın yalnızca digest’i tutulur: kaybolan bir secret yenilenir, bir daha gösterilmez.',
    'reg.robotName': 'Ad', 'reg.robotNameHelp': 'Küçük harf, rakam ve . _ -; robot$ad olarak giriş yapar.',
    'reg.robotGrantsHelp': 'Her satıra bir tane: rol@registry:proje, örneğin operator@registry:team-a (push ve pull) ya da viewer@registry:* (her şeyi pull).',
    'reg.expiresHelp': 'Boşsa hiç bitmez; o günün sonunda (UTC) çalışmaz olur.',
    'reg.secretTitle': '{0} hesabının secret’ı', 'reg.secretOnce': 'Şimdi kopyalayın: bir daha gösterilmez.',
    'reg.secretDocker': 'docker ile giriş için (ya da ikisini CI’nızın secret’larına koyun):',
    'reg.secretKube': 'Bir cluster’ın node’ları pull yapsın diye, imagePullSecret olarak:', 'reg.secretSaved': 'Sakladım',
    'reg.immutable': 'Değişmez tag’ler', 'reg.immutableTag': 'Değişmez: bu tag bu artifact’te kalır, artifact de kalır',
    'reg.immutableHelp': 'Desenler, örneğin v*, release-*: böyle bir tag bir kez push edilince taşınmaz, kaldırılmaz, artifact’i de silinmez.',
    'reg.quota': 'Kota (GiB)', 'reg.quotaShort': 'Kota', 'reg.quotaUse': '{0} / {1} (%{2})',
    'reg.quotaHelp': 'Projenin tutabileceği alan, her katman bir kez sayılır; boşsa sınır yok. İmaj deposunun yöneticileri belirler.',
    regjobs: 'Görevler', 'reg.job.gc': 'Çöp toplama', 'reg.job.verify': 'Blob denetimi',
    regsources: 'Kaynaklar', 'reg.newSource': 'Yeni kaynak', 'reg.noSources': 'Henüz kaynak yok.',
    'reg.migrate': 'Buradan taşı…', 'reg.migrateTitle': '{0} kaynağından proje taşı', 'reg.loadingProjects': 'Projeleri listeleniyor…',
    'reg.migrateHint': 'Seçilen her proje burada oluşturulur (kaynak söylüyorsa, Harbor’daki gibi, oradaki açıklık ayarıyla) ve bir kural tüm repolarını hemen kopyalar. Proje parçası olmayan repolar (yalnızca nginx gibi) dışarıda kalır.',
    'reg.migrateSync': 'İnsanlar geçene kadar her saat kopyalamayı sürdür', 'reg.migrateStart': 'Taşı', 'reg.pickProjects': 'Bir proje seçin.',
    'reg.noProjectsThere': 'Taşınacak projesi yok.', 'reg.col.here': 'Burada', 'reg.hereAlready': 'zaten burada', 'reg.madeHere': 'oluşturuldu',
    'reg.toReplication': 'Kurallara git',
    regreplication: 'Çoğaltma', 'reg.job.replication': 'Çoğaltma', 'reg.newRule': 'Yeni kural', 'reg.noRules': 'Henüz çoğaltma kuralı yok.',
    'reg.replHint': 'Her kural bir kaynaktan bir projeye imaj kopyalar: burada olan bırakılır, gerisi alttan üste kopyalanır, her digest denetlenir, tag’ler en sonda yazılır. Yeniden çalışan bir kural kaldığı yerden sürer.',
    'reg.needSource': 'Önce kopyalanacak bir kaynak ekleyin:', 'reg.col.from': 'Nereden', 'reg.col.into': 'Nereye', 'reg.manual': 'elle',
    'reg.withinDays': 'son {0} günde push edilenler', 'reg.keepPath': 'yol korunur', 'reg.overwrite': 'üzerine yazar', 'reg.withReferrers': 'imzalar ve SBOM’lar',
    'reg.runRule': 'Çalıştır', 'reg.runRuleConfirm': '{0} kuralının seçtikleri şimdi {1} projesine kopyalansın mı?', 'reg.deleteRule': 'Sil',
    'reg.deleteRuleConfirm': '{0} kuralı silinsin mi? Kopyaladıkları kalır.', 'reg.ruleDeleted': 'Kural silindi.', 'reg.ruleSaved': 'Kural kaydedildi.',
    'reg.replRuns': 'Çalışmalar', 'reg.ruleSource': 'Kaynak', 'reg.ruleProject': 'Hedef proje',
    'reg.ruleReposHelp': 'Kaynağın repoları, tam adlarıyla: team-a/web, team-a/* (bir seviye), team-a/** (altındakilerin hepsi), ** (hepsi). Tek bir ad, Docker Hub’ın istediği gibi listelemeden okunur.',
    'reg.ruleTagsHelp': 'Tag deseni: hepsi için **, v*, 1.*.', 'reg.ruleWithin': 'Şu kadar günde push edilenler',
    'reg.ruleWithinHelp': 'Kaynak ne zaman olduğunu söylüyorsa (Harbor, Nexus); boşsa zaman sınırı yok.',
    'reg.keepPathHelp': 'Kaynaktaki yolun tamamını koru (library/nginx, <proje>/library/nginx olur); yalnızca ilk parçadan sonrasını değil',
    'reg.namedAs': 'Örneğin {0}, {1} olur.', 'reg.overwriteHelp': 'Burada başka bir imajı gösteren tag’i buraya taşı (değişmez olan kalır)',
    'reg.referrersCopyHelp': 'İmzalarını ve SBOM’larını da kopyala', 'reg.rulePlatforms': 'Platformlar',
    'reg.rulePlatformsHelp': 'Çok mimarili bir imajın yalnızca bunlarını tut, örneğin linux/amd64; boşsa hepsi. Daha az platformlu bir index yenidir, digest’i farklıdır.',
    'reg.ruleConcurrency': 'Aynı anda imaj', 'reg.ruleBandwidth': 'Saniyede KiB (boş: sınırsız)',
    'reg.ruleCronHelp': 'Yalnızca elle çalıştırmak için boş bırakın; 0 * * * * her saat başı, registry’nin saat dilimiyle.',
    'reg.progress': '{1} işin {0} tanesi bitti, {2}', 'reg.stopJob': 'Durdur', 'reg.stopConfirm': 'Bu iş durdurulsun mu? Yaptıkları kalır; yeniden çalışınca kaldığı yerden sürer.',
    'reg.stopped': 'Durduruluyor.', 'reg.allPresent': 'Hepsi zaten buradaydı.', 'reg.queued': 'Diğer çoğaltmaların bitmesi bekleniyor',
    'reg.col.vulns': 'Zafiyetler', 'reg.col.severity': 'Önem', 'reg.col.vuln': 'Zafiyet', 'reg.col.package': 'Paket',
    'reg.col.installed': 'Kurulu', 'reg.col.fixed': 'Düzeltildiği sürüm', 'reg.col.title': 'Ne olduğu',
    'reg.scan.queued': 'taranmayı bekliyor', 'reg.scan.scanning': 'taranıyor', 'reg.scan.failed': 'tarama başarısız',
    'reg.scan.clean': 'bilinen yok', 'reg.scan.none': 'taranmadı', 'reg.scan.ofImages': '{1} imajdan {0} tanesi tarandı',
    'reg.sev.critical': 'kritik', 'reg.sev.high': 'yüksek', 'reg.sev.medium': 'orta', 'reg.sev.low': 'düşük', 'reg.sev.unknown': 'bilinmiyor',
    'reg.sevShort.critical': 'K', 'reg.sevShort.high': 'Y', 'reg.sevShort.medium': 'O', 'reg.sevShort.low': 'D', 'reg.sevShort.unknown': '?',
    'reg.scanNow': 'Tara', 'reg.scanQueued': 'Tarama kuyruğa alındı.', 'reg.vulns': 'Zafiyetler',
    'reg.sbomDownload': 'SBOM’u indir (CycloneDX)', 'reg.lastScanFailed': 'Son tarama başarısız oldu: {0}',
    'reg.scanWaiting': 'Bir tarama bekliyor ya da sürüyor; bulduklarını görmek için yenileyin.', 'reg.notScannedYet': 'Henüz taranmadı.',
    'reg.sevAll': 'Tüm önem dereceleri', 'reg.sevAtLeast': '{0} ve üstü', 'reg.vulnSearch': 'CVE, paket, sürüm…',
    'reg.vulnCount': '{1} içinden {0}', 'reg.noFix': 'henüz düzeltme yok', 'reg.vulnMore': '{0} tane daha; görmek için listeyi daraltın',
    'reg.packages': '{0} paket', 'reg.dbOf': '{0} önceki zafiyet DB’si', 'reg.scannedAgo': '{0} önce tarandı',
    'reg.fixableOnly': 'yalnızca düzeltmesi olanlar', 'reg.noVulns': 'Tarama bilinen bir zafiyet bulmadı.',
    'reg.secrets': 'Dosyalarındaki gizli bilgiler', 'reg.noSecrets': 'Tarama imajın dosyalarında gizli bilgi bulmadı.',
    'reg.secretsNotScanned': 'Bu tarama imajın dosyalarında gizli bilgi aramadı; daha yeni bir tarayıcıyla yapılan tarama arar.',
    'reg.secretsHint': '{0} gizli bilgi bulundu. İmajı çekebilen herkes bunları okuyabilir, derlemenin sonraki bir adımında silinmiş olsalar bile: değiştirin ve uygulamaya bunun yerine bir Secret ya da kasadan verin. Değerler maskelidir.',
    'reg.secretsChipHelp': 'İmajın dosyalarında {0} gizli bilgi', 'reg.scanSecrets': '{0} tanesinde gizli bilgi',
    'reg.matchHidden': 'gösterilmiyor: satırda başka bir gizli bilgi de var gibi',
    'reg.secretsOmitted': 'En önemli {0} tanesi listeleniyor; {1} tanesi daha rapora alınmadı.',
    'reg.col.secret': 'Gizli bilgi', 'reg.col.file': 'Dosya', 'reg.col.found': 'Bulunan',
    'reg.secretRule.kartal-connection-string-password': 'Bağlantı cümlesinde şifre',
    'reg.secretRule.kartal-json-secret': 'JSON yapılandırmasında gizli bilgi (appsettings.json)',
    'reg.secretRule.kartal-app-setting-secret': 'Uygulama ayarında gizli bilgi (web.config)',
    'reg.secretRule.kartal-machine-key': 'ASP.NET machine key',
    'reg.secretRule.kartal-env-secret': 'Ortam ya da properties dosyasında gizli bilgi',
    'reg.scanner': 'Zafiyet tarayıcısı', 'reg.dbBuilt': '{0} önce oluşturuldu', 'reg.dbFetched': '{0} önce indirildi', 'reg.noDB': 'henüz indirilmedi',
    'reg.scannerProblem': 'Tarayıcıya ulaşılamadı: {0}', 'reg.dbUpdating': 'Veritabanları güncelleniyor; taramalar bu sırada bekliyor.',
    'reg.dbUpdateFailed': 'Veritabanlarının son güncellemesi başarısız oldu: {0}', 'reg.scannerVersion': 'Tarayıcı',
    'reg.scannerDB': 'Zafiyet DB’si', 'reg.scannerJavaDB': 'Java DB’si', 'reg.scannerDBFrom': 'Veritabanlarının kaynağı',
    'reg.dbFromTrivy': 'Trivy’nin kendi deposu (ghcr.io)', 'reg.scannerQueue': 'Kuyruk',
    'reg.scannerQueueText': '{0} imaj bekliyor ya da taranıyor · {2} tarayıcı işçisinden {1} tanesi meşgul',
    'reg.scannerPulls': 'İmajları şuradan çeker', 'reg.updateDB': 'Veritabanlarını güncelle', 'reg.dbUpdateStarted': 'Güncelleme başladı; birkaç dakika sürer.',
    'reg.scanSummary': '{0} imaj tarandı, {1} tanesi başarısız; {2} tanesinde kritik, {3} tanesinde yüksek zafiyet var',
    'reg.dbNotUpdated': 'zafiyet DB’si güncellenemedi', 'reg.dbNotUpdatedWhy': 'Zafiyet DB’si güncellenemedi, eskisi kullanıldı: {0}',
    'reg.scanAll': 'Tüm imajları tara', 'reg.scanAllConfirm': 'Tarayıcının veritabanları güncellensin ve deponun tüm imajları yeniden taransın mı? Arka planda, birkaç imaj birden taranır.',
    'reg.scanAlarm': '{1} imajdan {0} tanesi taranamadı', 'reg.job.scan': 'Zafiyet taraması',
    'reg.scanOnPushHelp': 'Buraya push edilen ya da kopyalanan her imaj bilinen zafiyetler ve dosyalarındaki gizli bilgiler için taransın',
    'reg.scansOnPush': '🔍 Buraya push edilen imajlar zafiyetler için taranıyor.',
    'reg.action.scanner-db': 'tarayıcı veritabanları güncellendi',
    'reg.trivyTemplate': 'Trivy veritabanlarını aynala',
    'reg.trivyTemplateHelp': 'İnternete çıkamayan bir tarayıcı için: iki kural Trivy’nin zafiyet DB’sini (aquasecurity/trivy-db:2) ve Java DB’sini (aquasecurity/trivy-java-db:1) her gece buraya, etiketin üzerine yazarak kopyalar. Tarayıcının KARTAL_SCANNER_DB_REPOSITORY ve KARTAL_SCANNER_JAVA_DB_REPOSITORY ayarlarını bunlara yöneltin.',
    'reg.trivySourceHelp': 'ghcr.io sunucusu için şifresiz bir Distribution API kaynağı; Trivy onları orada yayımlar.',
    'reg.trivyProjectHelp': 'Herkese açık bir proje, örneğin trivy; tarayıcı onları giriş yapmadan okusun.',
    'reg.trivyMade': 'Kurallar oluşturuldu; her gece 04:00’te {0} projesine kopyalarlar, ya da şimdi Çalıştır ile.',
    'reg.store.moveProject': 'Başka bir store’a taşı', 'reg.store.moveTo': 'Hedef blob store', 'reg.store.moveRun': 'Taşı',
    'reg.store.moveTitle': '{0} → {1}', 'reg.store.noOther': 'Başka bir blob store yok; önce bir tane ekleyin.',
    'reg.store.moveHint': '{0} projesinin blob’ları {1} store’undan seçilen store’a kopyalanır, her biri denetlenir; bu sırada pull ve push her zamanki gibi sürer. Sonra proje blob’larını orada tutar. {1} store’unda kalanlar çöp olarak toplanır.',
    'reg.store.moving': '{0} store’undan {1} store’una taşınıyor: {1} store’unda olmayan, taşıma bitene kadar {0} store’undan okunur.', 'reg.store.goOn': 'Devam et',
    'reg.job.move': 'Store’a taşıma',
    'reg.moveSummary': '{0}, {1} store’undan {2} store’una taşındı: {3} blob, {4} kopyalandı ({5}), {6} zaten oradaydı, {7} eksik',
    'reg.moveDrySummary': '{0}, {1} store’undan {2} store’una taşınırsa: {3} blob, {4} kopyalanacak ({5}), {6} zaten orada, {7} eksik',
    regstores: 'Blob store’ları', 'reg.store.new': 'Yeni blob store', 'reg.store.kind.file': 'dizin', 'reg.store.kind.s3': 'S3',
    'reg.store.col.name': 'Ad', 'reg.store.col.kind': 'Tür', 'reg.store.col.where': 'Nerede', 'reg.store.col.projects': 'Projeler',
    'reg.store.col.used': 'Tuttuğu', 'reg.store.col.state': 'Durum', 'reg.store.default': 'deponun kendi store’u, kendi diskinde',
    'reg.store.blobs': '{0} blob', 'reg.store.ok': '{0} önce yanıt verdi', 'reg.store.delete': 'Store’u sil',
    'reg.store.deleteConfirm': '{0} blob store’u silinsin mi? İçindekiler olduğu yerde kalır; depo onu unutur.', 'reg.store.deleted': 'Blob store silindi.',
    'reg.store.hint': 'Projelerin blob’larını tuttuğu yerler: deponun kendi diski, başka bir dizin ya da S3, MinIO veya Ceph kovası. Çöp toplama ve blob denetimi store store yürür.',
    'reg.store.note': 'Store kotası yumuşaktır: %90’ı geçince uyarı verir, hiçbir şeyi reddetmez (reddeden proje kotasıdır). Store’un tuttuğu, meta veriden, her blob bir kez sayılarak hesaplanır.',
    'reg.store.dialogHint': 'Kaydedilmeden önce denenir: S3 store’unun önekinin altına küçük bir nesne yazılır, okunur ve silinir. Bir store’u başka yere yöneltmek içindekileri taşımaz; bir projeyi taşımak için Başka bir store’a taşı’yı kullanın.',
    'reg.store.nameHelp': 'Küçük harf, rakam ve tire; projeler store’u bu adla anar.',
    'reg.store.path': 'Dizin', 'reg.store.pathHelp': 'Deponun yazabileceği mutlak bir yol, en iyisi kendine ait bir disk.',
    'reg.store.endpoint': 'Adres', 'reg.store.endpointHelp': 'Servisin adresi, şemasıyla (http ya da https).',
    'reg.store.bucket': 'Kova (bucket)', 'reg.store.region': 'Bölge', 'reg.store.prefix': 'Önek',
    'reg.store.prefixHelp': 'Blob’ların kovada gideceği yer; kökü için boş.', 'reg.store.access': 'Erişim anahtarı', 'reg.store.secret': 'Gizli anahtar',
    'reg.store.pathStyle': 'Kova adı yolda (MinIO, Ceph), sunucu adında değil', 'reg.store.quota': 'Yumuşak kota (GiB)',
    'reg.store.quotaHelp': '%90’ını geçince uyarı verir; boşsa yok.', 'reg.store.testOK': 'Çalışıyor: yazıldı, okundu ve silindi.',
    'reg.store.saved': 'Blob store kaydedildi.', 'reg.store.ofProject': 'Blob store',
    'reg.store.projectHelp': 'Projenin blob’larının gideceği yer. Deponun yöneticileri seçer.',
    'reg.store.moveHelp': 'Deposu olan bir proje olduğu yerde kalır; boş bir proje taşınır.', 'reg.store.kept': 'Blob’ları {0} blob store’unda tutuluyor.',
    reglogs: 'Erişim logu', 'reg.tab.logs': 'Erişim logu', 'reg.col.where': 'Nereden', 'reg.col.client': 'İstemci',
    'reg.acc.hint': 'Hangi imajı kim pull, push etti, etiketledi ya da sildi: ne zaman, nereden ve hangi araçla. Tarayıcının pull’ları ve imajla birlikte gelen parçaları burada yok.',
    'reg.acc.allActions': 'Tüm işlemler', 'reg.acc.period': 'Dönem', 'reg.acc.search': 'Kullanıcı, imaj, IP, istemci… (Enter)',
    'reg.acc.pull': 'pull', 'reg.acc.push': 'push', 'reg.acc.pull-denied': 'pull reddedildi', 'reg.acc.tag': 'etiketlendi', 'reg.acc.untag': 'etiketi kaldırıldı',
    'reg.acc.delete': 'silindi', 'reg.acc.repository-delete': 'repo silindi',
    'reg.acc.period.1h': 'Son 1 saat', 'reg.acc.period.24h': 'Son 24 saat', 'reg.acc.period.7d': 'Son 7 gün', 'reg.acc.period.30d': 'Son 30 gün', 'reg.acc.period.90d': 'Son 90 gün',
    'reg.acc.anonymous': 'anonim', 'reg.acc.viaKartal': 'Kartal Gözü', 'reg.acc.through': '{0} üzerinden',
    'reg.acc.count': '{0} kayıt', 'reg.acc.before': '{0} öncesi', 'reg.acc.older': 'Daha eski', 'reg.acc.newest': 'En yeniye dön',
    'reg.acc.none': 'Bu dönemde kayıt yok.',
    regrunning: 'Çalışan zafiyetli imajlar', 'reg.col.cluster': 'Cluster', 'reg.col.namespace': 'Namespace', 'reg.col.workload': 'Workload',
    'reg.col.pods': 'Pod', 'reg.col.image': 'İmaj', 'reg.col.unallowed': 'Kritik, izinsiz',
    'reg.unallowedHelp': 'Projesinin izin vermediği kritik zafiyetleri: böyle her çalışan imaj bir uyarıdır.',
    'reg.runningHint': 'Pod’ların çalıştırdığı, deponun imajları (görebildiğiniz yerlerde) ve son taramalarının bulduğu, en kötüsü önce.',
    'reg.noScannerRunning': 'Deponun zafiyet tarayıcısı yok; buradaki imajların hiçbiri taranmadı.',
    'reg.noRunning': 'Görebildiğiniz hiçbir pod deponun bir imajını çalıştırmıyor.', 'reg.onlyVulnerable': 'yalnızca kritik ya da yüksek zafiyeti, ya da gizli bilgisi olanlar',
    'reg.runningNote': 'Bir pod’un imajı çekildiği digest’le eşleşir; etiketiyle yalnızca bu deponun adresindeyse ve henüz digest’i yoksa.',
    'reg.blockSeverity': 'Şu zafiyeti olan imajların pull’u reddedilsin', 'reg.blockNone': 'hiçbiri: her imaj pull edilebilsin',
    'reg.blockHelp': 'Bu önemde ya da daha ağır, izin listesinde olmayan bir zafiyeti olan imaj pull edilemez (henüz taranmamış imajlar edilebilir). Dikkat: cluster’lar da onu çekemez.',
    'reg.allowlist': 'İzin verilen zafiyetler', 'reg.allowlistHelp': 'Pull’u hiç engellemeyen ID’ler, örneğin CVE-2026-1234; virgül ya da satırla ayrılır.',
    'reg.blocksPulls': '⛔ {0} ya da daha ağır zafiyeti olan imajların pull’u reddediliyor.', 'reg.allowedCount': 'İzin verilen zafiyet: {0}.',
    'reg.blocked': 'pull reddediliyor', 'reg.blockedHelp': 'Pull’u reddediliyor: zafiyetlerinden {0} tanesi projenin reddettiği önemde ve izinli değil.',
    'reg.allowedChip': 'izinli', 'reg.allow': 'İzin ver', 'reg.disallow': 'İzni kaldır',
    'reg.allowedNow': '{0} bu projede izinli.', 'reg.disallowedNow': '{0} artık izinli değil.',
    'reg.replSummary': '{0} tag seçildi: {1} kopyalandı ({2}), {3} zaten burada, {4} tutuldu, {5} başarısız',
    'reg.replDrySummary': '{0} tag seçildi: {1} kopyalanırdı, {3} zaten burada, {4} tutuldu, {5} başarısız',
    'reg.item.copied': 'kopyalandı', 'reg.item.would copy': 'kopyalanırdı', 'reg.item.kept': 'tutuldu', 'reg.item.failed': 'başarısız', 'reg.item.present': 'zaten burada',
    'reg.action.rule-add': 'kural eklendi', 'reg.action.rule-change': 'kural değişti', 'reg.action.rule-delete': 'kural silindi', 'reg.action.replicate': 'çoğaltıldı',
    'reg.sourcesHint': 'İmajların kopyalanacağı registry’ler: Harbor, Nexus ya da Distribution API’li herhangi bir registry (Docker Hub, GitLab, bunlardan bir başkası). Şifreleri mühürlenerek saklanır ve bir daha gösterilmez.',
    'reg.col.name': 'Ad', 'reg.col.url': 'Adres', 'reg.col.username': 'Kullanıcı',
    'reg.kindSrc.harbor': 'Harbor', 'reg.kindSrc.nexus': 'Nexus', 'reg.kindSrc.registry': 'Docker registry (v2)', 'reg.sourceKind': 'Tür',
    'reg.sourceURLHelp': 'Harbor’ın ve diğer registry’lerin adresi, örneğin https://harbor.example.org; Nexus için kendi adresi, örneğin https://nexus.example.org.',
    'reg.sourceRepo': 'Docker reposu', 'reg.sourceRepoHelp': 'İmajların durduğu Nexus reposu; Docker API’si /repository/<ad>/ altından okunur (path based routing).',
    'reg.sourceUser': 'Kullanıcı adı', 'reg.sourcePass': 'Şifre ya da token', 'reg.sourcePassKeep': 'değişmedi',
    'reg.sourceCA': 'CA sertifikası (PEM)', 'reg.sourceCAHelp': 'Sertifikası kurum içi bir CA’dan ise.',
    'reg.sourceInsecure': 'Sertifikasını denetleme (yalnızca test için)', 'reg.testSource': 'Test et', 'reg.testing': 'Deneniyor…',
    'reg.testOK': 'Cevap veriyor ({0} sn){1}', 'reg.testProjects': ', {0} proje', 'reg.sourceSaved': 'Kaynak kaydedildi.',
    'reg.deleteSource': 'Sil', 'reg.deleteSourceConfirm': '{0} kaynağı silinsin mi?', 'reg.sourceDeleted': 'Kaynak silindi.',
    'reg.action.source-add': 'kaynak eklendi', 'reg.action.source-change': 'kaynak değişti', 'reg.action.source-delete': 'kaynak silindi',
    'reg.retention': 'Saklama', 'reg.job.retention': 'Saklama', 'reg.retentionAllDry': 'Saklama: deneme',
    'reg.retentionHint': 'Her kural bazı artifact’leri seçer ve bir kısmını tutar; bir kuralın seçip hiçbirinin tutmadığı, saklama çalışınca silinir (zamanlamasıyla, Görevler sayfasında). Bir kümede çalışan ve değişmez tag’i olan kalır.',
    'reg.noRetention': 'Kural yok: saklama burada bir şey silmez.', 'reg.editRetention': 'Kuralları düzenle', 'reg.retentionDry': 'Deneme',
    'reg.retentionRun': 'Şimdi uygula', 'reg.retentionConfirm': '{0} saklama kuralları şimdi uygulansın mı? Seçilip hiçbir kuralın tutmadığı silinir.',
    'reg.addRule': '+ Kural', 'reg.template': 'Şablon: son 5 ve 180 günden yeniler',
    'reg.rule.repos': 'Repolar', 'reg.rule.tags': 'Tag’ler', 'reg.rule.untagged': 've tag’sizler', 'reg.rule.keep': 'Tutar',
    'reg.keep.latestPushed': 'son push edilen {0} tanesini tutar', 'reg.keep.latestPulled': 'son pull edilen {0} tanesini tutar',
    'reg.keep.pushedWithin': 'son {0} günde push edilenleri tutar', 'reg.keep.pulledWithin': 'son {0} günde pull edilenleri tutar',
    'reg.keep.always': 'hepsini tutar',
    'reg.keepOpt.latestPushed': 'son push edilenler', 'reg.keepOpt.latestPulled': 'son pull edilenler',
    'reg.keepOpt.pushedWithin': 'şu kadar günde push edilenler', 'reg.keepOpt.pulledWithin': 'şu kadar günde pull edilenler', 'reg.keepOpt.always': 'hepsi',
    'reg.rulePicks': '{0}, tag’i {1}', 'reg.rulePicksUntagged': '{0}, tag’sizler', 'reg.rulePicksBoth': '{0}, tag’i {1} ya da tag’siz',
    'reg.allRepos': 'tüm repolar', 'reg.rulesHelp': 'Desenler değişmez tag’lerdeki gibi: * herhangi bir karakter dizisi (charts/*, v1.*), charts/** altındakilerin hepsi, ** tüm repolar ya da tag’ler; boş tag deseni yalnızca tag’sizleri seçer.',
    'reg.retentionSaved': 'Kurallar kaydedildi.', 'reg.retentionResult': '{0} saklaması', 'reg.waitJob': 'Çalışıyor…', 'reg.removedNone': 'Silinecek bir şey yok.',
    'reg.retentionSummary': '{0} seçildi, {1} tutuldu, {2} korundu (çalışıyor ya da değişmez), {3} silindi',
    'reg.retentionDrySummary': '{0} seçildi, {1} tutuldu, {2} korundu (çalışıyor ya da değişmez); {3} silinirdi',
    'reg.retentionUnknown': 'Şu an bir şey söylemeyen, son söyledikleriyle alınan kümeler: {0}',
    'reg.retentionNever': 'Bu kümeler ne çalıştırdıklarını hiç söylemedi; onlar söyleyene (ya da sunucunun agent’larından çıkarılana) kadar hiçbir şey silinmez: {0}',
    'reg.deleteIndexNote': 'İmajları da gider; kendi tag’i olanlar ya da başka bir index’in listelediği imajlar kalır.',
    'reg.jobsHint': 'Çöp toplama hiçbir artifact’in kullanmadığını siler; süren push’lar için iki saatten yeni olanları korur. Denetim her blob’u yeniden okur. Zamanlamalar {0} saatiyle okunur.',
    'reg.gcDry': 'Çöp toplama: deneme', 'reg.gcNow': 'Çöp topla', 'reg.verifyNow': 'Blob’ları denetle', 'reg.jobStarted': 'Başladı.',
    'reg.gcConfirm': 'Çöp şimdi toplansın mı? Hiçbir artifact’in kullanmadığı, iki saatten eski her şey kalıcı olarak silinir.',
    'reg.schedules': 'Zamanlamalar', 'reg.scheduleOff': 'kapalı', 'reg.dryRun': 'deneme', 'reg.bySchedule': 'zamanlama',
    'reg.noJobs': 'Henüz çalışan görev yok.', 'reg.col.job': 'Görev', 'reg.col.cron': 'Zamanlama', 'reg.col.next': 'Sonraki', 'reg.col.lastRun': 'Son çalışma',
    'reg.col.by': 'Başlatan', 'reg.col.started': 'Başladı', 'reg.col.took': 'Süre', 'reg.col.status': 'Durum',
    'reg.state.running': 'çalışıyor', 'reg.state.done': 'bitti', 'reg.state.failed': 'başarısız', 'reg.state.alarm': 'sorun buldu',
    'reg.gcSummary': '{0} bağlantı ve {1} blob ({2}) toplandı, {3} yükleme silindi, {4} blob korundu',
    'reg.gcDrySummary': '{0} bağlantı, {1} blob ({2}) ve {3} yükleme toplanırdı; {4} blob korunur',
    'reg.verifySummary': '{0} blob ({1}) denetlendi: {2} bozuk, {3} eksik',
    'reg.verifyAlarm': '{0} blob artık digest’i değil, artifact’lerin kullandığı {1} blob da yok: o artifact’ler pull edilemez.',
    'reg.editSchedule': '{0} zamanlaması', 'reg.scheduleOn': 'Bu zamanlamayla çalıştır', 'reg.scheduleSaved': 'Zamanlama kaydedildi.',
    'reg.cronHelp': 'Beş alan, dakika saat gün ay haftanın-günü, {0} saatiyle: 0 3 * * * her gece 03:00, 0 4 * * 0 her pazar 04:00; @daily ve @weekly de olur.',
    'reg.action.gc': 'çöp toplandı', 'reg.action.verify': 'blob’lar denetlendi', 'reg.action.schedule': 'zamanlama değişti',
    dashboards: 'Panolar', exAddToDash: 'Panoya ekle', exApplyPanel: 'Panele uygula',
    exEditingPanel: '{1} panosundaki “{0}” panelinin sorgularını düzenliyorsunuz. Değişkenler orada seçilen değerleri alır.',
    dbHint: 'Deponun ve veri kaynaklarının grafik, sayı, tablo ve loglarından oluşan kayıtlı sayfalar. Her panel, bakan kişinin görebildiğini gösterir.',
    dbNew: 'Yeni pano', dbImport: 'İçe aktar', dbCreate: 'Oluştur', dbTitle: 'Başlık', dbDescription: 'Açıklama', dbPanels: 'Panel',
    dbOwner: 'Oluşturan', dbUpdated: 'Değişiklik', dbNone: 'Henüz pano yok.',
    dbNoneMaker: 'Henüz pano yok. Yeni bir tane oluşturun, içe aktarın (Grafana JSON’u da olur) ya da Keşfet’ten bir grafik ekleyin.',
    dbAddPanel: 'Panel', dbSettings: 'Ayarlar', dbExport: 'Dışa aktar', dbCopy: 'Kopyasını kaydet', dbCopyOf: '{0} (kopya)', dbCopied: 'Kopya kaydedildi.',
    dbEditHelp: 'Düzenleme modu: paneli başlığından sürükleyerek taşıyın, sağ alt köşesinden sürükleyerek boyutlandırın.', dbUnsaved: 'Henüz kaydedilmedi.',
    dbSaved: 'Pano kaydedildi.', dbConflictTitle: 'Bu arada değişti', dbConflictCopy: 'Sizin sürümünüz yeni bir pano olarak kaydedilsin mi?', dbSaveCopy: 'Yeni olarak kaydet',
    dbDiscardTitle: 'Değişikliklerden vazgeç', dbDiscardConfirm: 'Bu panoda yaptığınız değişiklikler kaybolacak.', dbDiscard: 'Vazgeç',
    dbRemove: 'Panoyu sil', dbRemoveTitle: 'Panoyu sil', dbRemoveConfirm: '{0} panosu herkes için silinsin mi?', dbRemoved: 'Pano silindi.',
    dbRemovePanel: 'Paneli kaldır', dbRemovePanelConfirm: '{0} paneli kaldırılsın mı?', dbTooMany: 'Bir panoda en fazla 60 panel olabilir.',
    dbEmpty: 'Bu panoda henüz panel yok.', dbEmptyEdit: 'Buradan panel ekleyin ya da Keşfet’ten bir grafik ekleyin.',
    dbAll: 'Tümü', dbSearchValues: 'Değer ara', dbNoValues: 'Bu aralıkta değer yok.',
    dbExplore: 'Keşfet', dbView: 'Büyüt', dbDuplicate: 'Çoğalt', dbResize: 'Boyutlandırmak için sürükleyin',
    dbNoQueries: 'Henüz sorgu yok.', dbNoData: 'Veri yok', dbLogsOnly: 'Log paneli, log modundaki Elasticsearch sorgularını gösterir.',
    dbUntitled: 'başlıksız', dbPanelGone: 'O panel artık panoda değil.',
    dbEditPanel: 'Paneli düzenle', dbNewPanel: 'Yeni panel', dbPanelTitle: 'Başlık', dbType: 'Tür',
    'dbType.graph': 'Grafik', 'dbType.stat': 'Sayı', 'dbType.table': 'Tablo', 'dbType.logs': 'Loglar', 'dbType.text': 'Metin',
    dbWidth: 'Genişlik (12 üzerinden)', dbHeight: 'Yükseklik (satır)', dbReduce: 'Değer',
    'dbReduce.last': 'son', 'dbReduce.now': 'şu anki (eskisi değil)', 'dbReduce.mean': 'ortalama', 'dbReduce.max': 'en büyük', 'dbReduce.min': 'en küçük', 'dbReduce.sum': 'toplam',
    dbWarn: 'Uyarı eşiği', dbCrit: 'Kritik eşik', dbText: 'Metin',
    dbTextHelp: '# ile başlayan satırlar başlık, - ile başlayanlar liste olur; **kalın**, `kod` ve [bağlantı](adres) kullanılabilir.',
    dbQueries: 'Sorgular', dbInExplore: 'Sorguları Keşfet’te düzenle', dbESHint: 'formu Keşfet’te',
    dbRange: 'Aralık', dbRefresh: 'Yenileme', dbVariables: 'Değişkenler', dbAddVar: 'Değişken ekle',
    dbVarHelp: 'Sorgularda $ad olarak kullanın. Değerleri, deponun ya da bir Prometheus’un serilerindeki bir etiketten gelir; seri seçicide önceki değişkenler kullanılabilir.',
    dbVarName: 'ad', dbVarTitle: 'görünen ad', dbVarLabel: 'etiket', dbVarMatch: 'seri, ör. up{namespace="$ns"}', dbVarMulti: 'çoklu', dbVarAll: 'Tümü',
    dbVarBad: 'Değişken adları harf, rakam ve _ olur, her biri bir kez ve __ ile başlamadan; her birine bir etiket adı gerekir.', dbNeedTitle: 'Panoya bir başlık verin.',
    dbImportHelp: 'Burada dışa aktarılmış bir panoyu ya da bir Grafana panosunun JSON’unu yapıştırın: PromQL panelleri, boyutları, birimleri, eşikleri ve label_values değişkenleri aktarılır.',
    dbImportPaste: 'Pano JSON’u', dbImportBad: 'Bu bir pano değil: {0}', dbImportBig: 'Dosya 4 MiB’tan büyük.',
    dbImportSource: 'Grafana sorguları nereyi okusun', dbImportSourceHelp: 'Depoda Kartal Gözü’nün topladıkları var; bir Prometheus veri kaynağında o Prometheus’taki her şey.',
    dbImported: 'Pano içe aktarıldı.', dbImportedSkipped: 'İçe aktarıldı; {0} öğe alınmadı: {1}',
    dbJSON: 'JSON', dbSavedLeftOut: 'Kaydedildi; {0} öğe alınmadı: {1}',
    dbJSONHelp: 'Pano, Dışa aktar’ın verdiği hâliyle: burada değiştirin ya da yerine başka birini, bir Grafana panosunun JSON’unu da yapıştırın. Kaydetmek panoyu şimdiye kadarki değişikliklerinizle birlikte değiştirir; bu arada başkasının kaydettiği bir değişikliğin üzerine yazılmaz.',
    dbPanelJSON: 'Panel JSON’u', dbPanelJSONHelp: 'Panel, panonun onu sakladığı hâliyle. Düzenlenen panoya girer ve onunla birlikte kaydedilir.',
    dbJSONBad: 'Bu bir JSON değil: {0}', dbJSONField: 'Panelin “{0}” alanı geçerli değil.', dbJSONIgnored: 'Bilinmediği için alınmadı: {0}',
    dbAddTitle: 'Panoya ekle', dbWhich: 'Pano', dbNewOne: 'yeni bir pano', dbNewTitle: 'Yeni panonun başlığı', dbAdded: '{0} panosuna eklendi.',
    dbHalf: 'yarım genişlik', dbFull: 'tam genişlik', dbThird: 'üçte bir',
  },
};

// ---------------------------------------------------------------- helpers

const enc = encodeURIComponent;
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const isMac = navigator.userAgent.includes('Mac');

// Browser storage can be missing or throw (private mode, blocked site data),
// so every access goes through these two.
function readStore(area, key) {
  try { return window[area].getItem(key); } catch { return null; }
}
function writeStore(area, key, value) {
  try {
    if (value == null) window[area].removeItem(key);
    else window[area].setItem(key, value);
  } catch { /* not kept; everything still works for this visit */ }
}

let lang = readStore('localStorage', 'kartal.lang') ||
  ((navigator.language || '').toLowerCase().startsWith('tr') ? 'tr' : 'en');

function t(key, ...args) {
  const s = (STRINGS[lang] && STRINGS[lang][key]) || STRINGS.en[key] || key;
  if (!args.length) return s;
  return s.replace(COUNTED, (_, i, noun) => '{' + i + '} ' + (String(args[i]) === '1' ? noun === 'repositories' ? 'repository' : noun.slice(0, -1) : noun))
    .replace(/\{(\d)\}/g, (_, i) => String(args[i]));
}
// COUNTED finds what the English texts count, which is "1 day" and not
// "1 days"; of a number among others ("0 of 1 pods") it stays as it is.
const COUNTED = /(?<!of |of the |its |\/)\{(\d)\} (days|nodes|pods|lines|patterns|streams|namespaces|workloads|restarts|tables|rows|projects|repositories|artifacts|tags|times|packages|images|blobs)\b(?! that| are)/g;

// h builds an element. Text always goes in as text nodes, never as HTML.
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style') Object.assign(el.style, v);
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), k === 'onsubmit' ? sentOnce(v) : v);
    else if (v === true || k === 'value') el[k] = v;
    else el.setAttribute(k, v);
  }
  append(el, children);
  return el;
}
// sentOnce keeps a dialog's form from being sent again while it is being
// sent: clicked twice, Save would make two silences, or say that the user it
// just made is there already. A search, on a page, can be asked anew.
function sentOnce(send) {
  let busy = false;
  return async e => {
    if (busy && e.currentTarget.closest('.overlay')) {
      e.preventDefault();
      return;
    }
    busy = true;
    try {
      await send(e);
    } finally {
      busy = false;
    }
  };
}
function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  }
}
function fill(el, ...children) {
  el.replaceChildren();
  append(el, children);
}

function button(label, onclick, cls) {
  return h('button', { type: 'button', class: cls ? 'btn ' + cls : 'btn', onclick }, label);
}
function linkButton(label, href) {
  return h('a', { class: 'btn', href }, label);
}
// pill shows a state: a dot of its colour before it, and the whole of it
// coloured only when it is not fine. A state that starts with a mark of its
// own (✓, ⚠ …) goes without the dot.
function pill(text, kind) {
  const glyph = typeof text === 'string' && /^[✓✗⚠≠⛔⏳]/.test(text);
  return h('span', { class: 'state ' + kind + (glyph ? ' glyph' : '') }, text);
}
function panel(title, body, cls) {
  return h('section', { class: cls ? 'panel ' + cls : 'panel' }, title == null ? null : h('h2', null, title), body);
}
function emptyState(text) {
  return h('div', { class: 'panel' }, h('div', { class: 'empty-note' }, text));
}
function mono(text) {
  return h('span', { class: 'mono' }, text);
}
// imageNames shows images' names with a place to break after each '/': a
// long name gives way in a narrow column instead of widening the table.
function imageNames(list) {
  return h('span', { class: 'mono' }, (list || []).map((name, i) => [i ? ', ' : null,
    String(name).split('/').map((part, j, all) => j < all.length - 1 ? [part + '/', h('wbr')] : part)]));
}

// when turns an API timestamp into milliseconds; Go's zero time means "never".
function when(v) {
  if (typeof v === 'number') return v;
  if (!v || v.startsWith('0001-')) return NaN;
  return Date.parse(v);
}
// span writes a length of time the short way, in the page's language: 45s,
// 3h 20m, 2d in English; 45 sn, 3 sa 20 dk, 2 gün in Turkish.
function span(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return t('span.s', s);
  const m = Math.floor(s / 60);
  if (m < 60) return t('span.m', m);
  const hr = Math.floor(m / 60);
  if (hr < 24) return t('span.h', hr) + (hr < 10 && m % 60 ? ' ' + t('span.m', m % 60) : '');
  const d = Math.floor(hr / 24);
  return d < 365 ? t('span.d', d) : t('span.y', Math.floor(d / 365));
}
function ago(v) {
  const at = when(v);
  return Number.isFinite(at) ? span(Date.now() - at) : '—';
}
function age(v) {
  const at = when(v);
  // "65 gün" on one line, however narrow its column.
  return h('span', { class: 'nowrap', title: Number.isFinite(at) ? new Date(at).toLocaleString() : null }, ago(at));
}
function ageOf(v) {
  const at = when(v);
  return Number.isFinite(at) ? Date.now() - at : null;
}
function duration(start, end) {
  const a = when(start);
  if (!Number.isFinite(a)) return '—';
  const b = when(end);
  return span((Number.isFinite(b) ? b : Date.now()) - a);
}
function cpu(milli) {
  if (milli == null) return '—';
  return milli < 1000 ? Math.round(milli) + 'm' : String(+(milli / 1000).toFixed(1));
}
function cores(milli) {
  return String(+(milli / 1000).toFixed(2));
}
// cpuUnit writes CPU with its unit, for charts where a bare number of cores
// could be read as millicores.
function cpuUnit(milli) {
  return milli < 1000 ? Math.round(milli) + 'm' : +(milli / 1000).toFixed(2) + ' ' + t('cores');
}
// upper capitalizes a label the way the language does (i becomes İ in Turkish).
function upper(s) {
  return s ? s.charAt(0).toLocaleUpperCase(lang) + s.slice(1) : s;
}
function bytes(n) {
  if (n == null) return '—';
  const units = ['B', 'Ki', 'Mi', 'Gi', 'Ti', 'Pi'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  // A no-break space: the number and its unit stay on one line.
  return +n.toFixed(n < 10 && i ? 1 : 0) + ' ' + units[i];
}
function pct(used, total) {
  return used != null && total ? Math.round((used / total) * 100) : null;
}
function bar(used, total, cls) {
  const p = pct(used, total);
  if (p == null) return null;
  const w = Math.min(100, p);
  return h('div', { class: 'bar' + (cls ? ' ' + cls : '') + (w >= 90 ? ' full' : w >= 75 ? ' hot' : ''), title: p + '%' },
    h('span', { style: { width: w + '%' } }));
}
// quantity parses the CPU and memory strings of a pod spec.
function quantity(q, milli) {
  if (q == null || q === '') return null;
  // 1e3 is a thousand; 1E, an exa.
  const m = String(q).match(/^\+?([0-9.]+(?:[eE][-+]?\d+)?)([a-zA-Z]*)$/);
  if (!m) return null;
  const units = {
    '': 1, n: 1e-9, u: 1e-6, m: 1e-3, k: 1e3, M: 1e6, G: 1e9, T: 1e12, P: 1e15, E: 1e18,
    Ki: 1024, Mi: 1024 ** 2, Gi: 1024 ** 3, Ti: 1024 ** 4, Pi: 1024 ** 5, Ei: 1024 ** 6,
  };
  if (!(m[2] in units)) return null;
  const v = parseFloat(m[1]) * units[m[2]];
  return milli ? Math.round(v * 1000) : Math.round(v);
}

function podHealthy(p) {
  return p.phase === 'Succeeded' || (p.terminating ? !p.reason : p.phase === 'Running' && p.ready === p.total && !p.reason);
}
// podReplaced: the pod stopped for good and its controller already runs
// another in its place, like an evicted pod of a Deployment. It is only
// left over, as the server counts it (protocol.Pod.Replaced).
const REPLACING = new Set(['Deployment', 'ReplicaSet', 'StatefulSet', 'DaemonSet']);
function podReplaced(p) {
  return p.phase === 'Failed' && REPLACING.has((p.owner || '').split('/')[0]);
}
function podStatus(p) {
  if (podReplaced(p)) return h('span', { class: 'state idle', title: t('replacedHint') }, podState(p) + ' · ' + t('replaced'));
  return pill(podState(p), !podHealthy(p) ? 'bad' : p.terminating ? 'warn' : 'ok');
}
function podState(p) {
  if (p.reason) return p.reason;
  if (p.terminating) return 'Terminating';
  if (p.phase === 'Running' && p.ready < p.total) return t('notReady');
  return p.phase || '—';
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast(t('copied'));
  } catch {
    // Clipboard access needs HTTPS or localhost; fall back to a selection.
    const area = h('textarea', { class: 'offscreen' });
    area.value = text;
    document.body.append(area);
    area.select();
    try { document.execCommand('copy'); toast(t('copied')); } catch { /* nothing more to try */ }
    area.remove();
  }
}
function download(text, file) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
  const a = h('a', { href: url, download: file });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

// ---------------------------------------------------------------- state

const state = {
  clusters: null, // summaries from the API, null until the first load
  cluster: '',
  view: 'overview',
  ns: '',
  q: '',
  problems: false,
  rest: [], // extra route segments: group/version/resource in the resource browser
  obj: '', // the object open in the detail panel, see objParam
  tab: '',
  x: '', // what Explore or a dashboard shows, see exploreParam and dashParam
  namespaces: null,
  nsError: '',
  nsFilter: '',
  nsMenuOpen: false,
  data: null,
  error: null,
  dirty: false, // new data waits to be drawn until a text selection ends
  discovery: null,
  limit: ROW_LIMIT,
  me: null,
  sort: {},
  clusterMetrics: null,
};
// The remembered sort order of each list, if it still makes sense.
try {
  const saved = JSON.parse(readStore('localStorage', 'kartal.sort') || '{}');
  for (const [view, s] of Object.entries(saved && typeof saved === 'object' ? saved : {})) {
    if (s && typeof s.key === 'string' && (s.dir === 1 || s.dir === -1)) state.sort[view] = { key: s.key, dir: s.dir };
  }
} catch { /* default order */ }

// Favorites are kept per cluster, in this browser only: namespaces, and
// objects as "Kind/namespace/name". Everything favorite is listed first.
let favs = { ns: [], obj: [] };

function favKey() { return 'kartal.fav.' + state.cluster; }
function strings(a) { return Array.isArray(a) ? a.filter(x => typeof x === 'string') : []; }
function readFavs() {
  try {
    const v = JSON.parse(readStore('localStorage', favKey()) || '{}');
    return { ns: strings(v.ns), obj: strings(v.obj) };
  } catch {
    return { ns: [], obj: [] };
  }
}
function toggleIn(list, item) {
  const i = list.indexOf(item);
  if (i >= 0) list.splice(i, 1);
  else list.push(item);
}
function toggleFav(kind, item) {
  toggleIn(favs[kind], item);
  writeStore('localStorage', favKey(), JSON.stringify(favs));
  refreshSide(true);
  renderContent();
  if (state.obj) renderDetailHead();
}
function favRank(key, ns) {
  if (key && favs.obj.includes(key)) return 0;
  return ns && favs.ns.includes(ns) ? 1 : 2;
}
function starButton(on, toggle) {
  return h('button', {
    type: 'button', class: on ? 'star on' : 'star', title: on ? t('unpin') : t('pin'), 'aria-pressed': String(on),
    onclick: e => { e.stopPropagation(); toggle(); },
  }, on ? '★' : '☆');
}

// roleAtLeast tells whether the signed-in user's role reaches role anywhere,
// and agentAllows whether this cluster's agent accepts a kind of action.
function roleAtLeast(role) {
  return !!state.me && (RANK[state.me.role] || 0) >= RANK[role];
}
function agentAllows(cap) {
  const c = currentCluster();
  return !!(c && (c.capabilities || []).includes(cap));
}

// A role may be granted only in some clusters and namespaces; these follow
// the server's rules, so the UI offers what the server will allow.
function nameMatches(pattern, name) {
  return pattern === '*' || (pattern.endsWith('*') ? name.startsWith(pattern.slice(0, -1)) : pattern === name);
}
// roleIn is the user's role in a namespace of the current cluster, or of
// another; the namespace '' stands for the whole cluster (nodes,
// cluster-wide objects).
function roleIn(ns, cluster = state.cluster) {
  let best = 0;
  for (const g of (state.me && state.me.grants) || []) {
    const r = RANK[g.role] || 0;
    // The image registry's scopes (s.project) reach no cluster.
    if (r > best && (!g.scopes.length || g.scopes.some(s => !s.project && nameMatches(s.cluster, cluster) &&
      (ns ? nameMatches(s.namespace, ns) : s.namespace === '*')))) best = r;
  }
  return best;
}
function canIn(role, ns) {
  return roleIn(ns || '') >= RANK[role];
}
// canEverywhere is for the server's own settings.
function canEverywhere(role) {
  return !!state.me && (RANK[state.me.everywhere] || 0) >= RANK[role];
}

// actionButton is hidden from users whose role where the action applies is
// too low, and disabled, with the reason, when the agent does not allow it.
// where is a namespace, '' for the whole cluster, or null for the server.
function actionButton(label, onclick, { role = 'operator', cap = 'write', cls, where } = {}) {
  if (!(where === null ? canEverywhere(role) : canIn(role, where))) return null;
  const b = button(label, onclick, cls);
  if (cap && !agentAllows(cap)) {
    b.disabled = true;
    b.title = t('capMissing.' + cap);
  }
  return b;
}

// ---------------------------------------------------------------- routing

// Routes live in the hash (#/c/<cluster>/<view>/<rest>?ns=&q=&p=1&o=&t=), so
// the server never has to know them and any mount path works.
function safeDecode(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}
function parseRoute() {
  const raw = location.hash.replace(/^#\/?/, '');
  const qi = raw.indexOf('?');
  const parts = (qi < 0 ? raw : raw.slice(0, qi)).split('/').map(safeDecode);
  const params = new URLSearchParams(qi < 0 ? '' : raw.slice(qi + 1));
  const r = {
    cluster: '', view: 'overview', rest: [], ns: params.get('ns') || '', q: params.get('q') || '',
    problems: params.get('p') === '1', obj: params.get('o') || '', tab: params.get('t') || '',
    x: params.get('x') || '',
    // #/ itself: the page that asks which half to open.
    home: parts[0] !== 'c',
  };
  if (parts[0] === 'c') {
    r.cluster = parts[1] || '';
    if (VIEWS.includes(parts[2])) r.view = parts[2];
    r.rest = parts.slice(3).filter(Boolean);
    // The admin page's tabs of before are pages of the admin space now.
    const old = { groups: 'groups', access: 'access', sessions: 'sessions', audit: 'adminlog' }[r.view === 'users' && r.rest[0]];
    if (old) {
      r.view = old;
      r.rest = [];
    }
  }
  return r;
}
function routeHash({ cluster = state.cluster, view = state.view, ns = state.ns, q = '', problems = false, rest = [], obj = '', tab = '', x = '' } = {}) {
  const params = new URLSearchParams();
  if (ns) params.set('ns', ns);
  if (q) params.set('q', q);
  if (problems) params.set('p', '1');
  if (obj) params.set('o', obj);
  if (obj && tab) params.set('t', tab);
  // What Explore or a dashboard shows, to share or reload it.
  if (x && (view === 'explore' || view === 'dashboards' || LOGS_SET.has(view))) params.set('x', x);
  const qs = params.toString();
  return '#/c/' + [cluster, view, ...rest].map(enc).join('/') + (qs ? '?' + qs : '');
}
function currentHash(extra) {
  return routeHash(Object.assign({ q: state.q, problems: state.problems, rest: state.rest, obj: state.obj, tab: state.tab, x: state.x }, extra));
}
function go(target) {
  const next = routeHash(target);
  if (next === location.hash) onRoute();
  else location.hash = next;
}

// listKey is what the list part of the page depends on; when only the
// detail panel changes, the list is left alone.
let listKey = null;
function keyOf(r) {
  return [r.cluster, r.view, r.ns, r.q, r.problems, r.rest.join('/')].join('\u0000');
}
// replaceRoute writes a change made in place (filter text, problems only)
// to the address without reloading anything.
function replaceRoute() {
  history.replaceState(null, '', currentHash());
  listKey = keyOf(state);
}

function onRoute() {
  const r = parseRoute();
  if (r.home) {
    renderChooser();
    return;
  }
  // Coming from the chooser: the shell is built again.
  if (!els.shell) {
    startApp();
    return;
  }
  const key = keyOf(r);
  if (key === listKey && els.shell) {
    if (r.obj !== state.obj) closeDialogs();
    state.obj = r.obj;
    state.tab = r.tab;
    renderDetail();
    if ((r.view === 'explore' || r.view === 'dashboards') && r.x !== state.x) {
      state.x = r.x;
      renderContent();
    }
    // Another search of the logs: its lines are asked for, and the
    // namespace picker shows the namespaces it keeps to.
    if (LOGS_SET.has(r.view) && r.x !== state.x) {
      state.x = r.x;
      if (!state.nsMenuOpen) renderNsPicker();
      refresh();
    }
    return;
  }
  listKey = key;
  closeDialogs();
  const clusterChanged = r.cluster !== state.cluster;
  Object.assign(state, r, { data: null, error: null, limit: ROW_LIMIT });
  if (clusterChanged) {
    state.namespaces = null;
    state.nsError = '';
    state.discovery = null;
    state.clusterMetrics = null;
    favs = readFavs();
    if (state.cluster) writeStore('localStorage', 'kartal.cluster', state.cluster);
  }
  if (els.shell) {
    els.shell.classList.remove('side-open');
    els.shell.classList.toggle('space-observe', spaceOf(state.view) === 'observe');
    els.shell.classList.toggle('space-registry', spaceOf(state.view) === 'registry');
    els.shell.classList.toggle('space-admin', spaceOf(state.view) === 'admin');
    els.shell.classList.toggle('space-logs', spaceOf(state.view) === 'logs');
    els.shell.classList.toggle('space-data', spaceOf(state.view) === 'data');
  }
  // Each half opens again where it was left.
  writeStore('localStorage', LAST_VIEW_KEY + spaceOf(state.view), state.view);
  const where = clusterless(state.view) ? t(SPACE_TITLE[spaceOf(state.view)]) : state.cluster;
  document.title = (where ? t(state.view) + ' · ' + where + ' · ' : '') + 'Kartal Gözü';
  state.nsMenuOpen = false;
  renderTop();
  renderSide();
  renderHead();
  renderBanner();
  renderContent();
  renderDetail();
  refresh();
}

// ---------------------------------------------------------------- API

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function getToken() {
  return readStore('sessionStorage', TOKEN_KEY) || readStore('localStorage', TOKEN_KEY) || '';
}
function setToken(token, remember) {
  writeStore('sessionStorage', TOKEN_KEY, token && !remember ? token : null);
  writeStore('localStorage', TOKEN_KEY, token && remember ? token : null);
}
// dropToken forgets a token the server refused, and no other: one that
// another tab signed in with since, to be remembered, stays.
function dropToken(token) {
  for (const area of ['sessionStorage', 'localStorage']) {
    if (readStore(area, TOKEN_KEY) === token) writeStore(area, TOKEN_KEY, null);
  }
}

// The tabs of a browser share a sign-in. One that is not to be remembered
// is in its tab's session storage only, which a link opened in a new tab
// starts without: such a tab asks the others for theirs. Only pages of this
// very address, in this browser, hear that, and nothing is kept on disk.
const tabs = typeof BroadcastChannel === 'function' ? new BroadcastChannel(TOKEN_KEY + ' ' + location.pathname) : null;
const TABS_MS = 300;
// Whether this tab takes a sign-in another has: not once it has one, nor
// after signing out here.
let wantsSignIn = false;
let tabsAskedAt = -Infinity;
// The tokens other tabs gave that the server is being asked about.
const offered = new Set();

function tellTabs(message) {
  if (tabs) tabs.postMessage(message);
}
function askTabs() {
  if (!tabs) return;
  wantsSignIn = true;
  tabsAskedAt = performance.now();
  tellTabs({ ask: true });
}
// tabsAnswered waits for the answers of the other tabs, if they were asked
// just now.
async function tabsAnswered() {
  while (wantsSignIn && (offered.size || performance.now() - tabsAskedAt < TABS_MS)) {
    await new Promise(resolve => setTimeout(resolve, 20));
  }
}
// takeSignIn signs in with what another tab gave, if the server still knows
// it: a tab in the background may not have seen its session end.
async function takeSignIn(token) {
  if (!wantsSignIn || offered.has(token)) return;
  offered.add(token);
  try {
    const res = await fetch('api/v1/me', { headers: { Authorization: 'Bearer ' + token }, cache: 'no-store', signal: AbortSignal.timeout(5000) });
    if (!res.ok || !wantsSignIn) return;
    wantsSignIn = false;
    if (!getToken()) writeStore('sessionStorage', TOKEN_KEY, token);
    startApp();
  } catch { /* the sign-in form it is */ } finally {
    offered.delete(token);
  }
}
if (tabs) {
  tabs.onmessage = ({ data }) => {
    const token = getToken();
    if (data.ask) {
      if (token && state.me) tellTabs({ signIn: token });
    } else if (data.signIn) {
      takeSignIn(data.signIn);
    } else if (data.signedOut && data.signedOut === token) {
      dropToken(token);
      showLogin('');
    }
  };
}

// Parsed lists by URL, with their ETag. A list whose content did not change
// comes back as the very same object: nothing is parsed again, and the views
// can tell that there is nothing to redraw.
const memo = new Map();

// api calls the management API. "no-cache" lets the browser keep list
// responses and revalidate them: unchanged lists come back as 304.
async function api(path, { method = 'GET', body, raw, text = false, signal } = {}) {
  const headers = { Accept: text ? 'text/plain' : 'application/json' };
  const token = getToken();
  if (token) headers.Authorization = 'Bearer ' + token;
  let payload;
  if (raw !== undefined) {
    headers['Content-Type'] = 'application/yaml';
    payload = raw;
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const res = await fetch(path.startsWith('/') ? path.slice(1) : 'api/v1/' + path, { method, headers, signal, cache: 'no-cache', body: payload });
  if (!res.ok) {
    let message = res.status + ' ' + res.statusText;
    try {
      const j = await res.json();
      if (j && j.error) message = j.error;
    } catch { /* not JSON */ }
    // An answer to an older sign-in than the one now is no word on it.
    if (res.status === 401 && token === getToken()) {
      const ended = token.startsWith('kgs_');
      dropToken(token);
      if (getToken()) {
        // Another tab signed in since, to be remembered.
        state.me = null;
        startApp();
      } else {
        if (ended) askTabs();
        showLogin(!token ? '' : ended ? t('sessionEnded') : t('badToken'));
      }
    }
    throw new ApiError(res.status, message);
  }
  if (text) return res.text();
  if (res.status === 204) return null;
  const etag = res.headers.get('ETag');
  if (!etag) return res.json();
  const hit = memo.get(path);
  if (hit && hit.etag === etag) return hit.value;
  const value = await res.json();
  memo.delete(path);
  memo.set(path, { etag, value });
  if (memo.size > 50) memo.delete(memo.keys().next().value);
  return value;
}

function clusterPath(cluster = state.cluster) { return 'clusters/' + enc(cluster); }

let seq = 0;
let inflight = null;
// Whether the refresh in flight is one of its own, which another may cancel.
let inflightAuto = false;
let timer = 0;

function scheduleRefresh() {
  clearTimeout(timer);
  timer = setTimeout(() => {
    if (document.hidden) scheduleRefresh();
    else refresh({ auto: true });
  }, REFRESH_MS);
}
function stopRefresh() {
  clearTimeout(timer);
  seq++;
  if (inflight) inflight.abort();
}

// lastUser is who this page was last signed in as. What it keeps between
// its views is theirs: queries and their results, a console's rows, changes
// to a dashboard not saved yet. Someone else who signs in gets a new page.
let lastUser = '';
function signedInAs(me) {
  if (lastUser && lastUser !== me.name) {
    // What was not saved goes without asking: it is not theirs to keep.
    db.dirty = false;
    db.unsaved.clear();
    location.reload();
    return false;
  }
  lastUser = me.name;
  state.me = me;
  wantsSignIn = false;
  return true;
}

async function refresh({ auto = false } = {}) {
  // A refresh of its own never cancels one asked for: on a page that
  // reloads on demand only (a search of the logs, say) it would keep what
  // was there before, and the new search would never come.
  if (auto && inflight && !inflightAuto) {
    scheduleRefresh();
    return;
  }
  clearTimeout(timer);
  const my = ++seq;
  if (inflight) inflight.abort();
  const ctl = new AbortController();
  inflight = ctl;
  inflightAuto = auto;
  const signal = ctl.signal;
  try {
    const me = state.me || await api('me', { signal });
    if (my !== seq) return;
    if (!state.me) {
      // What the user may do decides which tabs and buttons appear.
      if (!signedInAs(me)) return;
      renderTop();
      renderDetail();
    }
    if (REGISTRY_SET.has(state.view)) {
      await refreshRegistry(my, signal, auto);
      return;
    }
    if (DATA_SET.has(state.view)) {
      await refreshData(my, signal, auto);
      return;
    }
    // A role in the image registry alone reaches no cluster.
    if (me.role === 'none') {
      if (me.registry) {
        location.replace(routeHash({ cluster: '', view: 'registry', ns: '' }));
        return;
      }
      state.error = new ApiError(-1, t('noClusters'));
      renderContent();
      return;
    }
    const clusters = await api('clusters', { signal });
    if (my !== seq) return;
    state.clusters = clusters;
    maybeVersions();
    if (!clusters.some(c => c.name === state.cluster)) {
      const saved = readStore('localStorage', 'kartal.cluster');
      const pick = clusters.find(c => c.name === saved) || clusters.find(c => c.status === 'online') || clusters[0];
      if (pick) {
        // What the address asked for goes along: a dashboard and its
        // variables, a query, a filter. Of a cluster that is not there, its
        // namespace and object do not.
        const { view, rest, x, q, problems, ns, obj, tab } = state;
        location.replace(routeHash(Object.assign({ cluster: pick.name, view, rest, x, q, problems, ns: '' }, state.cluster ? {} : { ns, obj, tab })));
        return;
      }
      state.error = new ApiError(-1, t('noClusters'));
      renderTop();
      renderContent();
      return;
    }
    if (topSignature() !== topSig) renderTop();
    renderBanner();
    if (!currentCluster().collectedAt && !ALL_CLUSTERS.has(state.view) && !SERVER_VIEWS.has(state.view)) {
      // Nothing to ask for until the agent's first report arrives.
      state.namespaces = null;
      state.nsError = t('waitingAgent');
      state.data = null;
      state.error = new ApiError(503, '');
      refreshSide(true);
      renderContent();
      return;
    }
    // Live views ask the agent each time; they reload on demand only.
    const keep = auto && LIVE_VIEWS.has(state.view) && state.data;
    const [ns, data] = await Promise.allSettled([
      currentCluster().collectedAt ? api(clusterPath() + '/namespaces', { signal }) : Promise.resolve(null),
      keep ? Promise.resolve(state.data) : loadView(signal),
    ]);
    if (my !== seq) return;
    let sideChanged = true;
    if (ns.status === 'fulfilled') {
      sideChanged = ns.value !== state.namespaces || state.nsError !== '';
      state.namespaces = ns.value;
      state.nsError = '';
    } else {
      state.nsError = ns.reason.message;
    }
    let changed = true;
    if (data.status === 'fulfilled') {
      // Unchanged data is drawn again once a minute, for the ages it shows.
      changed = state.error != null || !sameData(state.data, data.value) || (state.view === 'overview' && sideChanged) ||
        Date.now() - drawnAt > 60000;
      state.data = data.value;
      state.error = null;
    } else {
      state.error = data.reason;
    }
    refreshSide(sideChanged);
    if (changed) {
      if (auto && redrawHeld()) state.dirty = true;
      else renderContent();
    }
    updateStamp();
    if (auto) detailTick();
  } catch (e) {
    if (my !== seq || e.name === 'AbortError') return;
    state.error = e;
    renderContent();
  } finally {
    if (inflight === ctl) inflight = null;
    if (my === seq) scheduleRefresh();
  }
}

// refreshRegistry loads a page of the image registry, which is not any
// cluster's.
async function refreshRegistry(my, signal, auto) {
  if (!state.me.registry) {
    state.data = null;
    state.error = new ApiError(-1, t('reg.off'));
    renderContent();
    return;
  }
  const data = await loadRegistry(state.view, state.rest, api, signal);
  if (my !== seq) return;
  const changed = state.error != null || JSON.stringify(data) !== JSON.stringify(state.data) || Date.now() - drawnAt > 60000;
  state.data = data;
  state.error = null;
  refreshSide(false);
  if (changed) {
    if (auto && redrawHeld()) state.dirty = true;
    else renderContent();
  }
  updateStamp();
}

// refreshData loads a page of the databases or the buckets, which are of
// every cluster. What a server or a bucket says of itself is asked for
// again on demand only.
async function refreshData(my, signal, auto) {
  const files = BUCKET_SET.has(state.view);
  if (!(files ? state.me.buckets : state.me.databases)) {
    state.data = null;
    state.error = new ApiError(-1, t(files ? 'bkt.off' : 'dbx.off'));
    renderContent();
    return;
  }
  // A statement being written is not drawn over.
  if (auto && state.data && databasesBusy(state.view, state.rest)) return;
  const data = await (files ? loadBuckets : loadDatabases)(state.view, state.rest, api, signal, auto ? state.data : null);
  if (my !== seq) return;
  const changed = state.error != null || JSON.stringify(data) !== JSON.stringify(state.data) || Date.now() - drawnAt > 60000;
  state.data = data;
  state.error = null;
  refreshSide(false);
  if (changed) {
    if (auto && redrawHeld()) state.dirty = true;
    else renderContent();
  }
  updateStamp();
}

// sameData tells whether a refresh brought nothing new. Unchanged lists are
// the very same objects (see memo); the overview's summary is compared by the
// parts it shows.
function sameData(a, b) {
  if (!a || !b) return false;
  const shown = s => JSON.stringify([s.counts, s.capacity, s.requests, s.usage, s.errors]);
  return Object.keys(b).every(k => {
    if (a[k] === b[k]) return true;
    if (k === 'summary') return shown(a.summary) === shown(b.summary);
    // Alerts, the audit log, changes, versions, checks and what the admin
    // pages show have no ETag; they are small.
    if (k === 'alerts' || ['audit', 'changes', 'releases', 'uptime', 'appmetrics', 'rollouts', 'ingresses', 'certificates', 'updates',
      'users', 'groups', 'access', 'sessions', 'adminlog', 'modules'].includes(state.view)) {
      return JSON.stringify(a[k]) === JSON.stringify(b[k]);
    }
    return false;
  });
}

function selectionInside(el) {
  const s = window.getSelection();
  return !!(el && s && !s.isCollapsed && s.rangeCount && el.contains(s.getRangeAt(0).commonAncestorContainer));
}

// redrawHeld says a refresh should not redraw the page yet: redrawing would
// throw away text being selected (a pod name to copy, say), or the column
// or panel being dragged wider.
function redrawHeld() {
  return selectionInside(els.content) || document.body.classList.contains('resizing');
}

// drawHeld draws what a refresh brought in while the page was held, once it
// is not.
function drawHeld() {
  if (state.dirty && !redrawHeld()) renderContent();
}

async function loadView(signal) {
  const c = clusterPath();
  const nsq = state.ns ? '?namespace=' + enc(state.ns) : '';
  switch (state.view) {
    case 'overview': {
      // Totals come from the summary (or the namespace's counts); only the
      // items that need attention are downloaded.
      const pq = '?problems=true' + (state.ns ? '&namespace=' + enc(state.ns) : '');
      const [summary, nodes, workloads, pods, events, usage] = await Promise.all([
        api(c, { signal }), api(c + '/nodes', { signal }), api(c + '/workloads' + pq, { signal }),
        api(c + '/pods' + pq, { signal }), api(c + '/events' + nsq, { signal }), clusterUsage(signal)]);
      return { summary, nodes, workloads, pods, events, usage };
    }
    case 'resources':
      return loadResources(signal);
    case 'nodes':
    case 'namespaces':
      return { items: await api(c + '/' + state.view, { signal }) };
    case 'helm':
      return { items: await api(c + '/helm', { signal }) };
    case 'alerts':
      return { alerts: await api('alerts', { signal }) };
    case 'audit':
      // A viewer gets the server's refusal, which says which role it takes.
      return { items: await api('audit', { signal }) };
    case 'changes': {
      const q = new URLSearchParams({ cluster: state.cluster });
      if (state.ns) q.set('namespace', state.ns);
      return { items: await api('changes?' + q, { signal }) };
    }
    case 'uptime':
      return { checks: await api('checks', { signal }) };
    case 'users': case 'groups': case 'access': case 'sessions': case 'adminlog':
      return await loadAdmin(signal);
    case 'modules':
      return await api('modules', { signal });
    case 'placement': {
      const [nodes, workloads, pods] = await Promise.all([api(c + '/nodes', { signal }), api(c + '/workloads', { signal }), api(c + '/pods', { signal })]);
      return { nodes, workloads, pods };
    }
    case 'netcheck':
      return { nodes: await api(c + '/nodes', { signal }) };
    case 'security':
      return await api(c + '/security', { signal });
    case 'appscan':
      return await api(c + '/appscan?findings=true', { signal });
    case 'sizing':
      return await api(c + '/sizing' + nsq, { signal });
    case 'netmap':
      return { map: await api(c + '/network-map' + nsq, { signal }) };
    case 'logsearch': case 'logpatterns': case 'logpods': case 'logsources':
      return loadLogs(state.view, state.x, api, signal);
    case 'probes':
      return await api(c + '/workloads' + nsq, { signal });
    case 'rollouts': {
      const q = new URLSearchParams({ cluster: state.cluster });
      if (state.ns) q.set('namespace', state.ns);
      return { items: await api('rollouts?' + q, { signal }) };
    }
    case 'ingresses': {
      // Traefik's IngressRoutes are listed with the Ingresses.
      const [ingresses, routes] = await Promise.all([api(c + '/ingresses' + nsq, { signal }), api(c + '/routes' + nsq, { signal })]);
      return { items: ingressList(ingresses, routes) };
    }
    case 'certificates': {
      // Next to the certificates, the hosts served over TLS and where their
      // certificates are known from; URL checks need no cluster role.
      const [certs, ingresses, routes, checks] = await Promise.all([api(c + '/certificates' + nsq, { signal }),
        api(c + '/ingresses' + nsq, { signal }), api(c + '/routes' + nsq, { signal }), api('checks', { signal }).then(r => (r && r.checks) || [], () => [])]);
      return { items: certs, hosts: { ingresses, routes, checks, certs } };
    }
    case 'appmetrics': {
      const q = new URLSearchParams({ hours: String(state.watchHours || 1) });
      if (state.ns) q.set('namespace', state.ns);
      const [watches, store] = await Promise.all([api(c + '/watches?' + q, { signal }), loadStore(signal)]);
      return { watches, store };
    }
    case 'releases':
      return { items: await api('releases', { signal }) };
    case 'updates': {
      // The page shows what the browser found so far; what is due is
      // looked up meanwhile, and drawn when it comes.
      const page = await api('versions', { signal });
      vers.asked = Date.now();
      checkVersions(page);
      return { versions: page };
    }
    case 'explore':
      // Explore runs its own queries; refreshing runs them again, after
      // reading how often the store reads, which its windows go by.
      await exploreStore();
      if (ex.el && state.x === ex.appliedX) runExplore();
      return { explore: true };
    case 'dashboards': {
      // The data sources' types and the store's interval, for the panels.
      await exploreStore();
      const id = state.rest[0];
      if (!id) return { list: await api('dashboards', { signal }) };
      // Changes not saved yet are kept, whatever the server has.
      if (db.work && db.id === id && db.dirty) return { dash: db.dash };
      return { dash: await api('dashboards/' + enc(id), { signal }) };
    }
    default: {
      const kind = VIEW_KIND[state.view];
      if (kind) return { items: ofKind(await api(c + '/workloads' + nsq, { signal }), kind) };
      return { items: await api(c + '/' + state.view + nsq, { signal }) };
    }
  }
}

// clusterUsage is the overview's chart data, fetched once a minute: the
// history only gains a point per minute anyway.
async function clusterUsage(signal) {
  const cached = state.clusterMetrics;
  if (cached && cached.cluster === state.cluster && Date.now() - cached.at < METRICS_MS) return cached.value;
  const c = currentCluster();
  let value = null;
  // The cluster's usage belongs to the whole cluster, not a namespace.
  if (c && c.metricsAvailable && roleIn('') > 0) {
    try {
      value = await api(clusterPath() + '/metrics?kind=cluster&hours=1', { signal });
    } catch (e) {
      if (e.name === 'AbortError') throw e;
    }
  }
  state.clusterMetrics = { cluster: state.cluster, at: Date.now(), value };
  return value;
}

// ofKind picks one kind out of the workloads list. Results are kept per list,
// so an unchanged list gives the very same array and nothing is redrawn.
const kindCache = new WeakMap();
function ofKind(list, kind) {
  let byKind = kindCache.get(list);
  if (!byKind) {
    byKind = {};
    kindCache.set(list, byKind);
  }
  if (!byKind[kind]) byKind[kind] = list.filter(w => w.kind === kind);
  return byKind[kind];
}

async function loadResources(signal) {
  const c = clusterPath();
  if (!state.discovery || state.discovery.cluster !== state.cluster) {
    const d = await api(c + '/resources', { signal });
    state.discovery = { cluster: state.cluster, resources: d.resources || [], errors: d.errors || [] };
  }
  const [group, version, resource] = state.rest;
  if (!resource) return { type: null };
  const type = state.discovery.resources.find(r => (r.group || 'core') === group && r.version === version && r.resource === resource) ||
    { group: group === 'core' ? '' : group, version, resource, kind: resource, namespaced: true };
  const nsq = type.namespaced && state.ns ? '?namespace=' + enc(state.ns) : '';
  const items = await api(c + '/resources/' + [group, version, resource].map(enc).join('/') + nsq, { signal });
  return { type, items };
}

// ---------------------------------------------------------------- shell

const root = document.getElementById('app');
const toasts = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' });
const els = {};

function startApp() {
  if (parseRoute().home) {
    renderChooser();
    return;
  }
  els.chooser = null;
  listKey = null;
  els.top = h('header', { class: 'top' });
  topAt = '';
  els.spaceLabel = h('div', { class: 'space-label' });
  els.nsPicker = h('div', { class: 'ns-picker' });
  els.pinned = h('div');
  els.pinnedBox = h('div', { hidden: true }, h('h3', null, h('span', null, '★ ' + t('pinned'))), els.pinned);
  els.nav = h('nav', { class: 'nav', 'aria-label': t('menu') });
  // In the logs, the counts by label of the search, under its pages.
  els.sideFacets = h('div', { class: 'side-facets' });
  els.navSearch = h('input', {
    type: 'search', class: 'nav-search', placeholder: t('navSearch'), 'aria-label': t('navSearch'), value: state.navQ || '',
    oninput: e => { state.navQ = e.target.value; renderNav(); },
    onkeydown: e => {
      if (e.key === 'Escape') {
        // Escape empties the search first; only then does it close things.
        if (!e.target.value) return;
        e.stopPropagation();
        state.navQ = e.target.value = '';
        renderNav();
      } else if (e.key === 'Enter') {
        const first = els.nav.querySelector('a.nav-item');
        if (first) {
          state.navQ = e.target.value = '';
          location.hash = first.getAttribute('href');
          els.shell.classList.remove('side-open');
        }
      }
    },
  });
  navSig = '';
  els.side = h('aside', { class: 'side' },
    els.spaceLabel,
    els.nsPicker,
    els.navSearch,
    els.pinnedBox,
    els.nav,
    els.sideFacets);
  els.head = h('div');
  els.banner = h('div');
  els.content = h('div');
  els.main = h('main', { class: 'main' }, els.head, els.banner, els.content);
  els.detail = h('aside', { class: 'detail-panel', hidden: true, 'aria-label': t('details') });
  els.detailResize = h('div', { class: 'detail-resize', title: t('resize'), onmousedown: startResize });
  const width = Number(readStore('localStorage', 'kartal.detailWidth'));
  if (width >= 420) els.detail.style.width = width + 'px';
  els.shell = h('div', { class: 'shell' }, els.top, els.side, els.main, els.detail);
  resetDetail();
  fill(root, els.shell, toasts);
  onRoute();
}

// lastView is where a half was left, or its first page.
function lastView(space) {
  const v = readStore('localStorage', LAST_VIEW_KEY + space);
  // A page under the registry's projects needs what it shows; its space
  // opens on the projects again.
  if (VIEWS.includes(v) && spaceOf(v) === space && !REGISTRY_PAGES.has(v) && !DATA_PAGES[v] && (!state.me || viewAllowed(v))) return v;
  // The admin space of a registry admin is its robot accounts.
  if (space === 'admin' && state.me) return ADMIN_VIEWS.find(viewAllowed) || SPACE_HOME.admin;
  if (space === 'data' && state.me && !viewAllowed(SPACE_HOME.data)) return 'buckets';
  // Those who may not see the metrics open it on its alerts.
  if (space === 'observe' && state.me && !viewAllowed(SPACE_HOME.observe)) return [...OBSERVE_VIEWS].find(viewAllowed) || SPACE_HOME.observe;
  return SPACE_HOME[space];
}

// renderChooser asks which half of the UI to open: the clusters' objects,
// or what is watched over time.
function renderChooser() {
  // Someone with a role in the image registry alone has only it to open.
  // What is on the page stays until the route changes, as the change is
  // only heard while the app or the chooser is up.
  const me = state.me;
  if (me && me.role === 'none' && me.registry) {
    location.replace(routeHash({ cluster: '', view: 'registry', ns: '' }));
    return;
  }
  stopRefresh();
  closeDialogs();
  resetDetail();
  els.shell = null;
  els.top = els.side = els.head = els.banner = els.content = els.detail = els.filter = els.updated = null;
  els.nsPicker = els.nsMenuList = els.pinned = els.nav = els.spaceLabel = els.navSearch = els.sideFacets = null;
  state.nsMenuOpen = false;
  document.title = 'Kartal Gözü';
  const cluster = readStore('localStorage', 'kartal.cluster') || '';
  // Whether there is a registry to offer is the server's to say; asking
  // must not bring up the sign-in, which the chooser does not need.
  if (!me) {
    whoAmI().then(m => {
      if (m && els.chooser && !state.me && signedInAs(m)) {
        if (m.registry || m.logs || m.databases || m.buckets || ADMIN_VIEWS.some(viewAllowed)) renderChooser();
      }
    });
  }
  const card = (space, icon, items) => h('a', {
    class: 'space-card ' + space, href: routeHash({ cluster, view: lastView(space), ns: '' }),
  },
  h('div', { class: 'space-icon', 'aria-hidden': 'true' }, icon),
  h('h2', null, t(SPACE_TITLE[space])),
  h('p', { class: 'muted' }, t(SPACE_HELP[space])),
  h('ul', null, items.map(id => h('li', null, t(id)))));
  els.chooser = h('div', { class: 'chooser' },
    h('h1', null, h('img', { src: '_ui/eagle.svg', alt: '' }), 'Kartal Gözü'),
    h('p', { class: 'muted' }, t('chooseSpace')),
    h('div', { class: 'space-cards' },
      card('cluster', '⎈', ['overview', 'workloads', 'nodes', 'changes']),
      card('observe', '∿', ['dashboards', 'explore', 'appmetrics', 'alerts', 'uptime'].filter(id => !me || viewAllowed(id)).slice(0, 4)),
      me && me.logs ? card('logs', '☰', ['logsearch', 'logpatterns', 'logpods', 'logsources']) : null,
      me && (me.databases || me.buckets) ? card('data', '⛁', [...(me.databases ? ['databases', 'dbx.tab.backups', 'dbx.cardRestore'] : []), ...(me.buckets ? ['buckets'] : [])]) : null,
      me && me.registry ? card('registry', '⬡', ['registry', 'reg.cardRepos', 'reg.cardPull', 'regrunning']) : null,
      me && ADMIN_VIEWS.some(viewAllowed) ? card('admin', '⚿', ADMIN_VIEWS.filter(viewAllowed)) : null));
  fill(root, els.chooser, toasts);
}

// whoAmI asks who is signed in without bringing up the sign-in form when
// no one is: null then, or when the server cannot say.
async function whoAmI() {
  const token = getToken();
  try {
    const res = await fetch('api/v1/me', { headers: token ? { Authorization: 'Bearer ' + token } : {}, cache: 'no-cache' });
    return res.ok ? await res.json() : null;
  } catch {
    return null;
  }
}

function currentCluster() {
  return (state.clusters || []).find(c => c.name === state.cluster);
}

// The top bar is redrawn only when something it shows changed.
let topSig = '';
function topSignature() {
  return JSON.stringify([state.cluster, state.view, lang, themeChoice(), density(), !!getToken(), state.me,
    (state.clusters || []).map(c => [c.name, c.status, c.counts, c.alerts])]);
}

let topAt = '';
function renderTop() {
  if (!els.top) return;
  topSig = topSignature();
  // The spaces and the clusters scroll where they do not fit. A redraw, as
  // when a count changes, leaves them where they are.
  const boxes = () => [...els.top.querySelectorAll('.space-switch, .clusters')];
  const at = boxes().map(b => b.scrollLeft);
  fill(els.top,
    h('button', { type: 'button', class: 'icon-btn menu-btn', title: t('menu'), onclick: () => els.shell.classList.toggle('side-open') }, '☰'),
    // Named for whoever cannot see it, also where the name is hidden for room.
    h('a', { class: 'brand', href: '#/', 'aria-label': 'Kartal Gözü' }, h('img', { src: '_ui/eagle.svg', alt: '' }), h('span', { class: 'brand-name' }, 'Kartal Gözü')),
    h('nav', { class: 'space-switch', 'aria-label': t('chooseSpace') }, spaces().map(space => {
      const on = spaceOf(state.view) === space;
      return h('a', {
        class: on ? 'active' : null, 'aria-current': on ? 'page' : null,
        href: on ? routeHash({ view: state.view, rest: state.rest }) : routeHash({ view: lastView(space) }),
      }, t(SPACE_NAME[space]));
    })),
    // The registry is no cluster's.
    h('div', { class: 'clusters' }, clusterless(state.view) ? null : (state.clusters || []).map(clusterChip)),
    h('button', { type: 'button', class: 'btn search-btn', title: t('searchTitle'), onclick: openPalette },
      '⌕', h('span', { class: 'label' }, t('search')), h('kbd', null, isMac ? '⌘K' : 'Ctrl K')),
    // Someone whose password is kept here changes it from their name.
    state.me ? h(state.me.ownPassword ? 'button' : 'span', {
      type: state.me.ownPassword ? 'button' : null, class: state.me.ownPassword ? 'user-chip clickable' : 'user-chip',
      title: state.me.ownPassword ? t('ownPassword') : t('role.' + shownRole()),
      onclick: state.me.ownPassword ? ownPasswordDialog : null,
    }, state.me.name, h('span', { class: 'muted' }, ' · ' + t('role.' + shownRole()))) : null,
    h('button', { type: 'button', class: 'icon-btn', title: t('language'), onclick: toggleLang }, lang === 'tr' ? 'EN' : 'TR'),
    h('button', { type: 'button', class: 'icon-btn density-btn', title: t('densityTitle', t('density.' + density()), t('density.' + (density() === 'compact' ? 'comfortable' : 'compact'))), onclick: toggleDensity },
      density() === 'compact' ? '≣' : '≡'),
    h('button', { type: 'button', class: 'icon-btn', title: t('themeTitle', themeName(themeChoice()), themeName(nextTheme())), onclick: toggleTheme },
      theme() === 'dark' ? '☀' : '☾'),
    getToken() ? h('button', { type: 'button', class: 'icon-btn', title: t('logout'), onclick: logout }, '↪') : null);
  boxes().forEach((b, i) => { b.scrollLeft = at[i] || 0; });
  // The space and the cluster one is in show, once one gets there.
  const here = spaceOf(state.view) + ' ' + state.cluster + ' ' + (state.clusters || []).length + ' ' + spaces().length;
  if (here !== topAt && els.top.isConnected) {
    topAt = here;
    boxes().forEach(b => slideTo(b, b.querySelector('.active')));
  }
}

// slideTo scrolls a box sideways, no further than for el to show.
function slideTo(box, el) {
  if (!el) return;
  const b = box.getBoundingClientRect(), e = el.getBoundingClientRect();
  if (e.left < b.left) box.scrollLeft -= b.left - e.left;
  else if (e.right > b.right) box.scrollLeft += Math.min(e.right - b.right, e.left - b.left);
}

// spaces are the spaces the user may open: the clusters' two, unless the
// user has a role in the image registry alone, and the registry's, when
// there is one.
function spaces() {
  const me = state.me;
  const out = !me || me.role !== 'none' ? ['cluster', 'observe'] : [];
  if (me && me.logs && me.role !== 'none') out.push('logs');
  if (me && (me.databases || me.buckets)) out.push('data');
  if (me && me.registry) out.push('registry');
  if (me && ADMIN_VIEWS.some(viewAllowed)) out.push('admin');
  return out;
}
// shownRole is the user's role where they are: the registry's in its space.
function shownRole() {
  return (spaceOf(state.view) === 'registry' ? state.me.registryRole : state.me.role) || 'none';
}

function clusterChip(c) {
  const n = c.counts || {};
  const problems = (n.podsUnhealthy || 0) + (n.nodesNotReady || 0) + (n.workloadsDegraded || 0);
  const dot = c.status === 'online' ? (problems ? 'warn' : 'ok') : c.status === 'offline' ? 'bad' : '';
  const title = t('status.' + c.status) + (c.lastSeen ? ' · ' + t('lastSeen', ago(c.lastSeen)) : '');
  return h('a', {
    class: c.name === state.cluster ? 'chip active' : 'chip', title,
    href: routeHash({ cluster: c.name, view: state.view, ns: '' }),
  }, h('span', { class: 'dot ' + dot }), c.name, problems && c.status === 'online' ? h('span', { class: 'badge warn' }, problems) : null);
}

// ---------------------------------------------------------------- sidebar

// renderSide draws the whole sidebar. refreshSide redraws only what new data
// can change, and leaves the namespace search the user may be typing in alone.
function renderSide() {
  if (!els.side) return;
  renderNsPicker();
  renderPinned();
  renderNav();
}
function refreshSide(dataChanged) {
  if (!els.side) return;
  if (dataChanged) {
    if (state.nsMenuOpen) renderNsMenuList();
    renderPinned();
  }
  renderNav();
}

function nsSummary(name) {
  return (state.namespaces || []).find(n => n.name === name) || { name };
}

function selectNamespace(ns) {
  state.nsMenuOpen = false;
  // In the logs it narrows the search, on the page it is on (the Sources
  // page has none: the search).
  if (spaceOf(state.view) === 'logs') {
    go({ view: state.view === 'logsources' ? 'logsearch' : state.view, x: inNamespace(state.x, ns), rest: [] });
    return;
  }
  // A view of the whole cluster gives way to one of the namespace, in the
  // same half of the UI.
  const view = !CLUSTER_SCOPED.has(state.view) ? state.view : spaceOf(state.view) === 'observe' ? 'appmetrics' : 'overview';
  go({ view, ns, rest: view === 'resources' ? state.rest : [] });
}

// pickedNamespaces are the namespaces the picker marks: in the logs, those
// the search keeps to; elsewhere the one every view is scoped to.
function pickedNamespaces() {
  if (spaceOf(state.view) === 'logs') return searchNamespaces(state.x);
  return state.ns ? [state.ns] : [];
}

function closeNsMenu() {
  state.nsMenuOpen = false;
  renderNsPicker();
}

// The namespace picker sets the scope of every view. Its list keeps each
// namespace's Pods and Events shortcuts, pinned namespaces first.
function renderNsPicker() {
  if (!els.nsPicker) return;
  const open = state.nsMenuOpen;
  const picked = pickedNamespaces();
  const btn = h('button', {
    type: 'button', class: open ? 'ns-button open' : 'ns-button', title: t('chooseNamespace'), 'aria-expanded': String(open),
    onclick: () => { state.nsMenuOpen = !state.nsMenuOpen; renderNsPicker(); },
  }, h('span', { class: 'ns-label' }, t('namespace')), h('span', { class: 'ns-value' }, picked.length ? picked[0] + (picked.length > 1 ? ' +' + (picked.length - 1) : '') : t('allNamespaces')), h('span', { class: 'caret' }, '▾'));
  if (!open) {
    els.nsMenuList = null;
    fill(els.nsPicker, btn);
    return;
  }
  const search = h('input', {
    type: 'text', class: 'filter', value: state.nsFilter, placeholder: t('filterNamespaces'), 'aria-label': t('filterNamespaces'),
    oninput: e => { state.nsFilter = e.target.value; renderNsMenuList(); },
    onkeydown: e => {
      if (e.key !== 'Enter') return;
      const first = els.nsMenuList.querySelector('.name');
      if (first) first.click();
    },
  });
  els.nsMenuList = h('div', { class: 'ns-menu-list' });
  fill(els.nsPicker, btn, h('div', { class: 'ns-menu' }, search, els.nsMenuList));
  renderNsMenuList();
  search.focus();
}

function renderNsMenuList() {
  if (!els.nsMenuList) return;
  const list = state.namespaces;
  if (!list) {
    fill(els.nsMenuList, h('div', { class: 'empty-note' }, state.nsError || t('loading')));
    return;
  }
  const q = state.nsFilter.trim().toLowerCase();
  const shown = list.filter(n => !q || n.name.toLowerCase().includes(q));
  const pinned = shown.filter(n => favs.ns.includes(n.name));
  const rest = shown.filter(n => !favs.ns.includes(n.name));
  fill(els.nsMenuList,
    q ? null : h('div', { class: pickedNamespaces().length ? 'row' : 'row active' },
      h('span', { class: 'star-space' }),
      h('button', { type: 'button', class: 'name', onclick: () => selectNamespace('') }, t('allNamespaces'))),
    pinned.map(n => namespaceRow(n, true)),
    pinned.length && rest.length ? h('div', { class: 'ns-sep' }) : null,
    rest.map(n => namespaceRow(n, false)),
    shown.length ? null : h('div', { class: 'empty-note' }, t('noMatch')));
}

function renderPinned() {
  if (!els.pinned) return;
  const rows = [...favs.ns.map(ns => namespaceRow(nsSummary(ns), true)), ...favs.obj.map(objectRow)];
  // Nothing pinned yet: the section stays out of the way. Pinned
  // namespaces and objects belong to the clusters' half.
  els.pinnedBox.hidden = !rows.length || spaceOf(state.view) !== 'cluster';
  fill(els.pinned, rows);
}

// navCounts are the numbers in the navigation: the selected namespace's, or
// the whole cluster's. Nodes, namespaces and alerts are always the cluster's.
function navCounts() {
  const c = currentCluster();
  const cluster = Object.assign({}, (c && c.counts) || {}, { alerts: c ? c.alerts || 0 : 0, versionIssues: versionIssues(c) });
  if (!state.ns) return cluster;
  return Object.assign({}, (state.namespaces || []).find(n => n.name === state.ns),
    { nodes: cluster.nodes, nodesNotReady: cluster.nodesNotReady, namespaces: cluster.namespaces, alerts: cluster.alerts,
      versionIssues: cluster.versionIssues });
}

// The navigation's groups are open, so that every view is in sight; a click
// on a group's heading closes it, and it stays closed, remembered in this
// browser. The group holding the current view opens by itself.
const NAV_CLOSED_KEY = 'kartal.navClosed';
const navClosed = new Set((readStore('localStorage', NAV_CLOSED_KEY) || '').split(',').filter(Boolean));
let navShutAt = null; // the view whose own group the user closed

function groupOpen(section) {
  if (section.items.includes(state.view)) return navShutAt !== state.view;
  return !navClosed.has(section.group);
}

function toggleGroup(section) {
  if (groupOpen(section)) {
    navClosed.add(section.group);
    if (section.items.includes(state.view)) navShutAt = state.view;
  } else {
    navClosed.delete(section.group);
    if (section.items.includes(state.view)) navShutAt = null;
  }
  writeStore('localStorage', NAV_CLOSED_KEY, [...navClosed].join(',') || null);
  navSig = '';
  renderNav();
}

// Favorite views come first in the menu, in the order they were starred.
const NAV_FAV_KEY = 'kartal.navFav';
let navFavs = (() => {
  try {
    return strings(JSON.parse(readStore('localStorage', NAV_FAV_KEY) || '[]')).filter(id => VIEWS.includes(id));
  } catch {
    return [];
  }
})();

function toggleNavFav(id) {
  toggleIn(navFavs, id);
  writeStore('localStorage', NAV_FAV_KEY, navFavs.length ? JSON.stringify(navFavs) : null);
  navSig = '';
  renderNav();
}

// navText is what the menu's search looks in: a view's name in both
// languages, and its group's.
function navText(id) {
  const section = NAV.find(x => x.items.includes(id));
  const group = section && section.group;
  return [id, t(id), STRINGS.en[id], group && t(group), group && STRINGS.en[group]].filter(Boolean);
}

// navResults are the views the menu's search finds, in both halves.
function navResults(q, counts) {
  const words = wordsOf(q);
  const found = NAV.flatMap(x => x.items).filter(id => viewAllowed(id) && matches(words, navText(id)));
  if (!found.length) return h('div', { class: 'nav-empty' }, t('noMatch'));
  return found.map(id => navItem(id, counts, spaceOf(id) !== spaceOf(state.view)));
}

// The menu's order is the user's to change, in its edit mode: entries are
// dragged, or moved with the arrows, also into and out of the groups. The
// order is remembered in this browser; views added later go to their usual
// place.
// v2: the menu split in two halves; an order saved before does not fit.
// v3: the admin space; an order of v2 is taken, but for the admin pages,
// which go to their place there.
const NAV_LAYOUT_KEY = 'kartal.navLayout.v3';
const NAV_LAYOUT_V2 = 'kartal.navLayout.v2';
let navEntries = navLayout();
let navEditing = false;
let navDrag = null; // what is being dragged: { id } or { group }
let navMark = null; // the row that shows where it would land

function defaultNavLayout() {
  return NAV.flatMap(s => (s.group ? [{ group: s.group, items: s.items.slice() }] : s.items));
}

// navLayout is the menu as entries: a view's id, or a group with its views.
// A saved order is checked against the views and groups there are now.
function navLayout() {
  const read = key => {
    try { return JSON.parse(readStore('localStorage', key) || 'null'); } catch { return null; }
  };
  let saved = read(NAV_LAYOUT_KEY);
  const v2 = !Array.isArray(saved);
  if (v2) saved = read(NAV_LAYOUT_V2);
  if (!Array.isArray(saved)) return defaultNavLayout();
  const home = new Map(); // each view's group by default, '' for none
  NAV.forEach(s => s.items.forEach(id => home.set(id, s.group || '')));
  const placed = new Set();
  const take = id => {
    if (typeof id !== 'string' || !home.has(id) || placed.has(id) || (v2 && ADMIN_SET.has(id))) return false;
    placed.add(id);
    return true;
  };
  const out = [];
  for (const e of saved) {
    if (typeof e === 'string') {
      if (take(e)) out.push(e);
    } else if (e && NAV.some(s => s.group && s.group === e.group) && !out.some(x => x.group === e.group)) {
      out.push({ group: e.group, items: (Array.isArray(e.items) ? e.items : []).filter(take) });
    }
  }
  for (const s of NAV) if (s.group && !out.some(x => x.group === s.group)) out.push({ group: s.group, items: [] });
  for (const [id, group] of home) {
    if (placed.has(id)) continue;
    if (group) out.find(x => x.group === group).items.push(id);
    else out.push(id);
  }
  return out;
}

function saveNavLayout(entries) {
  navEntries = entries;
  const json = JSON.stringify(entries);
  writeStore('localStorage', NAV_LAYOUT_KEY, json === JSON.stringify(defaultNavLayout()) ? null : json);
  navSig = '';
  renderNav();
}

function setNavEditing(on) {
  navEditing = on;
  navDrag = null;
  navSig = '';
  renderNav();
}

// metricsAllowed tells whether the user may see the metrics: an admin of
// every cluster and namespace.
function metricsAllowed() {
  return !!state.me && state.me.everywhere === 'admin';
}

// viewAllowed tells whether the user may open a view: the audit log is for
// operators; nodes are the whole cluster's; users are for admins of all of
// it, on a server that keeps them, and so are the metrics.
function viewAllowed(id) {
  const me = state.me;
  if (id === 'robots') return !!me && !!me.registry && !!me.registryAdmin;
  if (id === 'modules') return !!me && !!me.modules;
  if (DATA_SET.has(id)) return !!me && !!(BUCKET_SET.has(id) ? me.buckets : me.databases) && !DATA_PAGES[id];
  if (ADMIN_SET.has(id)) return !!me && !!me.users && me.everywhere === 'admin';
  if (spaceOf(id) === 'registry') {
    // The registry's projects; its access log, jobs, replication and stores
    // for its admins (a project's people see its log in it).
    return !!me && !!me.registry && !REGISTRY_PAGES.has(id) && (!['reglogs', 'regjobs', 'regreplication', 'regsources', 'regstores'].includes(id) || !!me.registryAdmin);
  }
  if (me && me.role === 'none') return false;
  if (METRIC_VIEWS.has(id)) return metricsAllowed();
  if (LOGS_SET.has(id)) return !!me && !!me.logs;
  return (id !== 'audit' || roleAtLeast('operator')) && ((id !== 'nodes' && id !== 'placement') || roleIn('') > 0) &&
    ((id !== 'netcheck' && id !== 'security' && id !== 'appscan') || canIn('admin', ''));
}

// The menu shows the views of the half the current one is in.
function navShown(id) {
  return spaceOf(id) === spaceOf(state.view) && viewAllowed(id);
}

// navRows lays the entries out as the menu shows them, a group's views
// after its heading and before a mark at its end: a view moved past the
// heading joins the group, one moved past the end leaves it.
function navRows(entries) {
  return entries.flatMap(e => (typeof e === 'string' ? [{ id: e }]
    : [{ group: e.group, head: true }, ...e.items.map(id => ({ id })), { group: e.group, end: true }]));
}
function navEntriesOf(rows) {
  const out = [];
  let group = null;
  for (const r of rows) {
    if (r.head) out.push(group = { group: r.group, items: [] });
    else if (r.end) group = null;
    else if (group) group.items.push(r.id);
    else out.push(r.id);
  }
  return out;
}

// moveNav moves a view or a group one step up (-1) or down (+1), past
// what the menu shows: a view steps over one view, heading or group end; a
// group over one view or group. With dry, it only says whether it can.
function moveNav(target, dir, dry) {
  const list = target.id ? navRows(navEntries) : navEntries.slice();
  const i = list.findIndex(x => (target.id ? x.id === target.id : x.group === target.group));
  const hidden = x => (target.id ? x.id && !navShown(x.id) : typeof x === 'string' && !navShown(x));
  let j = i + dir;
  while (list[j] && hidden(list[j])) j += dir;
  if (i < 0 || !list[j]) return false;
  if (dry) return true;
  list.splice(j, 0, list.splice(i, 1)[0]);
  saveNavLayout(target.id ? navEntriesOf(list) : list);
  return true;
}

// dropNav puts what is dragged before or after the target: a view where
// the target is, inside a group or not (after a heading is the group's
// first place); a group before or after the target's own top-level entry.
// The footer stands for the end of the menu.
function dropNav(target, after) {
  const drag = navDrag;
  navDrag = null;
  if (!drag || (drag.id && drag.id === target.id) || (drag.group && drag.group === target.group)) return;
  if (drag.id) {
    const rows = navRows(navEntries);
    const row = rows.splice(rows.findIndex(r => r.id === drag.id), 1)[0];
    let at = target.footer ? rows.length : rows.findIndex(r => (target.id ? r.id === target.id : r.head && r.group === target.group));
    if (after && !target.footer) at++;
    rows.splice(at, 0, row);
    saveNavLayout(navEntriesOf(rows));
    return;
  }
  const entries = navEntries.slice();
  const g = entries.splice(entries.findIndex(e => e.group === drag.group), 1)[0];
  let at = target.footer ? entries.length
    : entries.findIndex(e => (typeof e === 'string' ? e === target.id : e.group === target.group || e.items.includes(target.id)));
  if (at < 0) return; // inside the group being dragged
  if (after && !target.footer) at++;
  entries.splice(at, 0, g);
  saveNavLayout(entries);
}

function markNavDrop(el, after) {
  if (navMark && navMark !== el) navMark.classList.remove('drop-before', 'drop-after');
  navMark = el;
  if (!el) return;
  el.classList.toggle('drop-before', !after);
  el.classList.toggle('drop-after', after);
}

// navDropTarget makes a row of the edit mode take drops.
function navDropTarget(el, target) {
  const after = e => target.footer || e.clientY > el.getBoundingClientRect().top + el.offsetHeight / 2;
  el.addEventListener('dragover', e => {
    if (!navDrag) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
    markNavDrop(el, after(e));
  });
  el.addEventListener('drop', e => {
    e.preventDefault();
    markNavDrop(null);
    dropNav(target, after(e));
  });
  return el;
}

function navEditRow(target, label) {
  const row = h('div', { class: target.group ? 'nav-edit-row group' : 'nav-edit-row', draggable: 'true' },
    h('span', { class: 'grip', 'aria-hidden': 'true' }, '⠿'),
    h('span', { class: 'nav-label' }, label),
    [[-1, '↑', 'moveUp'], [1, '↓', 'moveDown']].map(([dir, arrow, key]) =>
      h('button', { type: 'button', class: 'icon-btn small', title: t(key), 'aria-label': t(key) + ': ' + label,
        disabled: !moveNav(target, dir, true), onclick: () => moveNav(target, dir) }, arrow)));
  row.addEventListener('dragstart', e => {
    navDrag = target;
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', label);
    row.classList.add('dragging');
  });
  row.addEventListener('dragend', () => {
    navDrag = null;
    row.classList.remove('dragging');
    markNavDrop(null);
  });
  return navDropTarget(row, target);
}

function renderNavEditor() {
  fill(els.nav,
    h('div', { class: 'nav-edit-hint' }, t('navEditHint')),
    navEntries.map(e => (typeof e === 'string'
      ? (navShown(e) ? navEditRow({ id: e }, t(e)) : null)
      : [navEditRow({ group: e.group }, t(e.group)),
        h('div', { class: 'nav-sub' }, e.items.filter(navShown).map(id => navEditRow({ id }, t(id))))])),
    navDropTarget(h('div', { class: 'nav-edit-foot' },
      button(t('navReset'), () => saveNavLayout(defaultNavLayout()), 'small'),
      button(t('done'), () => setNavEditing(false), 'small primary')), { footer: true }));
}

// The navigation is redrawn only when something it shows changed.
let navSig = '';
function renderNav() {
  // Redrawing would drop what is being dragged; it waits for the drop.
  if (!els.nav || navDrag) return;
  const counts = navCounts();
  const q = (state.navQ || '').trim();
  const sig = JSON.stringify([state.cluster, state.view, state.ns, lang, counts, state.me, q, navFavs]);
  if (sig === navSig) return;
  navSig = sig;
  if (els.spaceLabel) els.spaceLabel.textContent = t(SPACE_TITLE[spaceOf(state.view)]);
  if (navEditing) {
    renderNavEditor();
    return;
  }
  if (q) {
    fill(els.nav, navResults(q, counts));
    return;
  }
  const favorites = navFavs.filter(navShown);
  fill(els.nav,
    favorites.length ? h('div', { class: 'nav-section' },
      h('div', { class: 'nav-heading' }, h('span', { class: 'nav-label' }, '★ ' + t('navFavorites'))),
      favorites.map(id => navItem(id, counts))) : null,
    favorites.length ? h('div', { class: 'nav-sep' }) : null,
    navEntries.map(entry => {
      if (typeof entry === 'string') return navShown(entry) ? navItem(entry, counts) : null;
      const items = entry.items.filter(navShown);
      if (!items.length) return null;
      const open = groupOpen(entry);
      // A closed group still shows, with a dot, that something inside needs
      // attention: red for problems, amber for warning events.
      const bad = items.some(id => id !== 'events' && navProblems(id, counts) > 0);
      const warn = !bad && items.includes('events') && navProblems('events', counts) > 0;
      return h('div', { class: 'nav-section' },
        h('button', { type: 'button', class: 'nav-heading', 'aria-expanded': String(open), onclick: () => toggleGroup(entry),
          title: t(open ? 'navCollapse' : 'navExpand') },
        h('span', { class: 'nav-label' }, t(entry.group)),
        !open && (bad || warn) ? h('span', { class: 'nav-dot ' + (bad ? 'bad' : 'warn') }) : null,
        h('span', { class: 'caret', 'aria-hidden': 'true' }, '▾')),
        open ? items.map(id => navItem(id, counts)) : null);
    }),
    h('button', { type: 'button', class: 'nav-edit', onclick: () => setNavEditing(true) }, '⇅ ' + t('navEdit')));
}

function navProblems(id, counts) {
  const problemKey = (NAV_COUNT[id] || [])[1];
  return [].concat(problemKey || []).reduce((n, k) => n + (counts[k] || 0), 0);
}

// navItem is one view in the menu: its icon and name, how many need
// attention (red, or amber for warning events) and how many there are, and
// a star, on hover, to keep it among the favorites. other marks a view of
// the other half, which the search finds.
function navItem(id, counts, other) {
  const totalKey = (NAV_COUNT[id] || [])[0];
  const total = totalKey ? counts[totalKey] : null;
  const problems = navProblems(id, counts);
  // The registry's pages under its projects belong to its Projects, a
  // database's to the databases, and a bucket's to the buckets.
  const active = id === state.view || (id === 'registry' && REGISTRY_PAGES.has(state.view)) || id === DATA_PAGES[state.view];
  const fav = navFavs.includes(id);
  return h('div', { class: 'nav-row' },
    h('a', {
      class: active ? 'nav-item active' : 'nav-item', href: routeHash({ view: id }), 'aria-current': active ? 'page' : null,
      // A view found by the search is opened: the menu comes back whole.
      onclick: () => {
        if (!state.navQ) return;
        state.navQ = '';
        if (els.navSearch) els.navSearch.value = '';
        navSig = '';
      },
    },
      navIcon(id),
      h('span', { class: 'nav-label', title: t(id) }, t(id)),
      other ? h('span', { class: 'nav-other' }, t(SPACE_NAME[spaceOf(id)])) : null,
      problems ? h('span', { class: 'nav-alert ' + (id === 'events' || id === 'updates' ? 'warn' : 'bad'), title: t('navNeedsAttention', problems) }, problems) : null,
      total != null ? h('span', { class: 'nav-count' }, total) : null),
    h('button', {
      type: 'button', class: fav ? 'nav-star on' : 'nav-star', title: t(fav ? 'navFavRemove' : 'navFavAdd'),
      'aria-label': t(fav ? 'navFavRemove' : 'navFavAdd') + ': ' + t(id), 'aria-pressed': String(fav),
      onclick: e => { e.preventDefault(); toggleNavFav(id); },
    }, fav ? '★' : '☆'));
}
// ---------------------------------------------------------------- menu icons

// NAV_ICONS draws each view's icon on a 24-unit grid, in lines: paths (a
// string) and circles ([x, y, r]) and rectangles ([x, y, w, h, r]). Some have
// the outlines of icons of Tabler Icons and Iconoir: licenses.txt says which.
const NAV_ICONS = {
  overview: [[3.5, 3.5, 7, 7, 1.5], [13.5, 3.5, 7, 7, 1.5], [3.5, 13.5, 7, 7, 1.5], [13.5, 13.5, 7, 7, 1.5]],
  pods: ['M12 3l8 4.5v9L12 21l-8-4.5v-9z', 'M4 7.5l8 4.5 8-4.5', 'M12 12v9'],
  deployments: ['M12 4l8 4-8 4-8-4z', 'M4 12l8 4 8-4', 'M4 16l8 4 8-4'],
  statefulsets: ['M5 6c0-1.7 3.1-3 7-3s7 1.3 7 3-3.1 3-7 3-7-1.3-7-3z', 'M5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6', 'M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3'],
  daemonsets: [[2.5, 8, 5, 8, 1], [9.5, 8, 5, 8, 1], [16.5, 8, 5, 8, 1]],
  jobs: [[12, 12, 9], 'M10 8.5v7l6-3.5z'],
  cronjobs: [[12, 12, 9], 'M12 7v5l3.5 2'],
  services: [[5.5, 12, 2.5], [18.5, 5.5, 2.5], [18.5, 18.5, 2.5], 'M7.8 10.9l8.4-4.3', 'M7.8 13.1l8.4 4.3'],
  ingresses: [[12, 12, 9], 'M3 12h18', 'M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9', 'M12 3c-2.5 2.7-3.8 5.7-3.8 9s1.3 6.3 3.8 9'],
  configmaps: ['M4 6h9', 'M17 6h3', 'M4 12h3', 'M11 12h9', 'M4 18h11', 'M19 18h1', [15, 6, 2], [9, 12, 2], [17, 18, 2]],
  secrets: [[8, 12, 4], 'M12 12h9', 'M18 12v3', 'M15 12v2'],
  certificates: ['M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z', 'M8.5 12l2.5 2.5 4.5-5'],
  volumeclaims: [[3, 13, 18, 7, 2], 'M3 13l3-8h12l3 8', 'M7 16.5h.01'],
  helm: [[12, 12, 7], [12, 12, 2], 'M12 3v4', 'M12 17v4', 'M3 12h4', 'M17 12h4', 'M5.6 5.6l2.9 2.9', 'M15.5 15.5l2.9 2.9', 'M5.6 18.4l2.9-2.9', 'M15.5 8.5l2.9-2.9'],
  releases: ['M3 12V4h8l10 10-8 8z', [7.5, 8, 1.3]],
  updates: [[12, 12, 9], 'M12 16.5V8', 'M8.5 11.5L12 8l3.5 3.5'],
  rollouts: ['M12 20V7', 'M6.5 12.5L12 7l5.5 5.5', 'M5 4h14'],
  sizing: ['M4 18a8 8 0 1 1 16 0', 'M12 18l4-6', [12, 18, 1.2]],
  probes: ['M3 12h4l2-5 4 10 2-5h6'],
  logsearch: [[10.5, 10.5, 6.5], 'M15.2 15.2L21 21', 'M7.5 10.5h6'],
  databases: ['M4 6c0-1.7 3.1-3 7-3s7 1.3 7 3-3.1 3-7 3-7-1.3-7-3z', 'M4 6v11c0 1.7 3.1 3 7 3', 'M18 6v4', 'M4 11.5c0 1.7 3.1 3 7 3', 'M14 17.5l2.5 2.5 4.5-5'],
  buckets: ['M4 7c0-1.4 3.6-2.5 8-2.5s8 1.1 8 2.5-3.6 2.5-8 2.5S4 8.4 4 7z', 'M4 7l2 11.5c.2 1.1 2.8 2 6 2s5.8-.9 6-2L20 7', 'M5 13c1.5.9 4 1.4 7 1.4s5.5-.5 7-1.4'],
  modules: [[3.5, 3.5, 7, 7, 1.5], [3.5, 13.5, 7, 7, 1.5], [13.5, 13.5, 7, 7, 1.5], 'M17 3.5v7', 'M13.5 7h7'],
  logpatterns: ['M4 6h16', 'M4 10h10', 'M4 14h16', 'M4 18h10', [19, 16, 2.5]],
  logpods: ['M12 3l8 4.5v9L12 21l-8-4.5v-9z', 'M8 10h8', 'M8 13h6'],
  logsources: [[3, 4, 18, 6, 1.5], [3, 14, 18, 6, 1.5], 'M7 7h.01', 'M7 17h.01', 'M12 10v4'],
  netmap: [[4.5, 12, 2.2], [12, 6, 2.2], [12, 18, 2.2], [19.5, 12, 2.2], 'M6.4 10.7l3.7-3.4', 'M6.4 13.3l3.7 3.4', 'M13.9 7.3l3.7 3.4', 'M13.9 16.7l3.7-3.4'],
  nodes: [[3, 4, 18, 7, 2], [3, 13, 18, 7, 2], 'M7 7.5h.01', 'M7 16.5h.01'],
  namespaces: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'],
  events: ['M13 3L5 13h6l-1 8 8-10h-6z'],
  placement: ['M12 21s-7-6.2-7-11a7 7 0 1 1 14 0c0 4.8-7 11-7 11z', [12, 10, 2.5]],
  netcheck: ['M4 8h14', 'M14 4l4 4-4 4', 'M20 16H6', 'M10 12l-4 4 4 4'],
  security: ['M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z', [12, 10.5, 2], 'M12 12.5V16'],
  appscan: [[3, 4, 18, 16, 2], 'M3 8.5h18', [11, 13.5, 2.5], 'M12.8 15.3l2.7 2.7'],
  changes: ['M3.5 12a8.5 8.5 0 1 0 2.5-6', 'M3 4v5h5', 'M12 8v4l3 2'],
  audit: [[5.5, 4, 13, 17, 2], 'M9 4V3h6v1', 'M9 10h6', 'M9 14h6', 'M9 18h3'],
  users: [[12, 8, 4], 'M4 21c0-4 3.6-7 8-7s8 3 8 7'],
  groups: [[9, 8, 3.5], 'M2.5 20c0-3.6 2.9-6 6.5-6s6.5 2.4 6.5 6', [17, 9, 2.5], 'M17 14c2.7 0 4.5 1.8 4.5 4.5'],
  access: [[8, 12, 4], 'M12 12h9', 'M18 12v3', 'M21 12v2'],
  sessions: [[3, 5, 18, 12, 2], 'M8 21h8', 'M12 17v4'],
  adminlog: [[5.5, 4, 13, 17, 2], 'M9 4V3h6v1', 'M9 10h6', 'M9 14h6', 'M9 18h3'],
  resources: ['M9 6h12', 'M9 12h12', 'M9 18h12', 'M4 6h.01', 'M4 12h.01', 'M4 18h.01'],
  dashboards: [[3, 3, 18, 18, 2], 'M3 9h18', 'M10 9v12'],
  explore: [[12, 12, 9], 'M15.5 8.5l-2 5-5 2 2-5z'],
  appmetrics: ['M3 20h18', 'M5 16l4-5 4 3 6-8'],
  alerts: ['M6 16v-5a6 6 0 1 1 12 0v5l2 2H4z', 'M10 20a2 2 0 0 0 4 0'],
  uptime: ['M3 12h4l2.5-6 4 12 2.5-6H21'],
  registry: ['M12 3l8 4v10l-8 4-8-4V7z', 'M4 7l8 4 8-4', 'M12 11v10', 'M8 5l8 4'],
  robots: [[5, 8, 14, 11, 3], 'M12 4v4', [12, 3.5, 1], [9.5, 13, 1], [14.5, 13, 1], 'M10 16.5h4'],
  regjobs: [[12, 12, 9], 'M12 7v5l3.5 2'],
  regsources: ['M4 12h11', 'M11 8l4 4-4 4', [3, 4, 18, 16, 2]],
  regreplication: ['M4 8h12l-3-3', 'M20 16H8l3 3', [18, 8, 2], [6, 16, 2]],
  regrunning: ['M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z', 'M12 8v5', [12, 16, 1]],
  reglogs: [[4, 3, 16, 18, 2], 'M8 8h8', 'M8 12h8', 'M8 16h5'],
  regstores: [[4, 4, 16, 6, 2], [4, 14, 16, 6, 2], [8, 7, 1], [8, 17, 1]],
};

function navIcon(id) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  const attrs = { viewBox: '0 0 24 24', width: '16', height: '16', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8',
    'stroke-linecap': 'round', 'stroke-linejoin': 'round', class: 'nav-icon', 'aria-hidden': 'true' };
  for (const [k, v] of Object.entries(attrs)) svg.setAttribute(k, v);
  for (const part of NAV_ICONS[id] || [[12, 12, 3]]) {
    let el;
    if (typeof part === 'string') {
      el = document.createElementNS(ns, 'path');
      el.setAttribute('d', part);
    } else if (part.length === 3) {
      el = document.createElementNS(ns, 'circle');
      ['cx', 'cy', 'r'].forEach((k, i) => el.setAttribute(k, part[i]));
    } else {
      el = document.createElementNS(ns, 'rect');
      ['x', 'y', 'width', 'height', 'rx'].forEach((k, i) => el.setAttribute(k, part[i]));
    }
    svg.append(el);
  }
  return svg;
}


// namespaceRow is one namespace with its Pods and Events shortcuts.
function namespaceRow(n, pinned) {
  return h('div', { class: pickedNamespaces().includes(n.name) ? 'row active' : 'row' },
    starButton(pinned, () => toggleFav('ns', n.name)),
    h('button', { type: 'button', class: 'name', title: t('scopeTo', n.name), onclick: () => selectNamespace(n.name) }, n.name),
    n.podsUnhealthy ? h('span', { class: 'badge bad', title: t('unhealthyPods', n.podsUnhealthy) }, n.podsUnhealthy) : null,
    h('span', { class: 'shortcuts' },
      h('a', { class: 'shortcut', href: routeHash({ view: 'pods', ns: n.name }), title: t('podsIn', n.name) }, t('pods')),
      h('a', { class: n.warnings ? 'shortcut warn' : 'shortcut', href: routeHash({ view: 'events', ns: n.name }), title: t('eventsIn', n.name) },
        t('events'), n.warnings ? ' ' + n.warnings : '')));
}

function splitKey(key) {
  const [kind, ns, ...name] = key.split('/');
  return { kind, ns, name: name.join('/') };
}

function objectRow(key) {
  const { kind, ns, name } = splitKey(key);
  const gvr = KIND_API[kind];
  return h('div', { class: 'row' },
    starButton(true, () => toggleFav('obj', key)),
    opens(kind)
      ? h('button', { type: 'button', class: 'name', title: kind + ' ' + (ns ? ns + '/' : '') + name, onclick: () => openDetail({ gvr, ns, name }) },
        name, h('span', { class: 'muted' }, ' · ' + kind + (ns ? ' · ' + ns : '')))
      : h('span', { class: 'name' }, name),
    WORKLOAD_KINDS.has(kind) || kind === 'Pod' ? h('span', { class: 'shortcuts' },
      kind === 'Pod'
        ? h('button', { type: 'button', class: 'shortcut', title: t('logsOf', name), onclick: () => openDetail({ gvr, ns, name }, 'logs') }, t('logs'))
        : h('a', { class: 'shortcut', href: routeHash({ view: 'pods', ns, q: name }), title: t('podsIn', name) }, t('pods'))) : null);
}

// ---------------------------------------------------------------- main area

function renderHead() {
  if (!els.head) return;
  const v = state.view;
  const table = TABLES[v];
  els.filter = v === 'overview' || v === 'regartifact' || v === 'modules' || (v === 'dashboards' && state.rest[0]) ||
    (v === 'database' && !['sessions', 'statements', 'tables'].includes(state.rest[2])) ||
    (v === 'bucket' && ['usage', 'rules'].includes(state.rest[2])) ? null : h('input', {
    type: 'text', class: 'filter', value: state.q, placeholder: t('filterRows'), 'aria-label': t('filterRows'),
    oninput: e => {
      state.q = e.target.value;
      state.limit = ROW_LIMIT;
      replaceRoute();
      renderContent();
    },
  });
  els.updated = h('span', { class: 'muted' });
  // The users are the server's, of no cluster or namespace.
  const scope = clusterless(v) ? null : CLUSTER_SCOPED.has(v)
    ? h('span', { class: 'muted' }, t(SERVER_VIEWS.has(v) ? 'fromServer' : ALL_CLUSTERS.has(v) ? 'allClusters' : 'clusterWide'))
    : state.ns
      ? h('span', { class: 'chip active' }, t('namespace') + ': ' + state.ns,
        h('button', { type: 'button', class: 'star', title: t('allNamespaces'), onclick: () => selectNamespace('') }, '✕'))
      : h('span', { class: 'muted' }, t('allNamespaces'));
  fill(els.head,
    h('div', { class: 'toolbar' },
      h('h1', null, t(v)), scope,
      (table && table.problem) || v === 'releases' || v === 'rollouts' ? h('button', {
        type: 'button', class: state.problems ? 'chip active' : 'chip',
        onclick: () => {
          state.problems = !state.problems;
          replaceRoute();
          renderHead();
          renderContent();
        },
      }, v === 'releases' ? '≠ ' + t('onlyDifferences') : '⚠ ' + t('problemsOnly')) : null,
      els.filter, els.updated,
      h('button', { type: 'button', class: 'icon-btn', title: t('refresh'), onclick: () => refresh() }, '↻')));
  updateStamp();
}

function updateStamp() {
  if (!els.updated) return;
  const c = clusterless(state.view) ? null : currentCluster();
  const at = c ? when(c.collectedAt) : NaN;
  els.updated.textContent = Number.isFinite(at) ? t('dataFrom', new Date(at).toLocaleTimeString()) : '';
  els.updated.title = c ? [c.kubeVersion && 'Kubernetes ' + c.kubeVersion, c.agentVersion && 'agent ' + c.agentVersion].filter(Boolean).join(' · ') : '';
}

function renderBanner() {
  if (!els.banner) return;
  const c = clusterless(state.view) ? null : currentCluster();
  fill(els.banner, c && c.status === 'offline' ? h('div', { class: 'banner' }, '⚠ ', t('offlineBanner', ago(c.lastSeen))) : null);
}

let drawnAt = 0;

// regUI is what the image registry's pages (registry.js) draw with.
// The network map's helpers (netmap.js).
const nmUI = {
  h, t, matches, nameLink, nsLink, redraw: () => renderContent(), namespace: () => state.ns,
  words: () => wordsOf(state.q),
};

// The stored logs' helpers (logs.js).
const logsUI = {
  h, t, api, routeHash, toast, download, copyText, ago, bytes, redraw: () => renderContent(), refresh: () => refresh(),
  view: () => state.view, data: () => state.data, selecting: () => selectionInside(els.content),
};

const regUI = {
  h, t, button, pill, panel, emptyState, mono, bytes, age, ago, duration, copyText, modal, ask, toast, dialogField, formNote, api, download,
  grantChips, matches, routeHash, go, resizableTh, refresh: () => refresh(), me: () => state.me,
  words: () => wordsOf(state.q),
  // until is how long until a time, or since it passed.
  until: v => {
    const at = when(v);
    const left = at - Date.now();
    return h('span', { title: new Date(at).toLocaleString() }, left > 0 ? t('expiresIn', span(left)) : t('expiredAgo', span(-left)));
  },
};

// The databases' and the buckets' helpers (databases.js, buckets.js).
const dbUI = {
  h, t, button, pill, panel, emptyState, mono, bytes, cpu, volumeUse, age, ago, span, duration, modal, ask, toast, dialogField, formNote, api, matches, routeHash,
  refresh: () => refresh(), redraw: () => renderContent(), view: () => state.view, me: () => state.me, selecting: () => selectionInside(els.content), copyText,
  words: () => wordsOf(state.q),
};

// renderSideFacets puts the logs' counts by label in the sidebar, drawn with
// the page they narrow.
function renderSideFacets() {
  if (!els.sideFacets) return;
  // A filter's search being typed in is typed in still once drawn again
  // (the live lines redraw every two seconds); its text is kept by logs.js.
  const a = document.activeElement;
  const typing = a && a.classList.contains('lg-ffind') && els.sideFacets.contains(a)
    ? { group: a.dataset.group, start: a.selectionStart, end: a.selectionEnd } : null;
  fill(els.sideFacets, spaceOf(state.view) === 'logs' && state.data ? logFacets(state.view, state.data, logsUI) : null);
  if (typing) {
    const again = [...els.sideFacets.querySelectorAll('.lg-ffind')].find(i => i.dataset.group === typing.group);
    if (again) {
      again.focus();
      try { again.setSelectionRange(typing.start, typing.end); } catch { /* a search field without a caret */ }
    }
  }
}

// typingIn remembers the field being typed in within a part of the page that
// is about to be drawn again, and gives what puts the user back in it, at
// the same letter: the very same field if it is kept, or the new one with
// its data-keep.
function typingIn(box) {
  const el = document.activeElement;
  if (!isTyping(el) || !box.contains(el)) return () => {};
  const { selectionStart: start, selectionEnd: end, scrollTop: top } = el;
  return () => {
    const again = box.contains(el) ? el : el.dataset.keep && [...box.querySelectorAll('[data-keep]')].find(x => x.dataset.keep === el.dataset.keep);
    if (!again || document.activeElement === again) return;
    again.focus({ preventScroll: true });
    // A number or a list has no caret.
    if (typeof start === 'number') again.setSelectionRange(start, end);
    again.scrollTop = top;
  };
}

function renderContent() {
  if (!els.content) return;
  const typeOn = typingIn(els.content);
  renderSideFacets();
  state.dirty = false;
  drawnAt = Date.now();
  if (!state.data) {
    fill(els.content, state.error ? errorPanel(state.error) : h('div', { class: 'empty-note' }, t('loading')));
    return;
  }
  let body;
  switch (state.view) {
    case 'overview': body = renderOverview(state.data); break;
    case 'resources': body = renderResources(state.data); break;
    case 'alerts': body = renderAlerts(state.data.alerts); break;
    case 'audit': body = renderAudit(state.data.items); break;
    case 'changes': body = renderChanges(state.data.items); break;
    case 'releases': body = renderReleases(state.data.items); break;
    case 'updates': body = renderUpdates(state.data.versions); break;
    case 'uptime': body = renderUptime(state.data.checks); break;
    case 'users': case 'groups': case 'access': case 'sessions': case 'adminlog': body = renderUsers(state.data); break;
    case 'placement': body = renderPlacement(state.data); break;
    case 'netcheck': body = renderNetCheck(state.data); break;
    case 'security': body = renderSecurity(state.data); break;
    case 'appscan': body = renderAppScan(state.data); break;
    case 'sizing': body = renderSizing(state.data); break;
    case 'probes': body = renderProbes(state.data); break;
    case 'netmap': body = renderNetMap(state.data.map, nmUI); break;
    case 'logsearch': case 'logpatterns': case 'logpods': case 'logsources': body = renderLogs(state.view, state.data, logsUI); break;
    case 'databases': case 'database': body = renderDatabases(state.view, state.data, dbUI); break;
    case 'buckets': case 'bucket': body = renderBuckets(state.view, state.data, dbUI); break;
    case 'modules': body = renderModules(state.data); break;
    case 'rollouts': body = renderRollouts(state.data.items); break;
    case 'appmetrics': body = renderAppMetrics(state.data.watches, state.data.store); break;
    case 'explore': body = renderExplore(); break;
    case 'dashboards': body = renderDashboards(state.data); break;
    case 'registry': case 'regproject': case 'regrepo': case 'regartifact': case 'regrunning': case 'reglogs': case 'regstores': case 'regjobs': case 'regreplication': case 'regsources': case 'robots':
      body = renderRegistry(state.view, state.data, regUI);
      break;
    case 'certificates':
      body = [renderTable(state.view, state.data.items || []), h('div', { class: 'more-note' }, t('certificatesHint', levels().certificateWarningDays)),
        state.data.hosts ? hostsPanel(state.data.hosts) : null];
      break;
    default: body = renderTable(state.view, state.data.items || []);
  }
  fill(els.content, state.error ? errorPanel(state.error) : null, body);
  typeOn();
}

function errorPanel(e) {
  if (e.status === -1) return emptyState(e.message);
  if (e.status === 503) {
    return panel(t('waitingAgent'), h('div', { class: 'issue' },
      h('div', { class: 'what' }, h('div', null, t('waitingHelp')), e.message ? h('div', { class: 'detail mono' }, e.message) : null)));
  }
  return panel('⚠ ' + t('failed'), h('div', { class: 'issue' }, h('div', { class: 'what mono' }, e.message)), 'errors');
}

// ---------------------------------------------------------------- tables

function nsLink(ns) {
  if (!ns) return '—';
  return h('a', { class: 'ns-link', href: routeHash({ ns, q: state.q, problems: state.problems, rest: state.rest }), title: t('scopeTo', ns) }, ns);
}
// Kinds of no namespace: their objects are for those with a role in the whole
// cluster, whatever the object that names one is in.
const CLUSTER_KINDS = new Set(['Node', 'Namespace']);
// opens tells whether an object of a kind has details that this user may see.
function opens(kind) {
  return !!KIND_API[kind] && (!CLUSTER_KINDS.has(kind) || canIn('viewer', ''));
}
// openLink opens an object's details; where they cannot be, it is the label.
function openLink(kind, ns, name, label, title) {
  if (!opens(kind) || !name) return label;
  const ref = { gvr: KIND_API[kind], ns: CLUSTER_KINDS.has(kind) ? '' : ns || '', name };
  return h('button', { type: 'button', class: 'link-button', title: title || null, onclick: () => openDetail(ref) }, label);
}
// nameLink is an object's name, which opens its details.
function nameLink(kind, ns, name, extra) {
  return openLink(kind, ns, name, h('strong', null, name), extra);
}
// objectLink turns an event's "Kind/name" into a link to that object.
function objectLink(ns, object) {
  object = object || '';
  const i = object.indexOf('/');
  return i < 0 ? object || '—' : openLink(object.slice(0, i), ns, object.slice(i + 1), object);
}
// siteURL is the address of a host the cluster serves; it throws for a
// host that cannot be one.
function siteURL(host, path, tls) {
  return new URL((tls ? 'https://' : 'http://') + host + (path && path.startsWith('/') ? path : '/'));
}
function hostLink(host, path, tls) {
  const label = (host || '*') + (path || '');
  if (!host || host.includes('*')) return h('span', { class: 'mono' }, label);
  let url;
  try {
    url = siteURL(host, path, tls);
  } catch {
    return h('span', { class: 'mono' }, label);
  }
  return h('a', { class: 'mono ns-link', href: url.href, target: '_blank', rel: 'noopener noreferrer' }, label);
}
function portText(p) {
  let s = p.port + (p.nodePort ? ':' + p.nodePort : '') + '/' + p.protocol;
  if (p.targetPort && p.targetPort !== String(p.port)) s += '→' + p.targetPort;
  return s;
}
const ACCESS = { ReadWriteOnce: 'RWO', ReadOnlyMany: 'ROX', ReadWriteMany: 'RWX', ReadWriteOncePod: 'RWOP' };

function nodeStatus(n) {
  const parts = [n.ready ? 'Ready' : 'NotReady'];
  if (n.unschedulable) parts.push('SchedulingDisabled');
  parts.push(...(n.pressure || []));
  return pill(parts.join(', '), !n.ready ? 'bad' : parts.length > 1 ? 'warn' : 'ok');
}
// capacityCell shows usage and requests against what a node can hand out.
function capacityCell(usage, requests, allocatable, fmt) {
  return h('div', { class: 'bar-cell' },
    h('div', { class: 'bar-line' }, h('span', { class: 'muted' }, t('used')), ' ', usage != null ? fmt(usage) : '—', ' / ', fmt(allocatable)),
    bar(usage, allocatable),
    h('div', { class: 'bar-line' }, h('span', { class: 'muted' }, t('requested')), ' ', fmt(requests || 0), requests ? ' (' + pct(requests, allocatable) + '%)' : ''),
    bar(requests || 0, allocatable, 'requested'));
}
// jobStatus reads the Job's own condition; failed pods alone only mean it is
// retrying. Without a condition (an older agent), the counts decide.
function jobStatus(j) {
  if (j.condition === 'Failed') return pill('Failed', 'bad');
  if (j.condition === 'Complete' || (j.succeeded >= (j.completions || 1) && !j.active)) return pill('Complete', 'ok');
  if (j.suspended) return pill(t('f.suspend'), 'warn');
  if (j.failed > 0) return pill('Retrying', 'warn');
  if (j.active > 0) return pill('Running', 'ok');
  return pill('Pending', 'warn');
}
// moreRows is the note under a list of which only the first rows are drawn:
// a browser halts over thousands of them.
function moreRows(shown, rows) {
  return rows.length > shown.length ? h('div', { class: 'more-note' }, t('showing', shown.length, rows.length), ' ',
    button(t('showMore'), () => { state.limit += 1000; renderContent(); })) : null;
}
function countCell(total, bad) {
  return bad ? [String(total || 0), ' ', h('span', { class: 'badge bad' }, bad)] : String(total || 0);
}
function detailButton(kind, ns, name) {
  const gvr = KIND_API[kind];
  return opens(kind) ? button(t('details'), () => openDetail({ gvr, ns, name })) : null;
}

// levels are where the server's alerts begin, for volumes, node disks and
// certificates.
function levels() {
  return Object.assign({ volumeWarning: 85, volumeCritical: 95, nodeDiskWarning: 80, nodeDiskCritical: 90,
    certificateWarningDays: 14, certificateCriticalDays: 3 }, state.me && state.me.levels);
}

// fillOf is how full a volume or a disk is, in percent, by space or by
// inodes, whichever is fuller; null when the agent does not say.
function fillOf(v) {
  if (!v) return null;
  const parts = [];
  if (v.capacityBytes) parts.push((100 * v.usedBytes) / v.capacityBytes);
  if (v.inodes) parts.push((100 * v.inodesUsed) / v.inodes);
  return parts.length ? Math.max(...parts) : null;
}

// fillCell shows how full a file system is, colored by where its alerts
// begin; null when the agent does not say.
function fillCell(d, warn, crit, label) {
  const p = fillOf(d);
  if (p == null) return null;
  const inodes = d.inodes ? Math.round((100 * d.inodesUsed) / d.inodes) : null;
  const level = p >= crit ? 'bad' : p >= warn ? 'warn' : '';
  return h('div', { class: 'bar-cell', title: inodes != null ? t('inodesUsed', inodes) : null },
    label ? h('span', { class: 'muted' }, label + ' ') : null,
    h('span', { class: level ? 'status-' + level : null }, Math.round(p) + '%'),
    d.capacityBytes ? h('span', { class: 'muted' }, ' · ' + bytes(d.usedBytes) + ' / ' + bytes(d.capacityBytes)) : null,
    h('div', { class: 'bar' + (level === 'bad' ? ' full' : level ? ' hot' : '') }, h('span', { style: { width: Math.min(100, p) + '%' } })));
}

function volumeUse(v) {
  const lv = levels();
  return fillCell(v, lv.volumeWarning, lv.volumeCritical) || h('span', { class: 'muted', title: t('volumeUseHint') }, '—');
}

// nodeDisk shows a node's root file system and, when they have one of
// their own, its images'.
function nodeDisk(n) {
  const lv = levels();
  const root = fillCell(n.disk, lv.nodeDiskWarning, lv.nodeDiskCritical, n.imageDisk ? t('diskRoot') : null);
  const images = fillCell(n.imageDisk, lv.nodeDiskWarning, lv.nodeDiskCritical, t('diskImages'));
  return root || images ? [root, images] : h('span', { class: 'muted', title: t('diskHint') }, '—');
}
// nodeDiskFill is the fuller of a node's disks, in percent; null when not
// known.
function nodeDiskFill(n) {
  const fills = [fillOf(n.disk), fillOf(n.imageDisk)].filter(p => p != null);
  return fills.length ? Math.max(...fills) : null;
}
// nodeTroubled: not ready, short of resources, or its disk filling up.
function nodeTroubled(n) {
  const fill = nodeDiskFill(n);
  return !n.ready || (n.pressure || []).length > 0 || (fill != null && fill >= levels().nodeDiskWarning);
}
// podDisk is a pod's ephemeral storage use, against its request and limit.
function podDisk(p) {
  const cell = usageWithRequest(p.diskBytes, p.requests && p.requests.diskBytes, p.limits && p.limits.diskBytes, bytes);
  if (p.diskBytes == null) cell.title = t('diskHint');
  return cell;
}

// certLevel is ok, warn or bad, by how soon a certificate expires.
function certLevel(c) {
  const at = when(c.notAfter);
  if (c.error || !Number.isFinite(at)) return 'bad';
  const days = (at - Date.now()) / 86400000;
  const lv = levels();
  return days <= lv.certificateCriticalDays ? 'bad' : days <= lv.certificateWarningDays ? 'warn' : 'ok';
}

function expiresCell(notAfter) {
  const at = when(notAfter);
  if (!Number.isFinite(at)) return '—';
  const left = at - Date.now();
  return h('span', { class: 'status-' + certLevel({ notAfter }), title: new Date(at).toLocaleString() },
    left > 0 ? t('expiresIn', span(left)) : t('expiredAgo', span(-left)));
}

function refTable(kind) {
  return {
    key: x => kind + '/' + x.namespace + '/' + x.name,
    text: x => [x.namespace, x.name],
    columns: [
      ['name', x => nameLink(kind, x.namespace, x.name), x => x.name],
      ['namespace', x => nsLink(x.namespace), x => x.namespace],
      ['age', x => age(x.createdAt), x => ageOf(x.createdAt)],
    ],
    actions: x => [detailButton(kind, x.namespace, x.name)],
  };
}

function workloadActions(w) {
  return [
    linkButton(t('pods'), routeHash({ view: 'pods', ns: w.namespace, q: w.name })),
    detailButton(w.kind, w.namespace, w.name),
    w.kind === 'DaemonSet' ? null : actionButton(t('scale'), () => scaleWorkload(w), { where: w.namespace }),
    actionButton(t('restart'), () => restartWorkload(w), { cls: 'danger', where: w.namespace }),
  ];
}

// TABLES describes every list view: columns as [header, cell, sort value],
// the text the filter searches, the favorite key, what counts as a problem
// and the row actions.
const TABLES = {
  workloads: {
    key: w => w.kind + '/' + w.namespace + '/' + w.name,
    problem: w => w.ready < w.desired,
    text: w => [w.kind, w.namespace, w.name, ...(w.images || [])],
    columns: [
      ['name', w => nameLink(w.kind, w.namespace, w.name), w => w.name],
      ['kind', w => w.kind, w => w.kind],
      ['namespace', w => nsLink(w.namespace), w => w.namespace],
      ['ready', w => pill(w.ready + '/' + w.desired, w.ready < w.desired ? 'bad' : 'ok'), w => (w.desired ? w.ready / w.desired : 1)],
      ['updated', w => w.updated, w => w.updated],
      ['cpu', w => (w.usage ? cpu(w.usage.cpuMilli) : '—'), w => (w.usage ? w.usage.cpuMilli : null)],
      ['memory', w => (w.usage ? bytes(w.usage.memoryBytes) : '—'), w => (w.usage ? w.usage.memoryBytes : null)],
      ['images', w => imageNames(w.images)],
      ['age', w => age(w.createdAt), w => ageOf(w.createdAt)],
    ],
    actions: workloadActions,
  },
  pods: {
    key: p => 'Pod/' + p.namespace + '/' + p.name,
    problem: p => !podHealthy(p) && !podReplaced(p),
    text: p => [p.namespace, p.name, p.phase, p.reason, p.node, p.ip, p.owner],
    columns: [
      ['name', p => nameLink('Pod', p.namespace, p.name, p.owner), p => p.name],
      ['namespace', p => nsLink(p.namespace), p => p.namespace],
      ['status', podStatus, p => podState(p)],
      ['ready', p => p.ready + '/' + p.total, p => (p.total ? p.ready / p.total : 1)],
      ['restarts', p => (p.restarts ? pill(p.restarts, 'warn') : '0'), p => p.restarts],
      ['cpu', p => usageWithRequest(p.usage && p.usage.cpuMilli, p.requests && p.requests.cpuMilli, p.limits && p.limits.cpuMilli, cpu),
        p => (p.usage ? p.usage.cpuMilli : null)],
      ['memory', p => usageWithRequest(p.usage && p.usage.memoryBytes, p.requests && p.requests.memoryBytes, p.limits && p.limits.memoryBytes, bytes),
        p => (p.usage ? p.usage.memoryBytes : null)],
      ['disk', podDisk, p => p.diskBytes],
      ['node', p => nodeLink(p.node), p => p.node],
      ['age', p => age(p.startedAt), p => ageOf(p.startedAt)],
    ],
    actions: p => [
      button(t('logs'), () => openDetail({ gvr: KIND_API.Pod, ns: p.namespace, name: p.name }, 'logs')),
      // The name opens the details too: with a Restart, the row has no room for both.
      restartOfPod(p) || detailButton('Pod', p.namespace, p.name),
      actionButton(t('deletePod'), () => deletePod(p), { cls: 'danger', where: p.namespace }),
    ],
  },
  services: {
    key: s => 'Service/' + s.namespace + '/' + s.name,
    text: s => [s.namespace, s.name, s.type, s.clusterIP],
    columns: [
      ['name', s => nameLink('Service', s.namespace, s.name), s => s.name],
      ['namespace', s => nsLink(s.namespace), s => s.namespace],
      ['type', s => s.type, s => s.type],
      ['clusterIP', s => mono(s.clusterIP || '—')],
      ['ports', s => mono((s.ports || []).map(portText).join(', '))],
      ['age', s => age(s.createdAt), s => ageOf(s.createdAt)],
    ],
    actions: s => [detailButton('Service', s.namespace, s.name)],
  },
  ingresses: {
    key: i => (i.kind || 'Ingress') + '/' + i.namespace + '/' + i.name,
    text: i => [i.namespace, i.name, i.class, i.kind, ...(i.entryPoints || []), ...(i.rules || []).map(r => (r.plain || r.host + r.path) + ' ' + r.backend)],
    columns: [
      ['name', i => nameLink(i.kind || 'Ingress', i.namespace, i.name), i => i.name],
      ['namespace', i => nsLink(i.namespace), i => i.namespace],
      ['class', i => [i.class || '—', i.kind ? h('div', { class: 'muted small-text' }, i.kind + (i.entryPoints && i.entryPoints.length ? ' · ' + i.entryPoints.join(', ') : '')) : null],
        i => i.class],
      ['rules', i => (i.rules || []).map(r => h('div', null, r.plain ? mono(r.plain) : r.default ? h('span', { class: 'mono', title: t('nm.defaultBackendHelp') }, t('nm.defaultBackend'))
        : hostLink(r.host, r.path, i.tls), h('span', { class: 'muted' }, ' → ' + r.backend)))],
      ['tls', i => (i.tls ? '✓' : '—')],
      ['age', i => age(i.createdAt), i => ageOf(i.createdAt)],
    ],
    actions: i => [detailButton(i.kind || 'Ingress', i.namespace, i.name)],
  },
  configmaps: refTable('ConfigMap'),
  secrets: refTable('Secret'),
  certificates: {
    key: c => 'Secret/' + c.namespace + '/' + c.secret,
    problem: c => certLevel(c) !== 'ok',
    text: c => [c.namespace, c.secret, c.subject, c.issuer, c.error].concat(c.dnsNames || []),
    columns: [
      ['name', c => nameLink('Secret', c.namespace, c.secret), c => c.secret],
      ['namespace', c => nsLink(c.namespace), c => c.namespace],
      ['subject', c => (c.error ? h('span', { class: 'status-bad' }, c.error)
        : h('span', { title: (c.dnsNames || []).join('\n') || null }, c.subject || '—',
          (c.dnsNames || []).length > 1 ? h('span', { class: 'muted' }, ' +' + (c.dnsNames.length - 1)) : null)), c => c.subject],
      ['issuer', c => c.issuer || '—', c => c.issuer],
      ['expires', c => (c.error ? '—' : expiresCell(c.notAfter)), c => when(c.notAfter)],
    ],
    actions: c => [detailButton('Secret', c.namespace, c.secret)],
  },
  volumeclaims: {
    key: v => 'PersistentVolumeClaim/' + v.namespace + '/' + v.name,
    problem: v => v.phase !== 'Bound' || fillOf(v) >= levels().volumeWarning,
    text: v => [v.namespace, v.name, v.phase, v.storageClass, v.volumeName],
    columns: [
      ['name', v => nameLink('PersistentVolumeClaim', v.namespace, v.name), v => v.name],
      ['namespace', v => nsLink(v.namespace), v => v.namespace],
      ['status', v => pill(v.phase || '—', v.phase === 'Bound' ? 'ok' : v.phase === 'Lost' ? 'bad' : 'warn'), v => v.phase],
      ['used', volumeUse, v => fillOf(v)],
      ['capacity', v => v.capacity || '—', v => quantity(v.capacity)],
      ['storageClass', v => v.storageClass || '—', v => v.storageClass],
      ['access', v => (v.accessModes || []).map(m => ACCESS[m] || m).join(', ')],
      ['volume', v => mono(v.volumeName || '—')],
      ['age', v => age(v.createdAt), v => ageOf(v.createdAt)],
    ],
    actions: v => [detailButton('PersistentVolumeClaim', v.namespace, v.name)],
  },
  jobs: {
    key: j => 'Job/' + j.namespace + '/' + j.name,
    problem: j => j.condition === 'Failed',
    text: j => [j.namespace, j.name, j.owner],
    columns: [
      ['name', j => nameLink('Job', j.namespace, j.name, j.owner), j => j.name],
      ['namespace', j => nsLink(j.namespace), j => j.namespace],
      ['status', j => jobStatus(j)],
      ['completions', j => j.succeeded + '/' + (j.completions || 1), j => j.succeeded],
      ['failed', j => j.failed || 0, j => j.failed],
      ['started', j => age(j.startedAt), j => ageOf(j.startedAt)],
      ['duration', j => duration(j.startedAt, j.completedAt)],
    ],
    actions: j => [
      linkButton(t('pods'), routeHash({ view: 'pods', ns: j.namespace, q: j.name })),
      detailButton('Job', j.namespace, j.name),
    ],
  },
  cronjobs: {
    key: c => 'CronJob/' + c.namespace + '/' + c.name,
    text: c => [c.namespace, c.name, c.schedule],
    columns: [
      ['name', c => nameLink('CronJob', c.namespace, c.name), c => c.name],
      ['namespace', c => nsLink(c.namespace), c => c.namespace],
      ['schedule', c => mono(c.schedule)],
      ['suspended', c => (c.suspended ? pill(t('yes'), 'warn') : t('no')), c => c.suspended],
      ['active', c => c.active, c => c.active],
      ['lastSchedule', c => age(c.lastSchedule), c => ageOf(c.lastSchedule)],
      ['lastSuccess', c => age(c.lastSuccess), c => ageOf(c.lastSuccess)],
    ],
    actions: c => [
      actionButton(t('runNow'), () => triggerCronJob(c), { where: c.namespace }),
      actionButton(c.suspended ? t('resume') : t('suspend'), () => suspendCronJob(c, !c.suspended), { where: c.namespace }),
      linkButton(t('jobs'), routeHash({ view: 'jobs', ns: c.namespace, q: c.name })),
      detailButton('CronJob', c.namespace, c.name),
    ],
  },
  events: {
    order: (a, b) => when(b.lastSeen) - when(a.lastSeen),
    text: e => [e.namespace, e.object, e.reason, e.message],
    columns: [
      ['lastSeen', e => age(e.lastSeen), e => ageOf(e.lastSeen)],
      ['namespace', e => nsLink(e.namespace), e => e.namespace],
      ['object', e => objectLink(e.namespace, e.object), e => e.object],
      ['reason', e => pill(e.reason, 'warn'), e => e.reason],
      ['message', e => e.message],
      ['count', e => e.count, e => e.count],
    ],
  },
  nodes: {
    key: n => 'Node//' + n.name,
    problem: nodeTroubled,
    order: (a, b) => cmp(a.name, b.name),
    text: n => [n.name, n.internalIP, n.kubeletVersion, ...(n.roles || [])],
    columns: [
      ['name', n => nameLink('Node', '', n.name), n => n.name],
      ['status', nodeStatus, n => (n.ready ? 1 : 0)],
      ['roles', n => h('span', { class: 'nowrap' }, (n.roles || []).join(', ') || '—')],
      ['cpu', n => capacityCell(n.usage && n.usage.cpuMilli, n.requests && n.requests.cpuMilli, n.allocatable.cpuMilli, cpu),
        n => pct(n.requests ? n.requests.cpuMilli : 0, n.allocatable.cpuMilli)],
      ['memory', n => capacityCell(n.usage && n.usage.memoryBytes, n.requests && n.requests.memoryBytes, n.allocatable.memoryBytes, bytes),
        n => pct(n.requests ? n.requests.memoryBytes : 0, n.allocatable.memoryBytes)],
      ['disk', nodeDisk, nodeDiskFill],
      ['pods', n => h('span', { class: 'nowrap' }, n.podCount + ' / ' + (n.allocatable.pods || '—')), n => n.podCount],
      ['version', n => n.kubeletVersion || '—'],
      ['ip', n => mono(n.internalIP || '—')],
      ['age', n => age(n.createdAt), n => ageOf(n.createdAt)],
    ],
    actions: n => [
      linkButton(t('pods'), routeHash({ view: 'pods', ns: '', q: n.name })),
      actionButton(n.unschedulable ? t('uncordon') : t('cordon'), () => cordonNode(n, !n.unschedulable), { where: '' }),
      detailButton('Node', '', n.name),
    ],
  },
  namespaces: {
    fav: n => ['ns', n.name],
    problem: n => n.podsUnhealthy > 0 || n.workloadsDegraded > 0,
    order: (a, b) => cmp(a.name, b.name),
    text: n => [n.name, n.status],
    columns: [
      ['name', n => h('button', { type: 'button', class: 'link-button', title: t('scopeTo', n.name), onclick: () => selectNamespace(n.name) },
        h('strong', null, n.name)), n => n.name],
      ['status', n => pill(n.status || '—', n.status === 'Active' ? 'ok' : 'warn'), n => n.status],
      ['pods', n => countCell(n.pods, n.podsUnhealthy), n => n.pods],
      ['workloads', n => countCell(n.workloads, n.workloadsDegraded), n => n.workloads],
      ['warnings', n => (n.warnings ? pill(n.warnings, 'warn') : '0'), n => n.warnings],
    ],
    actions: n => [
      linkButton(t('pods'), routeHash({ view: 'pods', ns: n.name })),
      linkButton(t('events'), routeHash({ view: 'events', ns: n.name })),
      detailButton('Namespace', '', n.name),
    ],
  },
  helm: {
    problem: r => r.status !== 'deployed',
    text: r => [r.namespace, r.name, r.chart, r.status, r.appVersion],
    nsOf: r => r.namespace,
    columns: [
      ['name', r => h('strong', null, r.name), r => r.name],
      ['namespace', r => nsLink(r.namespace), r => r.namespace],
      ['chart', r => (r.chart ? r.chart + (r.chartVersion ? '-' + r.chartVersion : '') : '—'), r => r.chart],
      ['appVersion', r => r.appVersion || '—'],
      ['status', r => pill(r.status, r.status === 'deployed' ? 'ok' : r.status === 'failed' ? 'bad' : 'warn'), r => r.status],
      ['revision', r => r.revision, r => r.revision],
      ['deployed', r => age(r.updated), r => ageOf(r.updated)],
      ['description', r => h('span', { class: 'muted' }, r.description || '')],
    ],
  },
};

// One view per workload kind, drawn like the workloads table minus its kind.
for (const view of Object.keys(VIEW_KIND)) {
  TABLES[view] = Object.assign({}, TABLES.workloads, { columns: TABLES.workloads.columns.filter(([k]) => k !== 'kind') });
}

// usageWithRequest shows usage, with its request and limit in the tooltip.
function usageWithRequest(used, request, limit, fmt) {
  const tip = [request != null ? t('request') + ' ' + fmt(request) : null, limit != null ? t('limit') + ' ' + fmt(limit) : null].filter(Boolean).join(' · ');
  const over = used != null && limit ? used / limit >= 0.9 : false;
  return h('span', { title: tip || null, class: over ? 'status-warn' : null }, used != null ? fmt(used) : '—');
}

// favOf names the favorites list and key a row is starred under: namespaces
// in favs.ns, everything else in favs.obj.
function favOf(spec, it) {
  if (spec.fav) return spec.fav(it);
  return spec.key ? ['obj', spec.key(it)] : null;
}
function isFav(f) {
  return !!f && favs[f[0]].includes(f[1]);
}

function noValue(v) {
  return v == null || Number.isNaN(v);
}
function compareValues(a, b) {
  return typeof a === 'number' && typeof b === 'number' ? a - b : cmp(String(a).toLowerCase(), String(b).toLowerCase());
}

// sortRows puts favorite objects first, then everything in a favorite
// namespace, then the rest: by the column the user picked, or in the
// table's natural order, which also settles ties.
function sortRows(view, spec, rows) {
  const s = state.sort[view];
  const col = s && spec.columns.find(c => c[0] === s.key && c[2]);
  const natural = spec.order || ((a, b) => cmp(a.namespace || '', b.namespace || '') || cmp(a.name, b.name));
  // Rows without a value (no metrics, never run) stay last either way.
  const byColumn = (a, b) => {
    const ea = noValue(a.key);
    const eb = noValue(b.key);
    if (ea || eb) return ea === eb ? 0 : ea ? 1 : -1;
    return Math.sign(compareValues(a.key, b.key)) * s.dir;
  };
  return rows
    .map(it => ({ it, key: col ? col[2](it) : null, rank: isFav(favOf(spec, it)) ? 0 : it.namespace && favs.ns.includes(it.namespace) ? 1 : 2 }))
    .sort((a, b) => a.rank - b.rank || (col ? byColumn(a, b) : 0) || natural(a.it, b.it))
    .map(x => x.it);
}

// Columns where the biggest values are the interesting ones sort that way
// first.
const DESC_FIRST = new Set(['restarts', 'cpu', 'memory', 'disk', 'used', 'count', 'pods', 'workloads', 'warnings', 'failed', 'revision']);

// toggleSort cycles a column through one direction, the other, and back to
// the table's natural order.
function toggleSort(view, key) {
  const first = DESC_FIRST.has(key) ? -1 : 1;
  const cur = state.sort[view];
  if (!cur || cur.key !== key) state.sort[view] = { key, dir: first };
  else if (cur.dir === first) state.sort[view] = { key, dir: -first };
  else delete state.sort[view];
  writeStore('localStorage', 'kartal.sort', JSON.stringify(state.sort));
  renderContent();
  if (state.obj) renderDetail();
}

// omit leaves columns out, where the table is a summary.
function renderTable(view, items, { filtered = true, sortable = true, omit = [] } = {}) {
  const spec = TABLES[view];
  const columns = spec.columns.filter(([k]) => !omit.includes(k));
  let rows = items;
  if (filtered) {
    const words = wordsOf(state.q);
    if (spec.nsOf && state.ns) rows = rows.filter(it => spec.nsOf(it) === state.ns);
    if (words.length) rows = rows.filter(it => matches(words, spec.text(it)));
    if (state.problems && spec.problem) rows = rows.filter(spec.problem);
  }
  if (!rows.length) return emptyState(items.length ? t('noMatch') : t('noItems'));
  rows = sortRows(view, spec, rows);
  const shown = rows.slice(0, state.limit);
  const starred = !!(spec.key || spec.fav);
  const s = state.sort[view];
  return [
    h('table', null,
      h('thead', null, h('tr', null,
        starred ? h('th', { class: 'fav' }) : null,
        columns.map(([k, , sortBy]) => (sortable && sortBy
          ? h('th', { class: k === 'restarts' ? 'sortable wraps' : 'sortable', title: t('col.' + k), onclick: () => toggleSort(view, k) },
            t('col.' + k), h('span', { class: 'sort-mark' }, s && s.key === k ? (s.dir === 1 ? ' ▲' : ' ▼') : ''))
          : h('th', null, t('col.' + k)))),
        spec.actions ? h('th') : null)),
      h('tbody', null, shown.map(it => {
        const f = favOf(spec, it);
        return h('tr', { class: spec.problem && spec.problem(it) ? 'problem' : null },
          f ? h('td', { class: 'fav' }, starButton(isFav(f), () => toggleFav(f[0], f[1]))) : null,
          columns.map(([, cell]) => h('td', null, cell(it))),
          spec.actions ? h('td', { class: 'actions-cell' }, h('div', { class: 'actions' }, spec.actions(it))) : null);
      }))),
    moreRows(shown, rows),
  ];
}

// ---------------------------------------------------------------- overview

function card(label, value, sub, bad, href) {
  return h('a', { class: bad ? 'card bad' : 'card', href },
    h('div', { class: 'label' }, label), h('div', { class: 'value' }, value), h('div', { class: 'muted' }, sub));
}
// capacityCard shows how much of the cluster is in use and how much has been
// promised to pods (their requests): the second is what the scheduler sees.
function capacityCard(label, used, requested, total, fmt, unit = '') {
  const p = pct(used, total);
  return h('div', { class: 'card' },
    h('div', { class: 'label' }, label),
    h('div', { class: 'value' }, p == null ? '—' : p + '%'),
    h('div', { class: 'muted' }, used != null ? t('usedOf', fmt(used), fmt(total)) + unit : total ? t('noMetrics') : '—'),
    bar(used, total),
    requested != null && total ? [
      h('div', { class: 'muted card-sub' }, t('requested') + ': ' + fmt(requested) + unit + ' (' + pct(requested, total) + '%)'),
      bar(requested, total, 'requested'),
    ] : null);
}

// overviewCounts gives the totals on the overview cards: the cluster's, or
// the selected namespace's.
function overviewCounts(summary) {
  if (!state.ns) return summary.counts || {};
  return (state.namespaces || []).find(n => n.name === state.ns) || {};
}

// renderOverview gets only the pods and workloads that need attention; the
// totals come from overviewCounts.
function renderOverview({ summary, nodes, workloads: degraded, pods: unhealthy, events, usage }) {
  const notReady = nodes.filter(n => !n.ready);
  const total = overviewCounts(summary);
  const cap = summary.capacity || {};
  const req = summary.requests || {};
  const use = summary.usage;
  // Nodes and capacity belong to the whole cluster; a user limited to some
  // namespaces sees neither.
  const whole = roleIn('') > 0;
  return [
    h('div', { class: 'cards' },
      whole ? card(t('nodes'), (nodes.length - notReady.length) + ' / ' + nodes.length, t('ready'), notReady.length > 0, routeHash({ view: 'nodes' })) : null,
      card(t('pods'), total.pods == null ? '—' : total.pods, unhealthy.length ? t('nUnhealthy', unhealthy.length) : t('allHealthy'),
        unhealthy.length > 0, routeHash({ view: 'pods', problems: unhealthy.length > 0 })),
      card(t('workloads'), total.workloads == null ? '—' : total.workloads, degraded.length ? t('nDegraded', degraded.length) : t('allReady'),
        degraded.length > 0, routeHash({ view: 'workloads', problems: degraded.length > 0 })),
      card(t('warnings'), events.length, t('warningEvents'), false, routeHash({ view: 'events' })),
      whole ? capacityCard(t('cpu'), use && use.cpuMilli, req.cpuMilli, cap.cpuMilli, cores, ' ' + t('cores')) : null,
      whole ? capacityCard(t('memory'), use && use.memoryBytes, req.memoryBytes, cap.memoryBytes, bytes) : null),
    attentionPanel(nodes.filter(nodeTroubled), degraded, unhealthy, total.podsReplaced || 0),
    usage && usage.points && usage.points.length > 1 ? panel(t('clusterUsage'), h('div', { class: 'charts' },
      lineChart({ title: t('cpu'), points: usage.points, value: p => p.cpu, format: cpuUnit, guides: [
        { label: upper(t('allocatable')), value: cap.cpuMilli }, { label: upper(t('requested')), value: req.cpuMilli }] }),
      lineChart({ title: t('memory'), points: usage.points, value: p => p.memory, format: bytes, guides: [
        { label: upper(t('allocatable')), value: cap.memoryBytes }, { label: upper(t('requested')), value: req.memoryBytes }] }))) : null,
    warningsPanel(events),
    summary.errors && summary.errors.length
      ? panel('⚠ ' + t('collectionErrors'), h('ul', null, summary.errors.map(e => h('li', { class: 'mono' }, e))), 'errors')
      : null,
    whole ? panel(t('nodes'), renderTable('nodes', nodes, { filtered: false, sortable: false, omit: ['version', 'ip', 'age'] })) : null,
  ];
}

// attentionPanel lists what is wrong, and notes the pods left behind by
// their controllers, which only want cleaning up.
function attentionPanel(troubledNodes, degraded, unhealthy, replaced) {
  const items = [
    ...troubledNodes.map(n => {
      const lv = levels();
      const short = (n.pressure || []).length > 0;
      const fill = nodeDiskFill(n);
      const full = fill != null && fill >= lv.nodeDiskWarning;
      return {
        rank: 2, level: !n.ready || (full && fill >= lv.nodeDiskCritical) ? 'bad' : 'warn',
        title: t(!n.ready ? 'nodeNotReady' : short || !full ? 'nodePressure' : 'nodeDiskFull', n.name),
        detail: [(n.pressure || []).join(', '), full ? t('diskUsed', Math.round(fill)) : ''].filter(Boolean).join(' · '),
        actions: [detailButton('Node', '', n.name)],
      };
    }),
    ...degraded.map(w => ({
      rank: favRank(w.kind + '/' + w.namespace + '/' + w.name, w.namespace),
      title: w.kind + ' ' + w.namespace + '/' + w.name, detail: t('readyOf', w.ready, w.desired),
      actions: [linkButton(t('pods'), routeHash({ view: 'pods', ns: w.namespace, q: w.name })), detailButton(w.kind, w.namespace, w.name)],
    })),
    ...unhealthy.map(p => ({
      rank: favRank('Pod/' + p.namespace + '/' + p.name, p.namespace),
      title: 'Pod ' + p.namespace + '/' + p.name,
      detail: [podState(p), p.restarts ? t('nRestarts', p.restarts) : ''].filter(Boolean).join(' · '),
      actions: [
        button(t('logs'), () => openDetail({ gvr: KIND_API.Pod, ns: p.namespace, name: p.name }, 'logs')),
        linkButton(t('events'), routeHash({ view: 'events', ns: p.namespace, q: p.name })),
      ],
    })),
  ].sort((a, b) => a.rank - b.rank);
  const shown = items.slice(0, 20);
  const cleanup = 'kubectl delete pod ' + (state.ns ? '-n ' + state.ns : '-A') + ' --field-selector=status.phase=Failed';
  return panel(t('attention'), [
    items.length ? shown.map(it => h('div', { class: 'issue' },
      h('span', { class: 'dot ' + (it.level || 'bad') }),
      h('div', { class: 'what' }, h('div', { class: 'title' }, it.rank < 2 ? '★ ' : '', it.title), it.detail ? h('div', { class: 'detail' }, it.detail) : null),
      h('div', { class: 'actions' }, it.actions))) : h('div', { class: 'ok-note' }, '✓ ' + t('allGood')),
    items.length > shown.length
      ? h('div', { class: 'issue' }, h('a', { class: 'ns-link', href: routeHash({ view: 'pods', problems: true }) }, t('andMore', items.length - shown.length)))
      : null,
    replaced ? h('div', { class: 'issue' },
      h('span', { class: 'dot' }),
      h('div', { class: 'what' },
        h('div', { class: 'title' }, t('replacedPods', replaced)),
        h('div', { class: 'detail' }, t('replacedHint')),
        h('code', { class: 'mono detail' }, cleanup)),
      h('div', { class: 'actions' },
        button(t('copy'), () => copyText(cleanup)),
        linkButton(t('pods'), routeHash({ view: 'pods', q: 'Failed' })))) : null,
  ]);
}

function warningsPanel(events) {
  if (!events.length) return null;
  const recent = events.slice().sort((a, b) => when(b.lastSeen) - when(a.lastSeen)).slice(0, 8);
  return panel(t('recentWarnings'), recent.map(e => h('div', { class: 'issue' },
    h('span', { class: 'dot warn' }),
    h('div', { class: 'what' },
      h('div', { class: 'title' }, e.reason, ' · ', objectLink(e.namespace, e.object), h('span', { class: 'muted' }, ' · ' + e.namespace)),
      h('div', { class: 'detail' }, e.message)),
    h('span', { class: 'muted' }, '×' + e.count + ' · ', age(e.lastSeen)))));
}

// ---------------------------------------------------------------- resource browser

function renderResources({ type, items }) {
  const d = state.discovery;
  const words = wordsOf(state.q);
  if (!type) {
    const groups = new Map();
    for (const r of d.resources) {
      if (!matches(words, [r.kind, r.resource, r.group])) continue;
      const g = r.group || 'core';
      if (!groups.has(g)) groups.set(g, []);
      groups.get(g).push(r);
    }
    const out = [];
    if (d.errors.length) out.push(panel('⚠ ' + t('discoveryErrors'), h('ul', null, d.errors.map(e => h('li', { class: 'mono' }, e))), 'errors'));
    for (const [g, list] of groups) {
      out.push(h('div', { class: 'group-title' }, g));
      out.push(h('div', { class: 'resource-grid' }, list.map(r => h('a', { class: 'row', href: routeHash({ view: 'resources', rest: [g, r.version, r.resource] }) },
        h('span', { class: 'name', title: r.kind }, r.kind), h('span', { class: 'muted mono', title: r.resource }, r.resource),
        r.namespaced ? null : h('span', { class: 'badge' }, t('clusterScoped'))))));
    }
    return out.length ? out : emptyState(t('noMatch'));
  }
  const gvr = [type.group || 'core', type.version, type.resource].join('/');
  const rows = items.filter(it => matches(words, [it.namespace, it.name]));
  const shown = rows.slice(0, state.limit);
  return [
    h('div', { class: 'toolbar' }, linkButton('← ' + t('allTypes'), routeHash({ view: 'resources' })),
      h('strong', null, type.kind), h('span', { class: 'muted mono' }, gvr)),
    rows.length ? h('table', null,
      h('thead', null, h('tr', null, h('th', null, t('col.name')), type.namespaced ? h('th', null, t('col.namespace')) : null, h('th', null, t('col.age')), h('th'))),
      h('tbody', null, shown.map(it => h('tr', null,
        h('td', null, h('button', { type: 'button', class: 'link-button', onclick: () => openDetail({ gvr, ns: it.namespace || '', name: it.name, kind: type.kind }) },
          h('strong', null, it.name))),
        type.namespaced ? h('td', null, nsLink(it.namespace)) : null,
        h('td', null, age(it.createdAt)),
        h('td', { class: 'actions-cell' }, h('div', { class: 'actions' },
          button(t('details'), () => openDetail({ gvr, ns: it.namespace || '', name: it.name, kind: type.kind })))))))) : emptyState(items.length ? t('noMatch') : t('noItems')),
    moreRows(shown, rows),
  ];
}

// ---------------------------------------------------------------- alerts and audit

// goDuration shortens a Go duration: "2m0s" is "2m", "1h0m0s" is "1h".
function goDuration(s) {
  return String(s || '').replace(/(\d+[hm])0s$/, '$1').replace(/(\d+h)0m$/, '$1');
}

function renderAlerts(st) {
  if (!st.enabled) return emptyState(t('alertsOff'));
  const words = wordsOf(state.q);
  const wanted = a => matches(words, [a.cluster, a.kind, t('alert.' + a.kind), a.namespace, a.object, a.detail]);
  const active = st.active.filter(wanted);
  const shown = active.slice(0, state.limit);
  const recent = st.recent.filter(wanted);
  const notify = st.channels.length > 0;
  const alertRow = a => h('tr', { class: a.severity === 'critical' && !a.silenced ? 'problem' : null },
    h('td', null, pill(t(a.severity), a.severity === 'critical' ? 'bad' : 'warn'),
      a.silenced ? h('span', { class: 'badge', title: t('silHelp') }, t('silencedBadge')) : null),
    h('td', null, t('alert.' + a.kind)),
    h('td', null, a.cluster || alertPlace(a)),
    h('td', null, a.namespace ? a.namespace + '/' : '', alertObject(a)),
    h('td', null, a.detail),
    h('td', null, age(a.since)),
    // Without a channel nothing is sent, so there is nothing to show.
    notify ? h('td', null, a.notified ? pill('✓ ' + t('notified'), 'ok') : h('span', { class: 'muted' }, t('waitingNotify'))) : null,
    h('td', { class: 'actions-cell' }, !a.silenced && maySilence(a) ? button(t('silence'), () =>
      silenceDialog({ cluster: a.cluster, namespace: a.namespace, kind: a.kind, object: a.object })) : null));
  return [
    panel(t('alertsChannels'), h('div', { class: 'issue' },
      h('div', { class: 'what' },
        st.channels.length ? h('div', { class: 'chips' }, st.channels.map(c => h('span', { class: 'chip' }, c))) : h('div', { class: 'status-warn' }, t('noChannels')),
        h('div', { class: 'detail' }, st.afterCritical ? t('alertsAfterBoth', goDuration(st.afterCritical), goDuration(st.after))
          : t('alertsAfter', goDuration(st.after)))),
      h('div', { class: 'actions' },
        st.channels.length ? actionButton(t('testNotify'), testNotification, { role: 'admin', cap: null, where: null }) : null,
        actionButton(t('mailSettings'), mailDialog, { role: 'admin', cap: null, where: null })))),
    panel(t('alertsActive') + ' (' + st.active.length + ')', active.length ? [h('table', null,
      h('thead', null, h('tr', null, ['severity', 'problem', 'cluster', 'object', 'detail', 'since'].concat(notify ? ['notified'] : []).map(k => h('th', null, t('col.' + k))), h('th'))),
      h('tbody', null, shown.map(alertRow))), moreRows(shown, active)] : h('div', { class: 'ok-note' }, '✓ ' + t('noAlerts'))),
    silencesPanel(st.silences || []),
    logRulesPanel(st.logRules),
    sloPanel(st.slos),
    recent.length ? panel(t('alertsRecent'), [h('table', null,
      h('thead', null, h('tr', null, ['time', 'problem', 'cluster', 'object', 'detail'].map(k => h('th', null, t('col.' + k))))),
      h('tbody', null, recent.slice(0, 100).map(a => h('tr', null,
        h('td', null, age(a.resolved || a.since), ' ', h('span', { class: a.resolved ? 'status-ok' : 'status-bad' }, a.resolved ? t('resolvedAt') : t('startedAt'))),
        h('td', null, t('alert.' + a.kind)),
        h('td', null, a.cluster || alertPlace(a)),
        h('td', null, a.namespace ? a.namespace + '/' : '', a.object),
        h('td', null, a.detail))))),
    recent.length > 100 ? h('div', { class: 'more-note' }, t('showing', 100, recent.length)) : null]) : null,
    st.deliveries.length ? panel(t('deliveries'), h('table', null,
      h('thead', null, h('tr', null, ['time', 'channel', 'title', 'result'].map(k => h('th', null, t('col.' + k))))),
      h('tbody', null, st.deliveries.map(d => h('tr', { class: d.error ? 'problem' : null },
        h('td', null, age(d.time)), h('td', null, d.channel), h('td', null, d.title),
        h('td', null, d.error ? h('span', { class: 'status-bad' }, d.error) : pill(t('ok'), 'ok'))))))) : null,
  ];
}

// alertPlace is where an alert about no cluster comes from: the log rules,
// the SLOs, the URL checks or the image registry, a link to it.
function alertPlace(a) {
  if (a.kind === 'LogLimit') return t('logRules');
  if (a.kind === 'SLOBurn') return 'SLO';
  if (a.kind.startsWith('Registry')) {
    // Each leads to the page that shows what it is about.
    const to = a.kind === 'RegistryQuota' ? { view: 'regproject', rest: [a.object] }
      : a.kind === 'RegistryVulnerableRunning' ? { view: 'regrunning', rest: [] }
        : a.kind === 'RegistryStoreFull' || a.kind === 'RegistryStoreProblem' ? { view: 'regstores', rest: [] }
          : { view: 'regjobs', rest: [] };
    return h('a', { href: routeHash({ ...to, ns: '' }) }, t('spaceRegistryTitle'));
  }
  return h('a', { href: routeHash({ view: 'uptime' }) }, t('uptime'));
}

// ---- silences

const ALERT_KINDS = ['AgentOffline', 'NodeNotReady', 'NodePressure', 'NodeDiskFilling', 'PodFailing', 'WorkloadDegraded', 'JobFailed',
  'VolumeClaimUnbound', 'VolumeFilling', 'CertificateExpiring', 'URLDown', 'MetricLimit', 'LogLimit', 'SLOBurn', 'RolloutStuck', 'AgentVersion',
  'RegistryUnreachable', 'RegistryMetadata', 'RegistryJobFailed', 'RegistryDamaged', 'RegistryQuota', 'RegistryVulnerableRunning',
  'RegistryStoreFull', 'RegistryStoreProblem', 'SecurityFinding', 'AppFinding', 'BackupFailed', 'BackupLate', 'RestoreFailed',
  'ReplicaBehind', 'ReplicaMissing', 'DatabaseUnwatched'];
const SIL_FOR = [['1h', 3600e3], ['4h', 4 * 3600e3], ['1d', 86400e3], ['7d', 7 * 86400e3]];

// maySilence tells whether the user may set or end a silence over a
// cluster and namespace, as the server decides: an operator of all it
// covers.
function maySilence({ cluster, namespace }) {
  if (!cluster) return canEverywhere('operator');
  if (!namespace || namespace.endsWith('*')) return roleIn('', cluster) >= RANK.operator;
  return roleIn(namespace, cluster) >= RANK.operator;
}

// clockText is a moment of these days; one of another year says which.
function clockText(v) {
  const at = new Date(when(v));
  const year = at.getFullYear() === new Date().getFullYear() ? undefined : 'numeric';
  return at.toLocaleString([], { year, month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function silenceScope(x) {
  return [x.cluster || t('silAllClusters'), x.namespace || t('silAnyNs'), x.kind ? t('alert.' + x.kind) : t('silAnyKind')]
    .concat(x.object ? [x.object] : []).join(' · ');
}

function silencesPanel(list) {
  const now = Date.now();
  const add = roleAtLeast('operator') ? button('+ ' + t('silNew'), () => silenceDialog({})) : null;
  return panel(t('silences') + (list.length ? ' (' + list.length + ')' : ''), [
    h('div', { class: 'db-list-head' }, h('span', { class: 'muted small-text' }, t('silHelp')), h('span', { class: 'grow' }), add),
    list.length ? h('table', null,
      h('thead', null, h('tr', null, h('th', null, t('silCovers')), h('th', null, t('silWhen')), h('th', null, t('silComment')), h('th', null, t('silBy')), h('th'))),
      h('tbody', null, list.map(x => h('tr', null,
        h('td', null, silenceScope(x)),
        h('td', null, when(x.starts) > now ? pill(t('silAhead'), 'warn') : pill(t('silOn'), 'ok'), ' ',
          clockText(x.starts) + ' – ' + clockText(x.ends)),
        h('td', null, x.comment || h('span', { class: 'muted' }, '—')),
        h('td', null, x.by),
        h('td', { class: 'actions-cell' }, maySilence(x) ? button(t('silEnd'), () => endSilence(x), 'danger') : null)))))
      : h('div', { class: 'empty-note' }, t('silNone')),
  ]);
}

// silenceDialog sets a silence: over one problem when opened from it,
// or a maintenance window over what is chosen.
function silenceDialog(x) {
  const clusters = (state.clusters || []).map(c => c.name);
  const cluster = h('select', null, h('option', { value: '' }, t('silAllClusters')),
    clusters.map(c => h('option', { value: c, selected: c === (x.cluster === undefined ? state.cluster : x.cluster) }, c)));
  const text = (value, placeholder) => h('input', { type: 'text', class: 'mono', value: value || '', placeholder, autocomplete: 'off', spellcheck: 'false' });
  const namespace = text(x.namespace, t('silAnyNs'));
  const object = text(x.object, '*');
  const kind = h('select', null, h('option', { value: '' }, t('silAnyKind')),
    ALERT_KINDS.map(k => h('option', { value: k, selected: k === x.kind }, t('alert.' + k))));
  const starts = h('input', { type: 'datetime-local' });
  const ends = h('input', { type: 'datetime-local', value: localInput(Date.now() + 3600e3) });
  const forChips = h('div', { class: 'chips' }, SIL_FOR.map(([label, ms]) => h('button', {
    type: 'button', class: 'chip', onclick: () => { ends.value = localInput((starts.value ? Date.parse(starts.value) : Date.now()) + ms); },
  }, '+' + label)));
  const comment = h('input', { type: 'text', maxlength: '500', placeholder: t('silCommentHint'), autocomplete: 'off' });
  const note = formNote();
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      const from = starts.value ? Date.parse(starts.value) : Date.now();
      const to = Date.parse(ends.value);
      if (!Number.isFinite(to) || to <= from) {
        note.say(t('silEndBefore'), 'bad');
        return;
      }
      const body = { cluster: cluster.value, namespace: namespace.value.trim(), kind: kind.value, object: object.value.trim(),
        comment: comment.value.trim(), ends: new Date(to).toISOString() };
      if (starts.value) body.starts = new Date(from).toISOString();
      let saved;
      try {
        saved = await api('silences', { method: 'POST', body });
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        return;
      }
      close();
      toast(t('silSaved', clockText(saved.ends)));
      refresh();
    },
  },
  h('h2', null, t('silTitle')), h('p', { class: 'muted small-text' }, t('silHelp')),
  h('div', { class: 'field-row' }, dialogField(t('silCluster'), cluster), dialogField(t('silNamespace'), namespace)),
  h('div', { class: 'field-row' }, dialogField(t('silKind'), kind), dialogField(t('silObject'), object)),
  h('div', { class: 'field-row' }, dialogField(t('silStarts'), starts, t('silStartsHelp')), dialogField(t('silEnds'), ends, forChips)),
  dialogField(t('silComment'), comment), note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), h('button', { type: 'submit', class: 'btn primary' }, t('silence'))));
  const close = modal(form);
  comment.focus();
}

async function endSilence(x) {
  const ok = await ask({ title: t('silEndTitle'), message: silenceScope(x) + '. ' + t('silEndConfirm'), confirm: t('silEnd'), danger: true });
  if (!ok) return;
  try {
    await api('silences/' + enc(x.id), { method: 'DELETE' });
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  toast(t('silEnded'));
  refresh();
}

// ---- log rules

const LR_WINDOWS = [60, 300, 900, 1800, 3600, 21600, 86400];

// logRulesPanel lists the log rules with what each last counted. It is
// left out on a server without them.
function logRulesPanel(rules) {
  if (!rules) return null;
  const admin = canEverywhere('admin');
  const state = r => {
    if (!r.last) return h('span', { class: 'muted' }, t('lrWaiting'));
    if (r.last.error) return [pill(t('lrFailed'), 'warn'), h('div', { class: 'status-bad small-text' }, r.last.error)];
    return pill(t(r.firing ? 'lrFiring' : 'lrOk'), r.firing ? 'bad' : 'ok');
  };
  return panel(t('logRules') + (rules.length ? ' (' + rules.length + ')' : ''), [
    h('div', { class: 'db-list-head' }, h('span', { class: 'muted small-text' }, t('lrHint')), h('span', { class: 'grow' }),
      admin ? button('+ ' + t('lrAdd'), () => logRuleDialog(null)) : null),
    rules.length ? h('table', null,
      h('thead', null, h('tr', null, h('th', null, t('lrName')), h('th', null, t('lrQuery')), h('th', { class: 'num' }, t('lrLast')),
        h('th', null, t('lrLimit')), h('th', null, t('lrState')), h('th'))),
      h('tbody', null, rules.map(r => h('tr', { class: r.firing && r.severity === 'critical' ? 'problem' : null },
        h('td', null, h('strong', null, r.name), h('div', { class: 'muted small-text' }, t(r.severity))),
        h('td', null, mono(r.query), h('div', { class: 'muted small-text' }, (r.sourceName || t('exSourceGone')) + (r.index ? ' · ' + r.index : ''))),
        h('td', { class: 'num' }, r.last && !r.last.error ? String(r.last.count) : '—',
          r.last ? h('div', { class: 'muted small-text' }, age(r.last.time)) : null),
        h('td', null, t('lrIn', r.above, span(r.window * 1000))),
        h('td', null, state(r)),
        h('td', { class: 'actions-cell' }, admin ? [button(t('edit'), () => logRuleDialog(r)), button(t('dsRemove'), () => removeLogRule(r), 'danger')] : null)))))
      : h('div', { class: 'empty-note' }, t('lrNone')),
  ]);
}

// logRuleDialog makes a log rule or changes one; Count now tells what it
// would find before it is saved.
async function logRuleDialog(r) {
  let sources;
  try {
    sources = (await api('datasources')).filter(s => s.type === 'elasticsearch');
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  // A rule whose source is gone still shows where it counted.
  if (r && !sources.some(s => s.id === r.source)) sources.push({ id: r.source, name: t('exSourceGone') });
  if (!sources.length) {
    toast(t('lrNoSource'), true);
    return;
  }
  const name = h('input', { type: 'text', value: r ? r.name : '', maxlength: '100', autocomplete: 'off', spellcheck: 'false' });
  const source = h('select', null, sources.map(s => h('option', { value: s.id, selected: !!r && s.id === r.source }, s.name)));
  const index = h('input', { type: 'text', class: 'mono', value: (r && r.index) || '', placeholder: t('lrIndexHint'), autocomplete: 'off', spellcheck: 'false' });
  const query = h('textarea', { class: 'mono', rows: '2', spellcheck: 'false', maxlength: '2000', placeholder: 'log.level:ERROR' });
  query.value = r ? r.query : '';
  const every = r ? r.window : 300;
  // A rule set through the API may count over another while; it stays.
  const windows = [...new Set([...LR_WINDOWS, every])].sort((a, b) => a - b);
  const windowSel = h('select', null, windows.map(s => h('option', { value: String(s), selected: s === every }, span(s * 1000))));
  const above = h('input', { type: 'number', min: '0', step: '1', value: String(r ? r.above : 0) });
  const severity = h('select', null, ['warning', 'critical'].map(s => h('option', { value: s, selected: s === ((r && r.severity) || 'warning') }, t(s))));
  const note = formNote();
  const body = () => ({
    name: name.value, source: source.value, index: index.value, query: query.value, window: Number(windowSel.value),
    above: Math.max(0, Math.round(Number(above.value) || 0)), severity: severity.value,
  });
  const buttons = [];
  const busy = on => buttons.forEach(b => { b.disabled = on; });
  const tryIt = async () => {
    busy(true);
    note.say(t('trying'));
    try {
      // A rule is counted without its name; one not named yet is tried too.
      const res = await api('logrules/try', { method: 'POST', body: Object.assign(body(), { name: name.value.trim() || '-' }) });
      if (res.error) note.say('✗ ' + res.error, 'bad');
      else note.say(t('lrTried', res.count, span(Number(windowSel.value) * 1000)), res.count > body().above ? 'bad' : 'ok');
    } catch (e) {
      if (e.status !== 401) note.say(e.message, 'bad');
    }
    busy(false);
  };
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      busy(true);
      try {
        await api(r ? 'logrules/' + enc(r.id) : 'logrules', { method: r ? 'PUT' : 'POST', body: body() });
        close();
        toast(t('lrSaved'));
        refresh();
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        busy(false);
      }
    },
  },
  h('h2', null, r ? t('lrEdit') : t('lrNew')), h('p', { class: 'muted small-text' }, t('lrHint')),
  h('div', { class: 'field-row' }, dialogField(t('lrName'), name), dialogField(t('lrSource'), source)),
  dialogField(t('lrQuery'), query, t('lrQueryHelp')),
  h('div', { class: 'field-row' }, dialogField(t('lrWindow'), windowSel), dialogField(t('lrAbove'), above, t('lrAboveHelp'))),
  h('div', { class: 'field-row' }, dialogField(t('lrSeverity'), severity), dialogField(t('lrIndex'), index)),
  note,
  h('div', { class: 'dialog-actions' },
    buttons[0] = button(t('lrTry'), tryIt),
    h('span', { class: 'grow' }),
    buttons[1] = button(t('cancel'), () => close()),
    buttons[2] = h('button', { type: 'submit', class: 'btn primary' }, t('save'))));
  const close = modal(form);
  (r ? query : name).focus();
}

async function removeLogRule(r) {
  const ok = await ask({ title: t('lrRemoveTitle'), message: t('lrRemoveConfirm', r.name), confirm: t('dsRemove'), danger: true });
  if (!ok) return;
  try {
    await api('logrules/' + enc(r.id), { method: 'DELETE' });
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  toast(t('lrRemoved'));
  refresh();
}

// ---- SLOs

const SLO_WINDOWS = [7, 14, 28, 30, 90];
const APM_INDEX = 'metrics-apm.transaction.1m-*';

// sloPart writes a part of all as a percentage, never rounded up: 99.9996%
// is not 100%, and a budget with nothing left is not 0.1%.
function sloPart(v, digits) {
  const d = 10 ** digits;
  return Math.floor(+(v * 100 * d).toFixed(4)) / d + '%';
}
const sloDays = n => (n === 1 ? t('sloDay') : t('sloDays', n));
const sloSpan = w => span(rangeMs(w));

// sloPanel lists the SLOs with how each is doing. Only who sees metrics
// gets them, from a server that has them.
function sloPanel(st) {
  if (!st) return null;
  const list = st.slos;
  const state = o => {
    const r = o.last;
    if (!r) return h('span', { class: 'muted' }, t('sloWaiting'));
    const none = r.sli == null;
    return [
      o.firing ? pill(t('sloBurning'), o.firing === 'critical' ? 'bad' : 'warn') : null,
      !none && r.remaining <= 0 ? pill(t('sloSpent'), 'bad') : null,
      !none && r.remaining > 0 && !o.firing ? pill(t('sloOk'), 'ok') : null,
      none && !r.error ? h('span', { class: 'state idle', title: t('sloNoDataHelp') }, t('sloNoData')) : null,
      r.error ? [none ? pill(t('sloFailed'), 'warn') : null, h('div', { class: 'status-bad small-text' }, r.error)] : null,
      r.since ? h('div', { class: 'status-warn small-text' }, t('sloShort', span(ageOf(r.since)), sloDays(o.window))) : null,
    ];
  };
  const burn = r => {
    const of = w => (r.burns || []).find(b => b.window === w);
    const hour = of('1h');
    if (!hour || hour.rate == null) return '—';
    return h('span', { title: r.burns.filter(b => b.rate != null).map(b => t('sloOver', compact(b.rate), sloSpan(b.window))).join('\n') },
      compact(hour.rate), h('div', { class: 'muted small-text' }, sloSpan('1h')));
  };
  const row = o => {
    const r = o.last || {};
    return h('tr', { class: o.firing === 'critical' ? 'problem' : null },
      // Without a value there is nothing of it on the dashboard.
      h('td', null, h('strong', null, st.dashboard && r.sli != null
        ? h('a', { href: routeHash({ view: 'dashboards', rest: [st.dashboard], x: JSON.stringify({ r: '7d', v: { slo: [o.name] } }) }) }, o.name) : o.name),
      h('div', { class: 'muted small-text' }, mono(o.service), o.dataSourceName ? ' · ' + o.dataSourceName : o.source === 'minio' ? ' · MinIO' : '')),
      h('td', null, o.target + '%', h('div', { class: 'muted small-text' }, sloDays(o.window))),
      h('td', { class: 'num' }, r.sli == null ? '—' : h('span', { title: t('sloOf', Math.round(r.bad).toLocaleString(), Math.round(r.good + r.bad).toLocaleString()) }, sloPart(r.sli, 3))),
      h('td', { class: 'num' }, r.remaining == null ? '—' : h('span', { class: r.remaining <= 0 ? 'status-bad' : r.remaining <= 0.25 ? 'status-warn' : null }, sloPart(r.remaining, 1))),
      h('td', { class: 'num' }, burn(r)),
      h('td', null, state(o)),
      h('td', { class: 'actions-cell' }, button(t('edit'), () => sloDialog(o, st)), button(t('dsRemove'), () => removeSLO(o), 'danger')));
  };
  return panel(t('slos') + (list.length ? ' (' + list.length + ')' : ''), [
    h('div', { class: 'db-list-head' }, h('span', { class: 'muted small-text' }, t('sloHint')), h('span', { class: 'grow' }),
      st.kept && list.length ? button(t('sloBoard'), openSLODashboard) : null,
      button('+ ' + t('sloAdd'), () => sloDialog(null, st))),
    list.length ? h('table', null,
      h('thead', null, h('tr', null, h('th', null, t('sloName')), h('th', null, t('sloTarget')), h('th', { class: 'num' }, 'SLI'), h('th', { class: 'num' }, t('sloLeft')),
        h('th', { class: 'num' }, t('sloBurn')), h('th', null, t('col.status')), h('th'))),
      h('tbody', null, list.map(row)))
      : h('div', { class: 'empty-note' }, t('sloNone')),
  ]);
}

// openSLODashboard opens the dashboard of the SLOs' metrics, which the
// server makes if it is not there.
async function openSLODashboard() {
  try {
    const { id } = await api('slos/dashboard?lang=' + enc(lang), { method: 'POST' });
    go({ view: 'dashboards', rest: [id] });
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
  }
}

// sloServices are the services a source has had requests of lately, to
// pick from; none when it does not say.
async function sloServices(source, id) {
  const to = Date.now();
  const from = to - 86400e3;
  if (source === 'elastic_apm') {
    const res = await api('datasources/' + enc(id) + '/series', {
      method: 'POST', body: { index: APM_INDEX, query: '', start: from, end: to, step: 3600e3, metric: 'count', field: '', groupBy: 'service.name', size: 50 },
    });
    return res.series.map(s => s.labels['service.name']).filter(Boolean).sort(cmp);
  }
  if (source === 'minio') {
    const res = await api('store/query?query=' + enc('count by (cluster, namespace, workload) (last_over_time(minio_node_process_starttime_seconds[1d]))'));
    const found = res.series.map(s => s.labels).filter(l => l.workload).map(l => ({ cluster: l.cluster, name: l.namespace + '/' + l.workload.split('/').pop() }));
    // With the cluster where another one has a MinIO of that name too.
    return [...new Set(found.map(x => found.some(y => y.name === x.name && y.cluster !== x.cluster) ? x.cluster + '/' + x.name : x.name))].sort(cmp);
  }
  const names = await api((id ? 'datasources/' + enc(id) : 'store') + '/labels/service/values?from=' + from + '&to=' + to + '&match=traefik_service_requests_total');
  // The hash of an IngressRoute's rule is not a part of the name to keep.
  return [...new Set(names.map(n => n.replace(/-[0-9a-f]{20}(?=[-@]|$)/, '-*')))].sort(cmp);
}

// sloDialog makes an SLO or changes one; Measure now tells how it would be
// doing before it is saved.
async function sloDialog(o, st) {
  let sources;
  try {
    sources = await api('datasources');
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  // Where the requests are counted: the kind of source and which one.
  const where = [
    ...(st.kept ? [{ source: 'prometheus', id: '', label: t('sloStore') }, { source: 'minio', id: '', label: t('sloMinIO') }] : []),
    ...sources.filter(s => s.type === 'prometheus').map(s => ({ source: 'prometheus', id: s.id, label: t('sloProm', s.name) })),
    ...sources.filter(s => s.type === 'elasticsearch').map(s => ({ source: 'elastic_apm', id: s.id, label: t('sloAPM', s.name) })),
  ];
  let at = o ? where.findIndex(w => w.source === o.source && w.id === (o.dataSource || '')) : 0;
  // An SLO whose data source is gone still shows where it counted.
  if (at < 0) at = where.push({ source: o.source, id: o.dataSource || '', label: t('exSourceGone') }) - 1;
  if (!where.length) {
    toast(t('sloNoSource'), true);
    return;
  }
  const name = h('input', { type: 'text', value: o ? o.name : '', maxlength: '100', autocomplete: 'off', spellcheck: 'false' });
  const source = h('select', null, where.map((w, i) => h('option', { value: String(i), selected: i === at }, w.label)));
  const names = h('datalist', { id: 'slo-services' });
  const service = h('input', { type: 'text', class: 'mono', list: 'slo-services', value: o ? o.service : '', maxlength: '300', autocomplete: 'off', spellcheck: 'false' });
  const serviceHelp = h('span', { class: 'muted small-text' });
  const target = h('input', { type: 'number', min: '0', max: '100', step: 'any', value: String(o ? o.target : 99.9) });
  const targetHelp = h('span', { class: 'muted small-text' });
  const days = o ? o.window : 30;
  const windowSel = h('select', null, [...new Set([...SLO_WINDOWS, days])].sort((a, b) => a - b).map(n => h('option', { value: String(n), selected: n === days }, sloDays(n))));
  const note = formNote();
  const chosen = () => where[Number(source.value)];
  const suggest = async () => {
    const w = chosen();
    serviceHelp.textContent = t({ elastic_apm: 'sloServiceAPM', minio: 'sloServiceMinIO' }[w.source] || 'sloServiceTraefik');
    fill(names);
    try {
      const found = await sloServices(w.source, w.id);
      if (chosen() === w) fill(names, found.map(n => h('option', { value: n })));
    } catch {
      // The name can still be typed.
    }
  };
  const explain = () => {
    const v = Number(target.value);
    const ok = target.value !== '' && v > 0 && v < 100;
    // When every request fails the burn rate is 1 / (1 - target).
    const most = +(100 / (100 - v)).toFixed(9);
    targetHelp.textContent = !ok ? '' : t('sloAllows', +((100 - v) * 100).toPrecision(6)) + (most <= 6 ? ' ' + t('sloNoAlert') : most <= 14.4 ? ' ' + t('sloNoCritical') : '');
  };
  source.addEventListener('change', suggest);
  target.addEventListener('input', explain);
  suggest();
  explain();
  const body = () => ({ name: name.value, service: service.value, target: Number(target.value), window: Number(windowSel.value), source: chosen().source, dataSource: chosen().id });
  const buttons = [];
  const busy = on => buttons.forEach(b => { b.disabled = on; });
  const tryIt = async () => {
    busy(true);
    note.say(t('trying'));
    try {
      const r = await api('slos/try', { method: 'POST', body: body() });
      const said = [];
      if (r.sli != null) said.push(t('sloTried', sloPart(r.sli, 3), sloPart(r.remaining, 1)));
      else if (!r.error) said.push(t('sloNoData') + ': ' + t('sloNoDataHelp'));
      if (r.since) said.push(t('sloShort', span(ageOf(r.since)), sloDays(body().window)));
      if (r.error) said.push('✗ ' + r.error);
      note.say(said.join(' '), r.error || r.remaining <= 0 ? 'bad' : r.sli == null ? '' : 'ok');
    } catch (e) {
      if (e.status !== 401) note.say(e.message, 'bad');
    }
    busy(false);
  };
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      busy(true);
      try {
        await api(o ? 'slos/' + enc(o.id) : 'slos?lang=' + enc(lang), { method: o ? 'PUT' : 'POST', body: body() });
        close();
        toast(t('sloSaved'));
        refresh();
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        busy(false);
      }
    },
  },
  h('h2', null, o ? t('sloEdit') : t('sloNew')), h('p', { class: 'muted small-text' }, t('sloHint')),
  h('div', { class: 'field-row' }, dialogField(t('sloName'), name), dialogField(t('sloSource'), source)),
  h('label', { class: 'field' }, h('span', null, t('sloService')), service, names, serviceHelp),
  h('div', { class: 'field-row' }, h('label', { class: 'field' }, h('span', null, t('sloTarget')), target, targetHelp), dialogField(t('sloWindow'), windowSel)),
  note,
  h('div', { class: 'dialog-actions' },
    buttons[0] = button(t('sloTry'), tryIt),
    h('span', { class: 'grow' }),
    buttons[1] = button(t('cancel'), () => close()),
    buttons[2] = h('button', { type: 'submit', class: 'btn primary' }, t('save'))));
  const close = modal(form);
  (o ? target : name).focus();
}

async function removeSLO(o) {
  const ok = await ask({ title: t('sloRemoveTitle'), message: t('sloRemoveConfirm', o.name), confirm: t('dsRemove'), danger: true });
  if (!ok) return;
  try {
    await api('slos/' + enc(o.id), { method: 'DELETE' });
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  toast(t('sloRemoved'));
  refresh();
}

// alertObject links an alert to the object when it is in this cluster.
function alertObject(a) {
  // A backup's alert leads to the database's backups, a replica's to how
  // the database is.
  if ((a.object || '').startsWith('Database/')) {
    const name = a.object.slice('Database/'.length);
    const tab = /^(Replica|DatabaseUnwatched)/.test(a.kind) ? [] : ['backups'];
    return state.me && state.me.databases ? h('a', { class: 'ns-link', href: routeHash({ view: 'database', ns: '', rest: [a.cluster, name, ...tab] }) }, name) : name;
  }
  if (a.cluster !== state.cluster) return a.object;
  // A watched metric's alert leads to its chart.
  if (a.kind === 'MetricLimit') return metricsAllowed() ? h('a', { class: 'ns-link', href: routeHash({ view: 'appmetrics', ns: a.namespace, q: a.object }) }, a.object) : a.object;
  // A security finding's alert leads to what the scan found there, for
  // those who may see it: the admins of the whole cluster.
  if (a.kind === 'SecurityFinding') {
    return canIn('admin', '') ? h('a', { class: 'ns-link', href: routeHash({ view: 'security', ns: '', q: a.object }) }, a.object) : a.object;
  }
  if (a.kind === 'AppFinding') {
    return canIn('admin', '') ? h('a', { class: 'ns-link', href: routeHash({ view: 'appscan', ns: '', q: a.object }) }, a.object) : a.object;
  }
  const kinds = {
    NodeNotReady: 'Node', NodePressure: 'Node', NodeDiskFilling: 'Node', PodFailing: 'Pod', JobFailed: 'Job', VolumeClaimUnbound: 'PersistentVolumeClaim',
    VolumeFilling: 'PersistentVolumeClaim', CertificateExpiring: 'Secret',
  };
  let kind = kinds[a.kind];
  let name = a.object;
  if (a.kind === 'WorkloadDegraded') [kind, name] = a.object.split('/');
  // An image disk's alert names its node with " (images)".
  if (a.kind === 'NodeDiskFilling') name = name.replace(/ \(images\)$/, '');
  return openLink(kind, a.namespace, name, a.object);
}

async function testNotification() {
  try {
    const res = await api('alerts/test', { method: 'POST' });
    toast(t('testSent', Object.entries(res).map(([k, v]) => k + ': ' + v).join(', ')), Object.values(res).some(v => v !== 'ok'));
    refresh();
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
  }
}

// dialogs are those open over the page, the last one on top. Escape is the
// top one's alone. All of them go with the page they were opened on: what
// one confirms is to be done where it was asked about, not in the cluster
// the browser's Back has shown behind it since.
const dialogs = [];
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape' || !dialogs.length) return;
  e.preventDefault();
  e.stopPropagation();
  dialogs[dialogs.length - 1].close();
}, true);
function closeDialogs() {
  while (dialogs.length) dialogs[dialogs.length - 1].close();
}

// modal shows content over the page until the returned function closes it;
// Escape or a click beside it closes it too. closed is called once it is.
function modal(content, closed) {
  // Text selected in the dialog and let go of beside it is no click there.
  let pressed = false;
  const overlay = h('div', { class: 'overlay', onmousedown: e => { pressed = e.target === overlay; },
    onclick: e => { if (pressed && e.target === overlay) close(); } }, content);
  const me = { close };
  function close() {
    const at = dialogs.indexOf(me);
    if (at < 0) return;
    dialogs.splice(at, 1);
    overlay.remove();
    if (closed) closed();
  }
  dialogs.push(me);
  document.body.append(overlay);
  return close;
}

// mailDialog lets an admin set up the e-mail channel and try it before
// saving. The password is never sent back: an empty field keeps it.
async function mailDialog() {
  let v;
  try {
    v = await api('settings/email');
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  const fixed = v.fixed;
  const field = (label, input, help) => h('label', { class: 'field' }, h('span', null, label), input,
    help ? h('span', { class: 'muted small-text' }, help) : null);
  const enabled = h('input', { type: 'checkbox', checked: v.enabled, disabled: fixed });
  const addr = h('input', { type: 'text', value: v.addr, placeholder: 'smtp.example.org:587', disabled: fixed, autocomplete: 'off', spellcheck: 'false' });
  const from = h('input', { type: 'text', value: v.from, placeholder: 'kartal@example.org', disabled: fixed, autocomplete: 'off', spellcheck: 'false' });
  const to = h('textarea', { rows: '2', value: v.to.join(', '), placeholder: 'ops@example.org, team@example.org', disabled: fixed, spellcheck: 'false' });
  const user = h('input', { type: 'text', value: v.username, disabled: fixed, autocomplete: 'off', spellcheck: 'false' });
  const pass = h('input', { type: 'password', placeholder: v.passwordSet ? '••••••••' : '', disabled: fixed, autocomplete: 'new-password' });
  const clear = v.passwordSet && !fixed ? h('input', { type: 'checkbox', onchange: e => { pass.disabled = e.target.checked; } }) : null;
  const status = h('div', { class: 'form-status', role: 'status' });
  const say = (text, kind) => {
    status.className = kind ? 'form-status ' + kind : 'form-status';
    status.textContent = text;
  };
  const change = () => {
    const c = { enabled: enabled.checked, addr: addr.value, from: from.value, to: [to.value], username: user.value };
    if (clear && clear.checked) c.password = '';
    else if (pass.value) c.password = pass.value;
    return c;
  };
  const buttons = [];
  const busy = on => buttons.forEach(b => { b.disabled = on; });
  const test = async () => {
    busy(true);
    say(t('sending'));
    try {
      say((await api('settings/email/test', { method: 'POST', body: change() })).message, 'ok');
    } catch (e) {
      if (e.status !== 401) say(e.message, 'bad');
    }
    busy(false);
  };
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      if (fixed) return;
      busy(true);
      try {
        await api('settings/email', { method: 'PUT', body: change() });
        close();
        toast(t('mailSaved'));
        refresh();
      } catch (err) {
        if (err.status !== 401) say(err.message, 'bad');
        busy(false);
      }
    },
  },
  h('h2', null, t('mailSettings')),
  fixed ? h('p', { class: 'note' }, t('mailFixed'))
    : h('p', { class: v.where ? 'note' : 'note warn' }, v.where ? t('mailWhere', v.where) : t('mailNotKept')),
  v.loadError ? h('p', { class: 'note bad' }, t('mailLoadError', v.loadError)) : null,
  h('label', { class: 'check-line' }, enabled, t('mailEnabled')),
  field(t('mailServer'), addr, t('mailServerHelp')),
  field(t('mailFrom'), from),
  field(t('mailTo'), to, t('mailToHelp')),
  h('div', { class: 'field-row' },
    field(t('mailUser'), user),
    field(t('mailPassword'), pass, v.passwordSet && !fixed ? t('mailPasswordKeep') : null)),
  clear ? h('label', { class: 'check-line' }, clear, t('mailPasswordClear')) : null,
  status,
  h('div', { class: 'dialog-actions' },
    buttons[0] = button(t('sendTest'), test),
    h('span', { class: 'grow' }),
    buttons[1] = button(fixed ? t('close') : t('cancel'), () => close()),
    fixed ? null : (buttons[2] = h('button', { type: 'submit', class: 'btn primary' }, t('save')))));
  const close = modal(form);
  (fixed ? buttons[1] : addr).focus();
}

// ---------------------------------------------------------------- admin panel

// The admin space's pages: the users and groups admins manage here, who
// may do what where, the live sessions and what admins changed; the robot
// accounts are the registry's pages (registry.js).
const ADMIN_ACTIONS = new Set(['add-user', 'change-user', 'remove-user', 'add-group', 'change-group', 'remove-group',
  'end-session', 'sign-in', 'change-own-password', 'registry-member', 'robot-add', 'robot-change', 'robot-rotate', 'robot-remove',
  'module-on', 'module-off', 'add-database', 'change-database', 'remove-database',
  'add-bucket', 'change-bucket', 'remove-bucket', 'add-bucket-rule', 'remove-bucket-rule', 'share-file', 'download-file']);

async function loadAdmin(signal) {
  const v = state.view;
  const [base, sessions, audit] = await Promise.all([
    api('users', { signal }),
    v === 'sessions' ? api('sessions', { signal }) : null,
    v === 'adminlog' ? api('audit', { signal }) : null,
  ]);
  return Object.assign({ sessions, audit }, base);
}

// The modules that a cluster's agent works for, whose views have the
// modules' names, and what is said when no agent does.
const NONE_CAPABLE = { databases: 'dbx.noneCapable', buckets: 'bkt.noneCapable' };

// The modules page switches parts of the server on and off.
function renderModules(data) {
  const turn = async m => {
    if (m.on && !await ask({ title: t('mod.offTitle', t('mod.' + m.name)), message: t('mod.off.' + m.name), confirm: t('mod.turnOff'), danger: true })) return;
    try {
      await api('modules/' + enc(m.name), { method: 'PUT', body: { on: !m.on } });
      // What the menus show is the user's to see, and has just changed.
      state.me = await api('me');
    } catch (e) {
      if (e.status !== 401) toast(e.message, true);
      refresh();
      return;
    }
    toast(t(m.on ? 'mod.nowOff' : 'mod.nowOn', t('mod.' + m.name)));
    renderTop();
    refresh();
  };
  return [
    data.where ? null : h('div', { class: 'banner' }, t('mailNotKept')),
    h('section', { class: 'panel' }, data.modules.map(m => h('div', { class: 'issue module' },
      h('div', { class: 'what' },
        h('div', { class: 'title' }, t('mod.' + m.name), ' ', pill(m.on ? '✓ ' + t('mod.on') : t(m.installed ? 'mod.isOff' : 'mod.missing'), m.on ? 'ok' : 'idle')),
        h('div', { class: 'detail' }, t('mod.about.' + m.name)),
        m.installed ? null : h('div', { class: 'detail' }, t('mod.install.' + m.name)),
        m.installed && m.all != null && NONE_CAPABLE[m.name] ? h('div', { class: (m.clusters || []).length ? 'detail' : 'detail status-warn' },
          (m.clusters || []).length ? t('mod.agents', m.clusters.length, m.all, m.clusters.join(', ')) : t(NONE_CAPABLE[m.name])) : null),
      h('div', { class: 'actions' },
        m.on && NONE_CAPABLE[m.name] ? h('a', { class: 'btn', href: routeHash({ view: m.name, ns: '' }) }, t('mod.open')) : null,
        h('button', { type: 'button', class: m.on ? 'btn' : 'btn primary', disabled: !m.installed, role: 'switch', 'aria-checked': String(m.on), onclick: () => turn(m) },
          t(m.on ? 'mod.turnOff' : 'mod.turnOn')))))),
    h('div', { class: 'more-note' }, t('mod.hint')),
  ];
}

// A grant is written as the server reads it: "operator", or
// "operator@production/payments+staging/*", where "registry:team-a" is a
// project of the image registry.
function parseGrantText(text) {
  const [role, scopeText] = String(text).split('@');
  const scopes = scopeText ? scopeText.split('+').map(s => {
    if (s.startsWith('registry:')) return { project: s.slice('registry:'.length) };
    const [cluster, namespace] = s.split('/');
    return { cluster, namespace: namespace || '*' };
  }) : [];
  return { role, scopes };
}
function scopeText(s) {
  return s.project ? t('admin.registryScope') + ': ' + s.project : s.cluster + '/' + s.namespace;
}
function grantRole(grants, cluster, ns) {
  let best = 0;
  for (const text of grants || []) {
    const g = parseGrantText(text);
    const r = RANK[g.role] || 0;
    // The image registry's scopes (s.project) reach no cluster.
    if (r > best && (!g.scopes.length || g.scopes.some(s => !s.project && nameMatches(s.cluster, cluster) &&
      (ns ? nameMatches(s.namespace, ns) : s.namespace === '*')))) best = r;
  }
  return best;
}
const ROLE_OF_RANK = Object.fromEntries(Object.entries(RANK).map(([k, v]) => [v, k]));

function grantChip(text) {
  const g = parseGrantText(text);
  const where = g.scopes.length ? g.scopes.map(scopeText).join(', ') : t('admin.everywhere');
  return h('span', { class: 'label-chip grant-chip role-' + g.role, title: text }, h('strong', null, t('role.' + g.role)), ' · ' + where);
}
function grantChips(grants) {
  return grants && grants.length ? h('div', { class: 'chips' }, grants.map(grantChip)) : h('span', { class: 'muted' }, '—');
}
function nameChips(names, max = 6) {
  if (!names || !names.length) return h('span', { class: 'muted' }, '—');
  return h('div', { class: 'chips' }, names.slice(0, max).map(n => h('span', { class: 'label-chip' }, n)),
    names.length > max ? h('span', { class: 'muted' }, '+' + (names.length - max)) : null);
}
function directoryName(dn) {
  const first = String(dn).split(',')[0];
  return first.includes('=') ? first.split('=').slice(1).join('=').trim() : dn;
}

function renderUsers(data) {
  const v = state.view;
  const body = v === 'groups' ? renderGroupsTab(data)
    : v === 'access' ? renderAccessTab(data)
      : v === 'sessions' ? renderSessionsTab(data)
        : v === 'adminlog' ? renderAudit((data.audit || []).filter(e => ADMIN_ACTIONS.has(e.action)))
          : renderUsersTab(data);
  return [data.where ? null : h('div', { class: 'banner' }, t('mailNotKept')), body];
}

// ------------------------------------------------ users

function renderUsersTab(data) {
  const { users, fixed, directory, directoryRules } = data;
  const words = wordsOf(state.q);
  const rows = users.filter(u => matches(words, [u.name, u.fullName, u.email, u.by, ...(u.grants || []), ...(u.groups || [])]));
  return [
    h('section', { class: 'panel' },
      h('div', { class: 'db-list-head' }, h('span', { class: 'muted small-text' }, t('usersHint')), h('span', { class: 'grow' }),
        button('+ ' + t('userAdd'), () => userDialog(data), 'primary')),
      rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
        h('thead', null, h('tr', null, ['userName', 'admin.status', 'userRole', 'admin.ownGrants', 'admin.groups', 'userChanged'].map(k => h('th', null, t(k))), h('th'))),
        h('tbody', null, rows.map(u => h('tr', { class: u.disabled ? 'muted-row' : null },
          h('td', null, h('strong', null, u.name),
            u.fullName ? h('div', { class: 'muted small-text' }, u.fullName) : null,
            u.email ? h('div', { class: 'muted small-text' }, u.email) : null),
          h('td', null, u.disabled ? pill(t('admin.disabled'), 'bad') : pill(t('admin.enabled'), 'ok')),
          h('td', null, u.role && u.role !== 'none' ? t('role.' + u.role) : h('span', { class: 'status-bad' }, t('admin.noAccess'))),
          h('td', null, grantChips(u.grants)),
          h('td', null, nameChips(u.groups)),
          h('td', null, u.changed && when(u.changed) ? [age(u.changed), u.changedBy ? h('span', { class: 'muted' }, ' · ' + u.changedBy) : null]
            : [u.created ? age(u.created) : '—', u.by ? h('span', { class: 'muted' }, ' · ' + u.by) : null]),
          h('td', { class: 'actions-cell' },
            button(t('edit'), () => userDialog(data, u)),
            button(t('admin.access'), () => accessDialog(data, { kind: 'user', name: u.name })),
            selfLocked(button(t(u.disabled ? 'admin.enable' : 'admin.disable'), () => toggleUser(u)), u),
            selfLocked(button(t('dsRemove'), () => removeUser(u), 'danger'), u)))))))
        : h('div', { class: 'empty-note' }, users.length ? t('noMatch') : t('usersNone'))),
    fixed.length ? panel(t('usersFixed'), [
      h('div', { class: 'db-list-head' }, h('span', { class: 'muted small-text' }, t('usersFixedHint'))),
      h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
        h('thead', null, h('tr', null, ['userName', 'userRole', 'admin.ownGrants', 'admin.groups'].map(k => h('th', null, t(k))), h('th'))),
        h('tbody', null, fixed.map(u => h('tr', null,
          h('td', null, h('strong', null, u.name)), h('td', null, t('role.' + u.role)),
          h('td', null, grantChips(u.grants)), h('td', null, nameChips(u.groups)),
          h('td', { class: 'actions-cell' }, button(t('admin.access'), () => accessDialog(data, { kind: 'fixed', name: u.name })))))))),
    ]) : null,
    directory ? panel(t('admin.directory'), [
      h('div', { class: 'db-list-head' }, h('span', { class: 'muted small-text' }, t('usersDirectory'))),
      directoryRules.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
        h('thead', null, h('tr', null, h('th', null, t('admin.directoryGroup')), h('th', null, t('userGrant')))),
        h('tbody', null, directoryRules.map(r => h('tr', null, h('td', null, mono(r.group)), h('td', null, grantChip(r.grant)))))))
        : h('div', { class: 'empty-note' }, t('admin.noRules')),
      h('div', { class: 'muted small-text panel-foot' }, t('admin.directoryMapHint')),
    ]) : null,
  ];
}

// grantsEditor edits grants a row at a time: a role, a cluster and a
// namespace, either of which may be * or end in * ("team-*").
const namespaceCache = new Map();
async function clusterNamespaces(cluster) {
  if (!cluster || cluster.includes('*')) return [];
  const had = namespaceCache.get(cluster);
  if (had && Date.now() - had.at < METRICS_MS) return had.names;
  const names = api('clusters/' + enc(cluster) + '/namespaces').then(list => (list || []).map(n => n.name).sort())
    .catch(() => {
      // Asked for again next time.
      namespaceCache.delete(cluster);
      return [];
    });
  namespaceCache.set(cluster, { at: Date.now(), names });
  return names;
}
// namespacesOf are the namespaces of every cluster a pattern names.
async function namespacesOf(pattern) {
  const clusters = (state.clusters || []).map(c => c.name).filter(c => nameMatches(pattern, c));
  return [...new Set((await Promise.all(clusters.map(clusterNamespaces))).flat())].sort();
}

// scopePicker picks a cluster or a namespace: all of them (*), one from a
// list that can change (setNames), or a pattern typed in ("team-*").
const TYPED = '\u0001typed';
function scopePicker(value, label, allLabel, onchange) {
  let current = value || '*';
  let typing = false; // chosen, not only for want of the name in the list
  const sel = h('select', { 'aria-label': label });
  const text = h('input', { type: 'text', class: 'mono', 'aria-label': label, placeholder: 'team-*', spellcheck: 'false', autocomplete: 'off' });
  const el = h('span', { class: 'scope-pick' }, sel, text);
  el.read = () => sel.value === TYPED ? text.value.trim() || '*' : sel.value;
  el.setNames = names => {
    const list = [...new Set(names)];
    fill(sel, h('option', { value: '*' }, allLabel), list.map(n => h('option', { value: n }, n)), h('option', { value: TYPED }, t('admin.typePattern')));
    const listed = !typing && (current === '*' || list.includes(current));
    sel.value = listed ? current : TYPED;
    if (!listed && !typing) text.value = current;
    text.hidden = listed;
  };
  const changed = () => {
    current = el.read();
    if (onchange) onchange();
  };
  sel.addEventListener('change', () => {
    typing = sel.value === TYPED;
    text.hidden = !typing;
    if (!text.hidden) text.focus();
    changed();
  });
  text.addEventListener('input', changed);
  el.setNames([]);
  return el;
}

function grantsEditor(grants) {
  // Clusters' and namespaces' grants, and the image registry's projects'.
  const rows = h('div', { class: 'grant-rows' });
  const regRows = h('div', { class: 'grant-rows' });
  const empty = h('div', { class: 'empty-note' }, t('admin.noGrants'));
  const regEmpty = h('div', { class: 'empty-note' }, t('admin.noRegistryGrants'));
  const sync = () => { empty.hidden = rows.children.length > 0; regEmpty.hidden = regRows.children.length > 0; };
  function addRow(role = 'viewer', cluster = '*', ns = '*') {
    const roleSel = h('select', { 'aria-label': t('userRole') }, ['viewer', 'operator', 'admin'].map(r => h('option', { value: r, selected: r === role }, t('role.' + r))));
    // The namespaces offered are those of the cluster picked; the last
    // answer to arrive must be the one asked last.
    let asked = 0;
    const loadNs = async () => {
      const mine = ++asked;
      const names = await namespacesOf(c.read());
      if (mine === asked) n.setNames(names);
    };
    const c = scopePicker(cluster, t('cluster'), t('admin.allClusters'), loadNs);
    c.setNames((state.clusters || []).map(x => x.name));
    const n = scopePicker(ns, t('namespace'), t('allNamespaces') + ' (*)');
    loadNs();
    const row = h('div', { class: 'grant-row' }, roleSel, c, h('span', { class: 'muted' }, '/'), n,
      h('button', { type: 'button', class: 'btn', title: t('dsRemove'), onclick: () => { row.remove(); sync(); } }, '✕'));
    row.read = () => ({ role: roleSel.value, cluster: c.read(), ns: n.read() });
    rows.append(row);
    sync();
    return row;
  }
  // A project of the image registry: viewers pull, operators push and
  // delete, admins run the project.
  function addRegistryRow(role = 'viewer', project = '*') {
    const roleSel = h('select', { 'aria-label': t('userRole') }, ['viewer', 'operator', 'admin'].map(r => h('option', { value: r, selected: r === role }, t('admin.regRole.' + r))));
    const pick = scopePicker(project, t('regproject'), t('admin.allProjects'));
    registryProjects().then(names => pick.setNames(names));
    const row = h('div', { class: 'grant-row reg-grant' }, roleSel, h('span', { class: 'muted' }, t('regproject') + ':'), pick,
      h('button', { type: 'button', class: 'btn', title: t('dsRemove'), onclick: () => { row.remove(); sync(); } }, '✕'));
    row.read = () => ({ role: roleSel.value, project: pick.read() });
    regRows.append(row);
    sync();
    return row;
  }
  for (const text of grants || []) {
    const g = parseGrantText(text);
    if (!g.scopes.length) addRow(g.role);
    else for (const s of g.scopes) {
      if (s.project) addRegistryRow(g.role, s.project);
      else addRow(g.role, s.cluster, s.namespace);
    }
  }
  sync();
  // The registry's part is there with a registry, or with grants of it.
  const registry = (state.me && state.me.registry) || regRows.children.length > 0;
  const box = h('div', { class: 'grants-editor' },
    h('div', { class: 'grant-section' }, h('div', { class: 'grant-section-head' }, t('admin.clusterGrants')), rows, empty,
      h('div', { class: 'grant-add' },
        button('+ ' + t('admin.addGrant'), () => addRow().querySelector('.scope-pick select').focus()),
        button(t('admin.addEverywhere'), () => addRow('viewer', '*', '*'))),
      registry ? h('div', { class: 'muted small-text' }, t('admin.everywhereNote')) : null),
    registry ? h('div', { class: 'grant-section' }, h('div', { class: 'grant-section-head' }, t('admin.registryGrants')),
      h('div', { class: 'muted small-text' }, t('admin.registryGrantsHelp')), regRows, regEmpty,
      h('div', { class: 'grant-add' },
        button('+ ' + t('admin.addRegistry'), () => addRegistryRow().querySelector('.scope-pick select').focus()))) : null);
  const pattern = /^(\*|[A-Za-z0-9][A-Za-z0-9._-]*\*?)$/;
  // value returns the grants as the server reads them, or throws a reason.
  box.value = () => [...rows.children, ...regRows.children].map(r => {
    const { role, cluster, ns, project } = r.read();
    if (project !== undefined) {
      if (!pattern.test(project)) throw new Error(t('admin.badProject', project));
      return role + '@registry:' + project;
    }
    if (!pattern.test(cluster) || !pattern.test(ns)) throw new Error(t('admin.badScope', cluster + '/' + ns));
    return cluster === '*' && ns === '*' ? role : role + '@' + cluster + '/' + ns;
  });
  return box;
}

// registryProjects are the names of the image registry's projects, for
// the grant editor; none when the registry is not set up.
async function registryProjects() {
  if (!state.me || !state.me.registry) return [];
  try {
    return ((await api('registry/projects')) || []).map(p => p.name);
  } catch {
    return [];
  }
}

// checkList picks some of a list of names.
function checkList(names, picked, help) {
  const set = new Set((picked || []).map(x => x.toLowerCase()));
  const boxes = names.map(n => {
    const cb = h('input', { type: 'checkbox', value: n, checked: set.has(n.toLowerCase()) });
    return h('label', { class: 'check-item' }, cb, ' ', n);
  });
  const el = h('div', { class: 'check-list' }, boxes.length ? boxes : h('span', { class: 'muted small-text' }, help || '—'));
  el.value = () => boxes.map(b => b.querySelector('input')).filter(cb => cb.checked).map(cb => cb.value);
  return el;
}

// selfLocked turns off a control that would disable or remove the signed-in
// admin's own account, which the server refuses too.
function selfLocked(el, u) {
  if (u && state.me && u.name.toLowerCase() === state.me.name.toLowerCase()) {
    el.disabled = true;
    el.title = t('admin.notYourself');
  }
  return el;
}

// grantKeys spells grants one scope each, so that "operator@a/x+b/*" and the
// rows the editor makes of it compare equal, and so does their order.
function grantKeys(grants) {
  return [...new Set((grants || []).flatMap(text => {
    const g = parseGrantText(text);
    return g.scopes.length ? g.scopes.map(s => g.role + '@' + (s.project ? 'registry:' + s.project : s.cluster + '/' + s.namespace)) : [g.role + '@*/*'];
  }))].sort();
}
function sameNames(a, b) {
  const norm = xs => [...new Set((xs || []).map(x => x.toLowerCase()))].sort().join('\n');
  return norm(a) === norm(b);
}

// userDialog adds a user, or changes one. Saving ends the person's open
// sessions, so a change that changes nothing is not sent.
function userDialog(data, u) {
  const name = h('input', { type: 'text', maxlength: '64', autocomplete: 'off', spellcheck: 'false', value: u ? u.name : '', disabled: !!u });
  const fullName = h('input', { type: 'text', maxlength: '100', autocomplete: 'off', value: u ? u.fullName || '' : '' });
  const email = h('input', { type: 'text', maxlength: '254', autocomplete: 'off', spellcheck: 'false', value: u ? u.email || '' : '' });
  const grants = grantsEditor(u ? u.grants : ['viewer']);
  const groups = checkList(data.groups.map(g => g.name), u ? u.groups : [], t('admin.noGroupsYet'));
  const disabled = selfLocked(h('input', { type: 'checkbox', checked: !!(u && u.disabled) }), u);
  const pass = h('input', { type: 'password', autocomplete: 'new-password', required: !u });
  const again = h('input', { type: 'password', autocomplete: 'new-password', required: !u });
  const note = formNote();
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      if (pass.value !== again.value) {
        note.say(t('userPasswordsDiffer'), 'bad');
        return;
      }
      let body;
      try {
        body = { fullName: fullName.value.trim(), email: email.value.trim(), grants: grants.value(), groups: groups.value(), disabled: disabled.checked };
      } catch (err) {
        note.say(err.message, 'bad');
        return;
      }
      if (pass.value) body.password = pass.value;
      try {
        if (u) {
          const same = body.fullName === (u.fullName || '') && body.email === (u.email || '') && body.disabled === !!u.disabled &&
            grantKeys(body.grants).join('\n') === grantKeys(u.grants).join('\n') && sameNames(body.groups, u.groups);
          if (!body.password && same) {
            close();
            return;
          }
          await api('users/' + enc(u.name), { method: 'PUT', body });
          toast(t('userSaved'));
        } else {
          body.name = name.value.trim();
          await api('users', { method: 'POST', body });
          toast(t('userAdded'));
        }
        close();
        refresh();
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
      }
    },
  }, h('h2', null, t(u ? 'userEdit' : 'userAdd')),
  h('div', { class: 'field-row' }, dialogField(t('userName'), name), dialogField(t('admin.fullName'), fullName)),
  dialogField(t('admin.email'), email),
  dialogField(t('admin.ownGrants'), grants, t('admin.grantsHelp')),
  dialogField(t('admin.groups'), groups, t('admin.groupsHelp')),
  h('div', { class: 'field-row' },
    dialogField(t('password'), pass, u ? t('userPasswordKeep') : t('userPasswordHelp')),
    dialogField(t('userPasswordAgain'), again)),
  h('label', { class: 'check-item' }, disabled, ' ', t('admin.disabledHelp')),
  u ? h('div', { class: 'muted small-text' }, t('admin.saveEndsSessions')) : null,
  note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), h('button', { type: 'submit', class: 'btn primary' }, t(u ? 'save' : 'userAdd'))));
  const close = modal(form);
  (u ? fullName : name).focus();
}

async function toggleUser(u) {
  const off = !u.disabled;
  const ok = await ask({ title: t(off ? 'admin.disable' : 'admin.enable'), message: t(off ? 'admin.disableConfirm' : 'admin.enableConfirm', u.name),
    confirm: t(off ? 'admin.disable' : 'admin.enable'), danger: off });
  if (!ok) return;
  try {
    await api('users/' + enc(u.name), { method: 'PUT', body: { disabled: off } });
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  toast(t(off ? 'admin.disabledDone' : 'admin.enabledDone', u.name));
  refresh();
}

async function removeUser(u) {
  const ok = await ask({ title: t('userRemoveTitle'), message: t('userRemoveConfirm', u.name), confirm: t('dsRemove'), danger: true });
  if (!ok) return;
  try {
    await api('users/' + enc(u.name), { method: 'DELETE' });
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  toast(t('userRemoved'));
  refresh();
}

// ------------------------------------------------ groups

function renderGroupsTab(data) {
  const words = wordsOf(state.q);
  const rows = data.groups.filter(g => matches(words, [g.name, g.description, ...g.grants, ...g.members, ...g.directory]));
  return h('section', { class: 'panel' },
    h('div', { class: 'db-list-head' }, h('span', { class: 'muted small-text' }, t('admin.groupsHint')), h('span', { class: 'grow' }),
      button('+ ' + t('admin.groupAdd'), () => groupDialog(data), 'primary')),
    rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
      h('thead', null, h('tr', null, ['admin.group', 'admin.grants', 'admin.members', 'admin.directoryGroups', 'userChanged'].map(k => h('th', null, t(k))), h('th'))),
      h('tbody', null, rows.map(g => h('tr', null,
        h('td', null, h('strong', null, g.name), g.description ? h('div', { class: 'muted small-text' }, g.description) : null),
        h('td', null, grantChips(g.grants)),
        h('td', null, nameChips(g.members)),
        h('td', null, g.directory.length ? nameChips(g.directory.map(directoryName)) : h('span', { class: 'muted' }, '—')),
        h('td', null, g.changed && when(g.changed) ? [age(g.changed), g.changedBy ? h('span', { class: 'muted' }, ' · ' + g.changedBy) : null]
          : [g.created ? age(g.created) : '—', g.by ? h('span', { class: 'muted' }, ' · ' + g.by) : null]),
        h('td', { class: 'actions-cell' },
          button(t('edit'), () => groupDialog(data, g)),
          button(t('admin.access'), () => accessDialog(data, { kind: 'group', name: g.name })),
          button(t('dsRemove'), () => removeGroup(g), 'danger')))))))
      : h('div', { class: 'empty-note' }, data.groups.length ? t('noMatch') : t('admin.groupsNone')));
}

function splitList(text) {
  return String(text).split(/[\n,;]+/).map(x => x.trim()).filter(Boolean);
}

// groupDialog adds a group, or changes one. Saving ends the open sessions
// of everyone it reaches, so a change that changes nothing is not sent.
function groupDialog(data, g) {
  // Users of KARTAL_USERS with a token get nothing from groups.
  const known = [...data.users.map(u => u.name), ...data.fixed.filter(u => u.password).map(u => u.name)];
  const knownSet = new Set(known.map(x => x.toLowerCase()));
  const name = h('input', { type: 'text', maxlength: '64', autocomplete: 'off', value: g ? g.name : '', disabled: !!g });
  const description = h('input', { type: 'text', maxlength: '300', autocomplete: 'off', value: g ? g.description || '' : '' });
  const grants = grantsEditor(g ? g.grants : ['viewer']);
  const members = checkList(known, g ? g.members : [], t('admin.noUsersYet'));
  const others = h('textarea', { rows: '2', spellcheck: 'false', placeholder: 'ahmet.yilmaz, mehmet.kaya' },
    (g ? g.members.filter(m => !knownSet.has(m.toLowerCase())) : []).join('\n'));
  const dir = h('textarea', { rows: '3', spellcheck: 'false', placeholder: 'K8s-Operators\nCN=Payments,OU=Groups,DC=example,DC=org' },
    (g ? g.directory : []).join('\n'));
  const note = formNote();
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      let body;
      try {
        body = { description: description.value.trim(), grants: grants.value(), members: [...members.value(), ...splitList(others.value)],
          directory: dir.value.split('\n').map(x => x.trim()).filter(Boolean) };
      } catch (err) {
        note.say(err.message, 'bad');
        return;
      }
      try {
        if (g) {
          if (body.description === (g.description || '') && grantKeys(body.grants).join('\n') === grantKeys(g.grants).join('\n') &&
            sameNames(body.members, g.members) && sameNames(body.directory, g.directory)) {
            close();
            return;
          }
          await api('groups/' + enc(g.name), { method: 'PUT', body });
          toast(t('admin.groupSaved'));
        } else {
          body.name = name.value.trim();
          await api('groups', { method: 'POST', body });
          toast(t('admin.groupAdded'));
        }
        close();
        refresh();
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
      }
    },
  }, h('h2', null, t(g ? 'admin.groupEdit' : 'admin.groupAdd')),
  h('div', { class: 'field-row' }, dialogField(t('admin.group'), name), dialogField(t('admin.description'), description)),
  dialogField(t('admin.grants'), grants, t('admin.grantsHelp')),
  dialogField(t('admin.members'), members),
  dialogField(t('admin.otherMembers'), others, t('admin.otherMembersHelp')),
  data.directory || (g && g.directory.length) ? dialogField(t('admin.directoryGroups'), dir, t('admin.directoryGroupsHelp')) : null,
  h('div', { class: 'muted small-text' }, t('admin.groupSaveEndsSessions')),
  note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), h('button', { type: 'submit', class: 'btn primary' }, t(g ? 'save' : 'admin.groupAdd'))));
  const close = modal(form);
  (g ? description : name).focus();
}

async function removeGroup(g) {
  const ok = await ask({ title: t('admin.groupRemoveTitle'), message: t('admin.groupRemoveConfirm', g.name), confirm: t('dsRemove'), danger: true });
  if (!ok) return;
  try {
    await api('groups/' + enc(g.name), { method: 'DELETE' });
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  toast(t('admin.groupRemoved'));
  refresh();
}

// ------------------------------------------------ access

// principals are everyone and everything that gives access: users of the
// UI and of the server's start (with what their groups give them), groups,
// the directory's rules and the directory groups mapped to groups.
function principals(data) {
  // The server says whose groups count: a token of KARTAL_USERS gets none.
  const groupGrants = names => data.groups.filter(g => (names || []).includes(g.name))
    .flatMap(g => g.grants.map(grant => ({ grant, from: t('admin.fromGroup', g.name) })));
  const out = [];
  for (const u of data.users) {
    out.push({ kind: 'user', name: u.name, disabled: u.disabled,
      sources: [...u.grants.map(grant => ({ grant, from: t('admin.fromOwn') })), ...groupGrants(u.groups)] });
  }
  for (const u of data.fixed) {
    out.push({ kind: 'fixed', name: u.name, sources: [...u.grants.map(grant => ({ grant, from: t('admin.fromStart') })), ...groupGrants(u.groups)] });
  }
  for (const g of data.groups) {
    out.push({ kind: 'group', name: g.name, sources: g.grants.map(grant => ({ grant, from: t('admin.fromGroup', g.name) })) });
  }
  for (const r of data.directoryRules || []) {
    out.push({ kind: 'rule', name: r.group, sources: [{ grant: r.grant, from: 'KARTAL_LDAP_GROUPS' }] });
  }
  for (const g of data.groups) {
    for (const d of g.directory) {
      out.push({ kind: 'dirgroup', name: d, sources: g.grants.map(grant => ({ grant, from: t('admin.fromGroup', g.name) })) });
    }
  }
  return out;
}

let accessCluster = '';
let accessNs = '';
let accessKind = 'cluster';
let accessProject = '';
function renderAccessTab(data) {
  const registry = !!(state.me && state.me.registry);
  const kinds = registry ? h('label', { class: 'field' }, h('span', null, t('admin.accessWhat')),
    h('select', { onchange: e => { accessKind = e.target.value; renderContent(); } },
      ['cluster', 'registry'].map(k => h('option', { value: k, selected: accessKind === k }, t(k === 'cluster' ? 'admin.accessClusterOpt' : 'admin.accessProjectOpt'))))) : null;
  if (registry && accessKind === 'registry') return renderProjectAccess(kinds);
  const clusters = (state.clusters || []).map(c => c.name);
  if (!accessCluster || !clusters.includes(accessCluster)) accessCluster = state.cluster || clusters[0] || '';
  const results = h('div');
  const nsList = h('datalist', { id: 'access-ns' });
  const clusterSel = h('select', { onchange: () => { accessCluster = clusterSel.value; draw(); fillNs(); } },
    clusters.map(c => h('option', { value: c, selected: c === accessCluster }, c)));
  const nsInput = h('input', { type: 'text', class: 'mono', 'data-keep': 'access-ns', list: 'access-ns', value: accessNs, placeholder: t('admin.wholeCluster'),
    spellcheck: 'false', autocomplete: 'off', oninput: () => { accessNs = nsInput.value.trim(); draw(); } });
  const fillNs = async () => fill(nsList, (await clusterNamespaces(accessCluster)).map(x => h('option', { value: x })));
  function draw() {
    const words = wordsOf(state.q);
    const rows = principals(data).map(p => {
      const role = grantRole(p.sources.map(s => s.grant), accessCluster, accessNs);
      const from = p.sources.filter(s => grantRole([s.grant], accessCluster, accessNs) === role && role > 0);
      return { p, role, from };
    }).filter(x => x.role > 0 && matches(words, [x.p.name, ...x.from.map(f => f.from)]))
      .sort((a, b) => b.role - a.role || a.p.kind.localeCompare(b.p.kind) || a.p.name.localeCompare(b.p.name));
    fill(results, rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
      h('thead', null, h('tr', null, h('th', null, t('admin.who')), h('th', null, t('admin.kind')), h('th', null, t('userRole')), h('th', null, t('admin.because')))),
      h('tbody', null, rows.map(({ p, role, from }) => h('tr', { class: p.disabled ? 'muted-row' : null },
        h('td', null, h('strong', null, p.kind === 'dirgroup' ? directoryName(p.name) : p.name), p.disabled ? h('span', { class: 'muted' }, ' · ' + t('admin.disabled')) : null),
        h('td', null, h('span', { class: 'label-chip' }, t('admin.kind.' + p.kind))),
        h('td', null, h('span', { class: 'role-badge role-' + ROLE_OF_RANK[role] }, t('role.' + ROLE_OF_RANK[role]))),
        h('td', null, h('div', { class: 'chips' }, from.map(f => h('span', { class: 'muted small-text' }, f.from + ': ', grantChip(f.grant))))))))))
      : h('div', { class: 'empty-note' }, t('admin.nobodyHere')));
  }
  draw();
  fillNs();
  return h('section', { class: 'panel' },
    h('div', { class: 'db-list-head' }, h('span', { class: 'muted small-text' }, t('admin.accessHint'))),
    h('div', { class: 'access-pick' }, kinds,
      h('label', { class: 'field' }, h('span', null, t('cluster')), clusterSel),
      h('label', { class: 'field' }, h('span', null, t('namespace')), nsInput, nsList)),
    results,
    h('div', { class: 'muted small-text panel-foot' }, t('admin.accessNote')));
}

// renderProjectAccess shows who may do what in a project of the image
// registry, and why, as the project's members page does.
function renderProjectAccess(kinds) {
  const results = h('div', null, h('div', { class: 'empty-note' }, t('loading')));
  const sel = h('select', { onchange: () => { accessProject = sel.value; load(); } });
  async function load() {
    const project = accessProject;
    if (!project) {
      fill(results, h('div', { class: 'empty-note' }, t('reg.members.noProjects')));
      return;
    }
    let table;
    try {
      const a = await api('registry/projects/' + enc(project) + '/members');
      table = membersTable(regUI, a.members);
    } catch (e) {
      if (e.status === 401) return;
      table = h('div', { class: 'empty-note status-bad' }, e.message);
    }
    // Another project picked meanwhile has an answer of its own.
    if (project === accessProject) fill(results, table);
  }
  registryProjects().then(names => {
    if (!names.includes(accessProject)) accessProject = names[0] || '';
    fill(sel, names.map(n => h('option', { value: n, selected: n === accessProject }, n)));
    load();
  });
  return h('section', { class: 'panel' },
    h('div', { class: 'db-list-head' }, h('span', { class: 'muted small-text' }, t('admin.accessProjectHint'))),
    h('div', { class: 'access-pick' }, kinds, h('label', { class: 'field' }, h('span', null, t('regproject')), sel)),
    results);
}

// accessDialog shows where someone or a group may do what, and why.
function accessDialog(data, { kind, name }) {
  const p = principals(data).find(x => x.kind === kind && x.name === name);
  const sources = p ? p.sources : [];
  const clusters = (state.clusters || []).map(c => c.name);
  const table = h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
    h('thead', null, h('tr', null, h('th', null, t('admin.because')), h('th', null, t('userGrant')))),
    h('tbody', null, sources.length ? sources.map(s => h('tr', null, h('td', null, s.from), h('td', null, grantChip(s.grant))))
      : h('tr', null, h('td', { colspan: '2', class: 'empty-note' }, t('admin.noAccess'))))));
  const perCluster = clusters.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
    h('thead', null, h('tr', null, h('th', null, t('cluster')), h('th', null, t('admin.wholeCluster')), h('th', null, t('admin.somewhere')))),
    h('tbody', null, clusters.map(c => {
      const grants = sources.map(s => s.grant);
      const whole = grantRole(grants, c, '');
      const some = Math.max(whole, ...grants.map(text => {
        const g = parseGrantText(text);
        return !g.scopes.length || g.scopes.some(s => !s.project && nameMatches(s.cluster, c)) ? RANK[g.role] || 0 : 0;
      }), 0);
      const cell = r => r ? t('role.' + ROLE_OF_RANK[r]) : h('span', { class: 'muted' }, '—');
      return h('tr', null, h('td', null, c), h('td', null, cell(whole)), h('td', null, cell(some)));
    })))) : null;
  const form = h('div', { class: 'dialog wide' },
    h('h2', null, t('admin.accessOf', name)),
    table, perCluster,
    kind === 'user' || kind === 'fixed' ? h('div', { class: 'muted small-text' }, t('admin.accessDirectoryNote')) : null,
    h('div', { class: 'dialog-actions' }, button(t('close'), () => close(), 'primary')));
  const close = modal(form);
}

// ------------------------------------------------ sessions

function renderSessionsTab(data) {
  const { sessions, you } = data.sessions || { sessions: [], you: '' };
  const words = wordsOf(state.q);
  const rows = sessions.filter(s => matches(words, [s.user, s.role, ...s.grants]));
  return h('section', { class: 'panel' },
    h('div', { class: 'db-list-head' }, h('span', { class: 'muted small-text' }, t('admin.sessionsHint'))),
    rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
      h('thead', null, h('tr', null, ['admin.who', 'userRole', 'admin.grants', 'admin.signedInWith', 'admin.started', 'admin.expires'].map(k => h('th', null, t(k))), h('th'))),
      h('tbody', null, rows.map(s => h('tr', null,
        h('td', null, h('strong', null, s.user), s.id === you ? h('span', { class: 'label-chip you-chip' }, t('admin.you')) : null),
        h('td', null, t('role.' + s.role)),
        h('td', null, grantChips(s.grants)),
        h('td', null, t(s.directory ? 'admin.viaDirectory' : 'admin.viaPassword')),
        h('td', null, age(s.created)),
        h('td', null, new Date(s.expires).toLocaleString()),
        h('td', { class: 'actions-cell' }, button(t('admin.endSession'), () => endSession(s, s.id === you), 'danger')))))))
      : h('div', { class: 'empty-note' }, sessions.length ? t('noMatch') : t('admin.sessionsNone')));
}

async function endSession(s, mine) {
  const ok = await ask({ title: t('admin.endSession'), message: t(mine ? 'admin.endOwnConfirm' : 'admin.endConfirm', s.user),
    confirm: t('admin.endSession'), danger: true });
  if (!ok) return;
  try {
    await api('sessions/' + enc(s.id), { method: 'DELETE' });
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  toast(t('admin.sessionEnded', s.user));
  refresh();
}

// ---------------------------------------------------------------- placement

// Placement checks that pods stay on the nodes meant for them: the nodes are
// grouped by one of their labels (env=test, env=prod...), each namespace
// should keep to one group, and workloads should say so in their node
// selector or affinity, or the scheduler may put them anywhere.
const PLACEMENT_KEY = 'kartal.placementKey';
const SYSTEM_LABEL = /^(kubernetes\.io\/|beta\.kubernetes\.io\/|node\.kubernetes\.io\/|node-role\.kubernetes\.io\/|feature\.node\.kubernetes\.io\/)/;
const NO_VALUE = '∅';

// placementKeys are the node labels worth grouping by: those that split the
// nodes, or mark some of them.
function placementKeys(nodes) {
  const values = {};
  const count = {};
  for (const n of nodes) {
    for (const [k, v] of Object.entries(n.labels || {})) {
      if (SYSTEM_LABEL.test(k)) continue;
      (values[k] = values[k] || new Set()).add(v);
      count[k] = (count[k] || 0) + 1;
    }
  }
  return Object.keys(values).filter(k => values[k].size >= 2 || count[k] < nodes.length)
    .sort((a, b) => count[b] - count[a] || values[a].size - values[b].size || a.localeCompare(b));
}

function bump(map, key, value) {
  const m = map[key] || (map[key] = {});
  m[value] = (m[value] || 0) + 1;
}
// mainOf is the value most of the counts fall on.
function mainOf(counts) {
  const top = Object.entries(counts || {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0];
  return top ? top[0] : undefined;
}

function placementOf(data, key) {
  const valueOf = new Map(data.nodes.map(n => [n.name, n.labels && key in n.labels ? n.labels[key] : NO_VALUE]));
  const byValue = {};
  for (const n of data.nodes) (byValue[valueOf.get(n.name)] = byValue[valueOf.get(n.name)] || []).push(n);
  const nsWhere = {};
  const wlWhere = {};
  for (const p of data.pods) {
    // DaemonSets belong on every node; finished pods hold no place.
    if (!p.node || p.phase === 'Succeeded' || p.phase === 'Failed' || (p.owner || '').startsWith('DaemonSet/')) continue;
    const v = valueOf.has(p.node) ? valueOf.get(p.node) : NO_VALUE;
    bump(nsWhere, p.namespace, v);
    if (p.owner) bump(wlWhere, p.namespace + '/' + p.owner, v);
  }
  const namespaces = Object.keys(nsWhere).sort().map(ns => ({ ns, where: nsWhere[ns], main: mainOf(nsWhere[ns]) }));
  const mainIn = Object.fromEntries(namespaces.map(x => [x.ns, x.main]));
  const workloads = data.workloads.filter(w => w.kind !== 'DaemonSet').map(w => {
    const where = wlWhere[w.namespace + '/' + w.kind + '/' + w.name] || {};
    const pinned = w.nodeSelector && key in w.nodeSelector ? key + '=' + w.nodeSelector[key]
      : (w.nodeAffinity || []).includes(key) ? 'affinity' : '';
    const main = mainIn[w.namespace];
    const off = Object.entries(where).filter(([v]) => v !== main).reduce((n, [, c]) => n + c, 0);
    return { w, where, pinned, off, main };
  });
  return { byValue, namespaces, workloads };
}

function whereChips(where, main) {
  return h('div', { class: 'chips' }, Object.entries(where).sort((a, b) => b[1] - a[1]).map(([v, n]) =>
    h('span', { class: 'label-chip' + (main != null && v !== main ? ' off' : '') }, v, h('span', { class: 'muted' }, ' × ' + n))));
}

function renderPlacement(data) {
  const keys = placementKeys(data.nodes);
  if (!keys.length) return emptyState(t('placeNoKeys'));
  const saved = state.placeKey || readStore('localStorage', PLACEMENT_KEY);
  const key = keys.includes(saved) ? saved : keys[0];
  const { byValue, namespaces, workloads } = placementOf(data, key);
  const words = wordsOf(state.q);
  const system = ns => /^kube-/.test(ns);
  const showSystem = !!state.placeSystem;
  const onlyProblems = state.placeAll !== true;
  const nsRows = namespaces.filter(x => (showSystem || !system(x.ns)) && (!onlyProblems || Object.keys(x.where).length > 1) && matches(words, [x.ns]));
  const wlRows = workloads.filter(x => (showSystem || !system(x.w.namespace)) && (!onlyProblems || x.off || !x.pinned) &&
    matches(words, [x.w.namespace, x.w.name, x.pinned])).sort((a, b) => b.off - a.off || a.w.namespace.localeCompare(b.w.namespace) || a.w.name.localeCompare(b.w.name));
  const select = h('select', {
    'aria-label': t('placeKey'),
    onchange: e => {
      state.placeKey = e.target.value;
      writeStore('localStorage', PLACEMENT_KEY, e.target.value);
      renderContent();
    },
  }, keys.map(k => h('option', { value: k, selected: k === key }, k)));
  const toggle = (label, on, flip) => h('button', { type: 'button', class: on ? 'chip active' : 'chip', onclick: () => { flip(); renderContent(); } }, label);
  const mixed = namespaces.filter(x => !system(x.ns) && Object.keys(x.where).length > 1).length;
  const off = workloads.filter(x => !system(x.w.namespace) && x.off).length;
  const loose = workloads.filter(x => !system(x.w.namespace) && !x.pinned).length;
  return [
    h('section', { class: 'panel' },
      h('div', { class: 'db-list-head' },
        h('label', { class: 'inline-field' }, h('span', { class: 'muted' }, t('placeKey')), select),
        toggle('⚠ ' + t('problemsOnly'), onlyProblems, () => { state.placeAll = onlyProblems; }),
        toggle(t('placeSystem'), showSystem, () => { state.placeSystem = !showSystem; }),
        h('span', { class: 'grow' }),
        h('span', { class: mixed || off ? 'status-bad' : 'status-ok' }, t('placeSummary', mixed, off)),
        loose ? h('span', { class: 'status-warn' }, ' · ' + t('placeLooseCount', loose)) : null),
      h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, t('placeHint', key)))),
      h('div', { class: 'place-groups' }, Object.keys(byValue).sort().map(v => h('div', { class: 'place-group' },
        h('div', null, h('strong', { class: 'mono' }, v === NO_VALUE ? t('placeNoLabel', key) : key + '=' + v),
          h('span', { class: 'muted' }, ' · ' + t('placeNodes', byValue[v].length))),
        h('div', { class: 'chips' }, byValue[v].map(n => h('span', { class: n.ready ? 'label-chip' : 'label-chip down', title: [n.internalIP, n.ready ? '' : t('notReady')].filter(Boolean).join(' · ') || null }, n.name))))))),
    panel(t('placeNamespaces'), nsRows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
      h('thead', null, h('tr', null, h('th', null, t('namespace')), h('th', null, t('placeWhere')), h('th', null, t('col.status')))),
      h('tbody', null, nsRows.map(x => h('tr', null,
        h('td', null, nsLink(x.ns)),
        h('td', null, whereChips(x.where, x.main)),
        h('td', null, Object.keys(x.where).length > 1 ? pill('⚠ ' + t('placeMixed'), 'bad') : pill('✓ ' + x.main, 'ok')))))))
      : h('div', { class: 'empty-note' }, onlyProblems ? t('placeNsFine') : t('noMatch'))),
    panel(t('workloads'), wlRows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
      h('thead', null, h('tr', null, h('th', null, t('namespace')), h('th', null, t('placeWorkload')), h('th', null, t('placeWhere')),
        h('th', null, t('placePinned')), h('th', null, t('col.status')))),
      h('tbody', null, wlRows.map(x => h('tr', null,
        h('td', null, nsLink(x.w.namespace)),
        h('td', null, nameLink(x.w.kind, x.w.namespace, x.w.name), h('span', { class: 'muted' }, ' ' + x.w.kind)),
        h('td', null, Object.keys(x.where).length ? whereChips(x.where, x.main) : h('span', { class: 'muted' }, '—')),
        h('td', null, x.pinned ? mono(x.pinned === 'affinity' ? t('placeAffinity') : x.pinned) : h('span', { class: 'status-warn' }, t('placeLoose'))),
        h('td', { class: 'small-text' }, x.off ? h('span', { class: 'status-bad' }, t('placeOff', x.off, x.main))
          : !x.pinned ? h('span', { class: 'status-warn' }, t('placeLooseHint', key)) : pill('✓', 'ok')))))))
      : h('div', { class: 'empty-note' }, onlyProblems ? t('placeWlFine') : t('noMatch'))),
  ];
}

// ---------------------------------------------------------------- network check

// A network check tries TCP connections to addresses from the agent's pod and
// from a short-lived pod on each node chosen. What the form holds lives here,
// across redraws.
const NETCHECK_KEY = 'kartal.netcheck.targets';
const nc = { targets: null, nodes: null, agent: true, run: null, poll: 0, cluster: '' };

function netcheckForm(nodes) {
  if (nc.cluster !== state.cluster) {
    // A check of the cluster before is not followed any more.
    Object.assign(nc, { nodes: null, run: null, cluster: state.cluster, poll: nc.poll + 1 });
  }
  if (!nc.targets) {
    nc.targets = h('textarea', { class: 'mono netcheck-targets', rows: '6', spellcheck: 'false', placeholder: 'db.example.org:5432\n10.0.0.5:1521' });
    nc.targets.value = readStore('localStorage', NETCHECK_KEY) || '';
  }
  if (!nc.nodes) nc.nodes = new Set();
  const keys = placementKeys(nodes);
  const key = keys[0];
  const groups = {};
  if (key) for (const n of nodes) if (n.labels && key in n.labels) (groups[n.labels[key]] = groups[n.labels[key]] || []).push(n.name);
  const box = (checked, label, onchange, title) => h('label', { class: 'check-chip', title: title || null },
    h('input', { type: 'checkbox', checked, onchange }), label);
  const pick = names => { nc.nodes = new Set(names); renderContent(); };
  return h('section', { class: 'panel' },
    h('div', { class: 'netcheck-form' },
      h('label', { class: 'field' }, h('span', null, t('ncTargets')), nc.targets, h('span', { class: 'muted small-text' }, t('ncTargetsHelp'))),
      h('div', { class: 'field' },
        h('span', null, t('ncFrom')),
        h('div', { class: 'chips' }, box(nc.agent, t('ncAgent'), e => { nc.agent = e.target.checked; })),
        h('div', { class: 'chips' },
          button(t('ncAllNodes'), () => pick(nodes.map(n => n.name)), 'small'),
          Object.keys(groups).sort().map(v => button(key + '=' + v, () => pick(groups[v]), 'small')),
          button(t('ncNoNodes'), () => pick([]), 'small')),
        h('div', { class: 'chips' }, nodes.map(n => box(nc.nodes.has(n.name), n.name, e => {
          if (e.target.checked) nc.nodes.add(n.name);
          else nc.nodes.delete(n.name);
        }, [n.internalIP, ...Object.entries(n.labels || {}).filter(([k]) => !SYSTEM_LABEL.test(k)).map(([k, v]) => k + '=' + v)].filter(Boolean).join('\n')))),
        h('span', { class: 'muted small-text' }, t('ncNodesHelp')))),
    h('div', { class: 'dialog-actions netcheck-actions' },
      nc.run && nc.run.text ? button(t('ncCopy'), () => copyText(nc.run.text())) : null,
      h('button', { type: 'button', class: 'btn primary', disabled: !!(nc.run && nc.run.busy), onclick: startNetCheck }, t('ncRun'))));
}

async function startNetCheck() {
  const targets = nc.targets.value.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
  writeStore('localStorage', NETCHECK_KEY, nc.targets.value);
  const nodes = [...nc.nodes].sort();
  if (!targets.length || (!nc.agent && !nodes.length)) {
    toast(t(targets.length ? 'ncChooseFrom' : 'ncNoTargets'), true);
    return;
  }
  const my = ++nc.poll;
  // The user may look at another cluster meanwhile.
  const base = clusterPath() + '/net-checks';
  const run = nc.run = { busy: true, targets, nodes, agent: nc.agent, started: null, status: null, error: '', since: Date.now() };
  const redraw = () => { if (state.view === 'netcheck') renderContent(); };
  renderContent();
  try {
    const started = await api(base, { method: 'POST', body: { targets, agent: nc.agent, nodes } });
    if (my !== nc.poll) return;
    run.started = started;
    // The agent wrote the targets in their usual spelling, without repeats.
    if (started.targets && started.targets.length) run.targets = started.targets;
    run.busy = !!started.id;
    redraw();
    let missed = 0;
    while (started.id && Date.now() - run.since < 180000) {
      await new Promise(r => setTimeout(r, 2000));
      if (my !== nc.poll) return;
      let st;
      try {
        st = await api(base + '/' + enc(started.id));
      } catch (e) {
        // One that fails for a moment is asked again: the check goes on.
        if (e.status === 401 || e.status === 404 || ++missed >= 5) throw e;
        continue;
      }
      if (my !== nc.poll) return;
      missed = 0;
      // Once done, the agent removes the pods: the last answer is kept.
      if (st.nodes.length || !run.status) run.status = st;
      if (st.done) break;
      redraw();
    }
  } catch (e) {
    if (e.status !== 401) run.error = e.message;
  }
  run.busy = false;
  if (my === nc.poll) redraw();
}

const REACH_TEXT = { ok: '✓', timeout: '✗', refused: '✗', dns: '?', unreachable: '✗', error: '✗' };

function reachCell(r) {
  if (!r) return h('td', { class: 'muted' }, '…');
  const text = r.result === 'ok' ? '✓ ' + r.millis + ' ms' : REACH_TEXT[r.result] + ' ' + t('nc.' + r.result);
  return h('td', { class: r.result === 'ok' ? 'status-ok' : r.result === 'refused' || r.result === 'dns' ? 'status-warn' : 'status-bad',
    title: [r.address, r.error].filter(Boolean).join('\n') || null }, text);
}

function netcheckResults() {
  const run = nc.run;
  if (!run) return null;
  const started = run.started || {};
  const byNode = Object.fromEntries(((run.status && run.status.nodes) || []).map(n => [n.node, n]));
  const errors = started.errors || {};
  const cols = [];
  if (run.agent) cols.push({ name: t('ncAgent'), results: started.agent, state: run.started ? 'done' : 'waiting' });
  for (const node of run.nodes) {
    const n = byNode[node];
    if (errors[node]) cols.push({ name: node, state: 'failed', detail: errors[node] });
    else if (n) cols.push({ name: node, state: n.state, detail: n.detail, results: n.results });
    else cols.push({ name: node, state: run.busy ? 'waiting' : 'failed', detail: run.busy ? '' : t('ncNoAnswer') });
  }
  const resultOf = (col, i) => (col.results || []).find(r => r.target === run.targets[i]) || (col.results || [])[i];
  // The results as text, for a message to the network team.
  run.text = () => [[t('ncTarget'), ...cols.map(c => c.name)].join('\t'),
    ...run.targets.map((target, i) => [target, ...cols.map(c => {
      const r = resultOf(c, i);
      return r ? (r.result === 'ok' ? 'ok ' + r.millis + 'ms' : r.result) : c.state === 'failed' ? '-' : '…';
    })].join('\t'))].join('\n');
  const waiting = cols.filter(c => c.state === 'waiting').length;
  return panel(t('ncResults'), [
    run.error ? h('div', { class: 'issue' }, h('div', { class: 'what status-bad' }, run.error)) : null,
    h('div', { class: 'table-wrap' }, h('table', { class: 'flat netcheck-matrix' },
      h('thead', null, h('tr', null, h('th', null, t('ncTarget')), cols.map(c => h('th', { title: c.detail || null },
        c.name, c.state === 'failed' ? h('div', { class: 'status-bad small-text' }, '✗ ' + (c.detail || t('failed'))) : null,
        c.state === 'waiting' && c.detail ? h('div', { class: 'muted small-text' }, c.detail) : null)))),
      h('tbody', null, run.targets.map((target, i) => h('tr', null, h('td', { class: 'mono' }, target),
        cols.map(c => c.state === 'failed' ? h('td', { class: 'muted' }, '—') : c.state === 'waiting' && !c.results ? h('td', { class: 'muted' }, '…') : reachCell(resultOf(c, i)))))))),
    h('div', { class: 'more-note' }, waiting ? t('ncWaiting', waiting) : t('ncLegend')),
  ]);
}

function renderNetCheck(data) {
  const off = !agentAllows('netcheck');
  // The results first: they set what "Copy as text" copies, which the form
  // offers.
  const results = netcheckResults();
  return [
    off ? h('div', { class: 'banner' }, t('ncOff')) : null,
    netcheckForm(data.nodes || []),
    results,
  ];
}

// ---------------------------------------------------------------- security scan

// A security scan (package posture, run by the cluster's agent) looks at how
// the workloads are set up, the secrets they keep in the open (masked before
// they leave the cluster), what is reachable from outside and what roles give
// to whom; the server keeps the latest report. It is for the admins of the
// whole cluster. The page's filters live here, across redraws; watching is
// the cluster whose running scan the page waits for.
const SEC_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const secUI = { cluster: '', sev: '', check: '', system: false, accepted: false, busy: false, watching: '' };

function secRank(severity) {
  const i = SEC_SEVERITIES.indexOf(severity);
  return i < 0 ? SEC_SEVERITIES.length : i;
}
function secKind(severity) {
  return secRank(severity) <= 1 ? 'bad' : severity === 'MEDIUM' ? 'warn' : 'idle';
}
// secCheckTitle says a check in the reader's language; one the page does not
// know (of an agent newer than it) by the title the agent gave.
function secCheckTitle(check, title) {
  if (STRINGS.en['appCheck.' + check]) return t('appCheck.' + check);
  return STRINGS.en['sec.' + check] ? t('sec.' + check) : title || check;
}
// secTitle says a finding: its check, and what the agent said of it beyond
// that, such as the kind of a secret.
function secTitle(f) {
  const en = STRINGS.en['sec.' + f.check];
  return secCheckTitle(f.check, f.title) + (en && f.title && f.title !== en ? ': ' + f.title : '');
}

// secWatch waits for the running scan of the cluster shown, asking how it
// goes every few seconds without what it found, and loads the report once
// it is done.
function secWatch(data) {
  const cluster = data.cluster;
  if (!data.running || secUI.watching === cluster) return;
  secUI.watching = cluster;
  const on = () => state.view === 'security' && state.cluster === cluster && secUI.watching === cluster;
  (async () => {
    try {
      while (on()) {
        await new Promise(r => setTimeout(r, 3000));
        if (!on()) return;
        let st;
        try {
          st = await api(clusterPath(cluster) + '/security?brief=true');
        } catch (e) {
          if (e.status === 401) return;
          continue;
        }
        if (!on()) return;
        if (!st.running) {
          secUI.watching = '';
          refresh();
          return;
        }
      }
    } finally {
      if (secUI.watching === cluster) secUI.watching = '';
    }
  })();
}

async function secScan() {
  const cluster = state.cluster;
  secUI.busy = true;
  renderContent();
  let st = null;
  try {
    st = await api(clusterPath(cluster) + '/security/scan', { method: 'POST' });
    toast(t('secStarted'));
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
  }
  secUI.busy = false;
  if (state.view !== 'security' || state.cluster !== cluster) return;
  // The answer is brief: the findings of the last report stay as they are
  // until the new one is in. A scan that ended at once is loaded whole.
  if (st && st.running && state.data) {
    const status = { ...st };
    delete status.findings;
    delete status.suppressions;
    state.data = { ...state.data, ...status };
    renderContent();
  } else refresh();
}

function secStatus(data) {
  const by = (who, scheduled) => (scheduled ? t('secBySchedule') : who ? t('secBy', who) : '');
  // The sentences name who asked for the scan where their language puts it.
  const say = (key, at, who, scheduled) => t(key, ago(at), by(who, scheduled)).replace(/\s+/g, ' ');
  const looked = Object.entries(data.looked || {}).filter(([, n]) => n > 0)
    .map(([k, n]) => (STRINGS.en['secLooked.' + k] ? t('secLooked.' + k, n) : n + ' ' + k));
  return h('section', { class: 'panel' }, h('div', { class: 'issue' },
    h('div', { class: 'what' },
      data.running ? h('div', { class: 'status-warn' }, '⏳ ' + say('secScanning', data.started, data.by, data.scheduled)) : null,
      data.scanned ? h('div', { class: 'title' }, say('secScanned', data.scanned, data.scannedBy, data.scannedScheduled) +
        (data.millis ? ' · ' + t('secTook', data.millis < 1000 ? data.millis + ' ms' : span(data.millis)) : ''))
        : data.running ? null : h('div', { class: 'title' }, t('secNever')),
      data.error && !data.running ? h('div', { class: 'status-bad' }, '⚠ ' + t('secFailed', ago(data.started), data.error)) : null,
      looked.length ? h('div', { class: 'detail' }, t('secLooked', looked.join(', '))) : null,
      h('div', { class: 'detail' }, data.every ? t('secEvery', span(data.every * 1000)) : t('secEveryOff')),
      h('div', { class: 'detail' }, t('secHint'))),
    h('div', { class: 'actions' }, h('button', {
      type: 'button', class: 'btn primary', disabled: !data.capable || data.running || secUI.busy, onclick: secScan,
    }, t('secScan')))));
}

// secChecks are the checks that found something, the worst first: each
// narrows the list to itself, and says why it matters and what to do.
function secChecks(pool) {
  const of = new Map();
  for (const f of pool) {
    const c = of.get(f.check) || { check: f.check, title: secCheckTitle(f.check, f.title), worst: f.severity, n: 0 };
    c.n++;
    if (secRank(f.severity) < secRank(c.worst)) c.worst = f.severity;
    of.set(f.check, c);
  }
  const checks = [...of.values()].sort((a, b) => secRank(a.worst) - secRank(b.worst) || b.n - a.n || a.title.localeCompare(b.title));
  if (!checks.length && !secUI.check) return null;
  const help = secUI.check && STRINGS.en['secHelp.' + secUI.check] ? t('secHelp.' + secUI.check) : '';
  return h('section', { class: 'panel' },
    h('div', { class: 'db-list-head' }, h('strong', null, t('secChecks')),
      checks.map(c => h('button', {
        type: 'button', class: c.check === secUI.check ? 'chip active' : 'chip', 'aria-pressed': String(c.check === secUI.check),
        title: t('sev.' + c.worst), onclick: () => { secUI.check = secUI.check === c.check ? '' : c.check; renderContent(); },
      }, h('span', { class: 'dot ' + secKind(c.worst) }), c.title, h('span', { class: 'muted' }, String(c.n)))),
      secUI.check ? button('✕ ' + t('secAllChecks'), () => { secUI.check = ''; renderContent(); }, 'small') : null),
    help ? h('div', { class: 'issue' }, h('div', { class: 'what' },
      h('div', { class: 'title' }, secCheckTitle(secUI.check)), h('div', { class: 'detail' }, help))) : null);
}

function secFindingRow(f, accepted) {
  const x = f.suppressed ? accepted.get(f.suppressed) : null;
  return h('tr', null,
    h('td', null, sevPill(f.severity)),
    h('td', null, f.namespace ? h('div', { class: 'muted small-text' }, f.namespace) : null,
      objectLink(f.object.startsWith('Namespace/') ? '' : f.namespace, f.object)),
    h('td', null,
      h('div', { class: 'chips' }, h('span', null, secTitle(f)),
        f.windows ? h('span', { class: 'label-chip' }, t('secWindows')) : null,
        f.system ? h('span', { class: 'label-chip', title: t('secShowSystemHelp') }, t('secSystemBadge')) : null,
        f.suppressed ? h('span', { class: 'label-chip warn', title: x ? x.reason + ' (' + x.by + ')' : null }, t('secAcceptedBadge')) : null),
      f.container ? h('div', { class: 'muted small-text' }, t('secContainer', f.container)) : null,
      f.key || f.masked ? h('div', { class: 'small-text' }, f.key ? mono(f.key) : null, f.key && f.masked ? ' = ' : null, f.masked ? mono(f.masked) : null,
        f.line ? ' · ' + t('secLine', f.line) : null,
        f.fingerprint ? h('span', { class: 'muted', title: t('secFingerprint') }, ' · #' + f.fingerprint) : null) : null,
      f.excerpt ? h('div', { class: 'mono muted small-text' }, f.excerpt) : null,
      // The agent says some details in words of its own, which the page knows.
      f.detail ? h('div', { class: 'muted small-text' }, STRINGS.en['secDetail.' + f.detail] ? t('secDetail.' + f.detail) : f.detail) : null),
    h('td', { class: 'actions-cell' }, f.suppressed ? null : button(t('secAccept'), () => secAcceptDialog(f), 'small')));
}

function secScopeText(x) {
  return [secCheckTitle(x.check), x.namespace, x.object, x.container, x.key].filter(Boolean).join(' · ');
}

function secAcceptedPanel(data) {
  const list = data.suppressions || [];
  if (!list.length) return null;
  return panel(t('secAccepted', list.length), [
    data.where ? null : h('div', { class: 'banner' }, t('secNotKept')),
    h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
      h('thead', null, h('tr', null, ['scope', 'reason', 'by', 'until'].map(k => h('th', null, t('sec.col.' + k))), h('th'))),
      h('tbody', null, list.map(x => h('tr', null,
        h('td', null, secScopeText(x)),
        h('td', null, x.reason),
        h('td', null, x.by, h('div', { class: 'muted small-text' }, ago(x.at))),
        h('td', null, x.until ? clockText(x.until) : h('span', { class: 'muted' }, t('secForever'))),
        h('td', { class: 'actions-cell' }, button(t('secUnaccept'), () => secUnaccept(x), 'small'))))))),
  ]);
}

// secAcceptDialog accepts a finding, or more like it: the narrowest scope
// is offered first. An app scan's finding comes with scopes of its own,
// and says what it is and where (opts).
function secAcceptDialog(f, opts = {}) {
  const ns = f.namespace || '';
  const scopes = opts.scopes || [];
  if (!opts.scopes) {
    if (f.key || f.container) {
      scopes.push({ label: t('secScopeExact', f.key || f.container), body: { namespace: ns, object: f.object, container: f.container || '', key: f.key || '' } });
    }
    scopes.push({ label: t('secScopeObject', f.object), body: { namespace: ns, object: f.object } });
    if (ns) scopes.push({ label: t('secScopeNamespace', ns), body: { namespace: ns } });
    scopes.push({ label: t('secScopeCluster'), body: {} });
  }
  const scope = h('select', null, scopes.map((s, i) => h('option', { value: String(i) }, s.label)));
  const reason = h('input', { type: 'text', maxlength: '500', placeholder: t('secReasonHint'), autocomplete: 'off' });
  const until = h('input', { type: 'datetime-local' });
  const note = formNote();
  const save = h('button', { type: 'submit', class: 'btn primary' }, t('secAccept'));
  const cluster = state.cluster;
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      if (!reason.value.trim()) {
        note.say(t('secNeedReason'), 'bad');
        reason.focus();
        return;
      }
      const body = { check: f.check, ...scopes[Number(scope.value)].body, reason: reason.value.trim() };
      // A time already past is refused by the server, which says so.
      const ms = until.value ? fromLocal(until.value) : NaN;
      if (Number.isFinite(ms)) body.until = new Date(ms).toISOString();
      save.disabled = true;
      try {
        await api(clusterPath(cluster) + '/security/suppressions', { method: 'POST', body });
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        save.disabled = false;
        return;
      }
      close();
      toast(t('secAcceptSaved'));
      if (state.view === 'security' || state.view === 'appscan') refresh();
    },
  },
  h('h2', null, t('secAcceptTitle')),
  h('p', { class: 'muted small-text' }, t('secAcceptHelp')),
  h('div', null, sevPill(f.severity), ' ', opts.title || secTitle(f), h('div', { class: 'muted small-text' },
    opts.where || [ns, f.object, f.container, f.key].filter(Boolean).join(' · '))),
  dialogField(t('secScope'), scope),
  dialogField(t('secReason'), reason),
  dialogField(t('secUntil'), until, t('secUntilHelp')),
  note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), save));
  const close = modal(form);
  reason.focus();
}

async function secUnaccept(x) {
  const ok = await ask({ title: t('secUnacceptTitle'), message: secScopeText(x) + ' (' + x.reason + '). ' + t('secUnacceptConfirm'), confirm: t('secUnaccept'), danger: true });
  if (!ok) return;
  try {
    await api(clusterPath(x.cluster) + '/security/suppressions/' + enc(x.id), { method: 'DELETE' });
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  toast(t('secUnaccepted'));
  if (state.view === 'security' || state.view === 'appscan') refresh();
}

// csvCell is a text as a cell of a CSV file. One that starts as a formula
// would in a spreadsheet starts with an apostrophe instead.
function csvCell(v) {
  let s = v == null ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\n\r;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

// secCSV downloads the findings the filters leave, all of them, as a table
// to hand on: secrets only masked, as on the page.
function secCSV(data, rows, accepted) {
  const cell = csvCell;
  const cols = ['severity', 'check', 'finding', 'namespace', 'object', 'container', 'key', 'masked', 'fingerprint', 'line', 'excerpt', 'detail',
    'system', 'windows', 'accepted', 'acceptedBy'];
  const lines = [cols.join(',')];
  for (const f of rows) {
    const x = f.suppressed ? accepted.get(f.suppressed) : null;
    lines.push([f.severity, f.check, secTitle(f), f.namespace, f.object, f.container, f.key, f.masked, f.fingerprint, f.line || '', f.excerpt,
      f.detail, f.system ? 'yes' : '', f.windows ? 'yes' : '', x ? x.reason : f.suppressed ? 'yes' : '', x ? x.by : ''].map(cell).join(','));
  }
  const day = new Date().toISOString().slice(0, 10);
  download('﻿' + lines.join('\r\n') + '\r\n', 'kartal-security-' + data.cluster + '-' + day + '.csv');
}

function renderSecurity(data) {
  secWatch(data);
  if (secUI.cluster !== data.cluster) Object.assign(secUI, { cluster: data.cluster, check: '' });
  const all = data.findings || [];
  const accepted = new Map((data.suppressions || []).map(x => [x.id, x]));
  const words = wordsOf(state.q);
  const searched = words.length ? all.filter(f => matches(words, [f.check, secTitle(f), f.title, f.severity, t('sev.' + f.severity),
    f.namespace, f.object, f.container, f.key, f.detail])) : all;
  const pool = searched.filter(f => (secUI.system || !f.system) && (secUI.accepted || !f.suppressed));
  const hiddenSystem = secUI.system ? 0 : searched.filter(f => f.system).length;
  const hiddenAccepted = secUI.accepted ? 0 : searched.filter(f => f.suppressed && (secUI.system || !f.system)).length;
  // Each filter's counts are of what the others leave.
  const ofCheck = secUI.check ? pool.filter(f => f.check === secUI.check) : pool;
  const ofSev = secUI.sev ? pool.filter(f => f.severity === secUI.sev) : pool;
  const rows = secUI.sev ? ofCheck.filter(f => f.severity === secUI.sev) : ofCheck;
  const counts = {};
  for (const f of ofCheck) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const toggle = (label, on, flip, title) => h('button', {
    type: 'button', class: on ? 'chip active' : 'chip', 'aria-pressed': String(on), title: title || null, onclick: () => { flip(); renderContent(); },
  }, label);
  const shown = rows.slice(0, ROW_LIMIT);
  return [
    data.capable ? null : h('div', { class: 'banner' }, t('secOff')),
    secStatus(data),
    data.scanned ? secChecks(ofSev) : null,
    data.scanned ? h('section', { class: 'panel' },
      h('div', { class: 'db-list-head' },
        toggle(t('secAll') + ' ' + ofCheck.length, !secUI.sev, () => { secUI.sev = ''; }),
        SEC_SEVERITIES.filter(s => counts[s] || secUI.sev === s).map(s => toggle(
          [h('span', { class: 'dot ' + secKind(s) }), t('sev.' + s) + ' ' + (counts[s] || 0)], secUI.sev === s, () => { secUI.sev = secUI.sev === s ? '' : s; })),
        h('span', { class: 'grow' }),
        toggle(t('secShowSystem'), secUI.system, () => { secUI.system = !secUI.system; }, t('secShowSystemHelp')),
        toggle(t('secShowAccepted'), secUI.accepted, () => { secUI.accepted = !secUI.accepted; }),
        rows.length ? button(t('exCSV'), () => secCSV(data, rows, accepted)) : null),
      shown.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
        h('thead', null, h('tr', null, ['severity', 'where', 'finding'].map(k => h('th', null, t('sec.col.' + k))), h('th'))),
        h('tbody', null, shown.map(f => secFindingRow(f, accepted)))))
        : h('div', { class: 'empty-note' }, all.length ? t('secNothingShown') : t('secNothing')),
      rows.length > shown.length ? h('div', { class: 'more-note' }, t('secMore', shown.length, rows.length)) : null,
      hiddenSystem || hiddenAccepted ? h('div', { class: 'more-note' }, t('secHidden', [hiddenSystem ? t('secHiddenSystem', hiddenSystem) : '',
        hiddenAccepted ? t('secHiddenAccepted', hiddenAccepted) : ''].filter(Boolean).join(', '))) : null,
      data.truncated ? h('div', { class: 'more-note status-warn' }, t('secTruncated')) : null) : null,
    (data.skipped || []).length ? panel('⚠ ' + t('secSkipped'), h('ul', null, data.skipped.map(s => h('li', null, s))), 'errors') : null,
    secAcceptedPanel(data),
  ];
}

// ---------------------------------------------------------------- app scans

const appUI = { cluster: '', target: '', sev: '', check: '', accepted: false, watching: '', busy: false, named: '' };

// appTitle says an app's finding: its check, and what the agent said of it
// beyond that, such as the kind of a secret.
function appTitle(f) {
  const en = STRINGS.en['appCheck.' + f.check];
  return secCheckTitle(f.check, f.title) + (en && f.title && f.title !== en ? ': ' + f.title : '');
}
// APP_NOTES are the agent's details and notes that carry names or numbers,
// so that appDetail can say them in the reader's language.
const APP_NOTES = [
  [/^the scan made the (\d+) requests it may: /, 'appNote.budget'],
  [/^the scan ran out of time after (\S+): /, 'appNote.timeout'],
  [/^the app answered (\d+) requests with 429/, 'appNote.limited'],
  [/^only the first (\d+) of the addresses signed-in users were answered/, 'appNote.compared'],
  [/^the app refused (.+)'s token \(401\)/, 'appNote.refused'],
  [/^the app answered (.+) as it answers anyone: /, 'appNote.anyone'],
  [/^(.+)'s token had expired before the scan began, at (.+?): /, 'appNote.expiredBefore'],
  [/^(.+)'s token expired during the scan, at (.+?): /, 'appNote.expiredDuring'],
  [/^it expired at (.+), before the scan began$/, 'appNote.expiredAt'],
  [/^the crawl stopped with (\d+) addresses not looked at/, 'appNote.crawl'],
  [/^the crawl stopped at the (\d+) pages it looks at, with (\d+) addresses not looked at/, 'appNote.crawlPages'],
  [/^the certificate and the TLS versions were not checked: /, 'appNote.proxy'],
  [/^anyone is answered (\d+) with the same (\d+) bytes as (.+), while other addresses ask anyone to sign in$/, 'appNote.noAuth'],
  [/^http:\/\/(.+)\/ answers (\d+) instead of sending on to https:\/\/$/, 'appNote.redirect'],
  [/^it ended on (\S+)$/, 'appNote.ended'],
  [/^it ends on (\S+)$/, 'appNote.ends'],
  [/^it is valid for (\d+) days$/, 'appNote.validDays'],
  [/^it accepts (TLS [\d.]+)$/, 'appNote.accepts'],
  [/^it is for (.+), not (.+)$/, 'appNote.certFor'],
  [/^no known authority issued it \((.*)\); browsers warn/, 'appNote.authority'],
  [/^endpoints: (.*)$/, 'appNote.endpoints'],
];

// appDetail says a detail, or a note of the scan, in the reader's language,
// when the page knows it.
function appDetail(d) {
  if (!d || lang === 'en') return d || '';
  if ((STRINGS[lang] || {})['appDetail.' + d]) return t('appDetail.' + d);
  for (const [re, key] of APP_NOTES) {
    const m = re.exec(d);
    if (m && (STRINGS[lang] || {})[key]) return t(key, ...m.slice(1));
  }
  return d;
}

// appWatch waits for the app being scanned in the cluster shown, asking how
// it goes every few seconds, and loads what it found once it is done.
function appWatch(data) {
  const cluster = data.cluster;
  if (!data.running || appUI.watching === cluster) return;
  appUI.watching = cluster;
  const on = () => state.view === 'appscan' && state.cluster === cluster && appUI.watching === cluster;
  (async () => {
    try {
      while (on()) {
        await new Promise(r => setTimeout(r, 3000));
        if (!on()) return;
        let st;
        try {
          st = await api(clusterPath(cluster) + '/appscan');
        } catch (e) {
          if (e.status === 401) return;
          continue;
        }
        if (!on()) return;
        if (!st.running) {
          appUI.watching = '';
          refresh();
          return;
        }
      }
    } finally {
      if (appUI.watching === cluster) appUI.watching = '';
    }
  })();
}

async function appScanNow(x) {
  const cluster = state.cluster;
  appUI.busy = true;
  renderContent();
  try {
    await api(clusterPath(cluster) + '/appscan/targets/' + enc(x.id) + '/scan', { method: 'POST' });
    appUI.target = x.id;
    toast(t('appStarted'));
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
  }
  appUI.busy = false;
  if (state.view === 'appscan' && state.cluster === cluster) refresh();
}

async function appRemove(x) {
  const ok = await ask({ title: t('appRemoveTitle'), message: x.name + ' (' + x.address + '). ' + t('appRemoveConfirm'), confirm: t('appRemove'), danger: true });
  if (!ok) return;
  try {
    await api(clusterPath(x.cluster) + '/appscan/targets/' + enc(x.id), { method: 'DELETE' });
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  toast(t('appRemoved'));
  if (appUI.target === x.id) appUI.target = '';
  if (state.view === 'appscan') refresh();
}

// appForm adds an app to scan, or changes x. The users' tokens are never
// shown again: a user left without one keeps the kept one.
function appForm(x) {
  const v = Object.assign({ kind: 'service', port: 80, identities: [] }, x || {});
  const text = (value, attrs) => h('input', Object.assign({ type: 'text', value: value == null ? '' : String(value), autocomplete: 'off', spellcheck: 'false' }, attrs));
  const lines = el => el.value.split('\n').map(s => s.trim()).filter(Boolean);
  const name = text(v.name, { maxlength: '60', placeholder: 'shop' });
  const kind = h('select', null, ['service', 'pod', 'url'].map(k => h('option', { value: k, selected: k === v.kind }, t('appKind.' + k))));
  const url = text(v.url, { class: 'mono', inputmode: 'url', placeholder: 'https://shop.example.com/' });
  const ns = text(v.namespace, { class: 'mono', list: 'app-namespaces', placeholder: 'shop' });
  const nsList = h('datalist', { id: 'app-namespaces' }, (state.namespaces || []).map(n => h('option', { value: n.name })));
  const obj = text(v.object, { class: 'mono', placeholder: 'web' });
  const port = h('input', { type: 'number', min: '1', max: '65535', value: String(v.port || 80) });
  const https = h('input', { type: 'checkbox', checked: !!v.https });
  const paths = h('textarea', { rows: '3', class: 'mono', spellcheck: 'false', placeholder: '/api/\n/swagger.json' }, (v.paths || []).join('\n'));
  const exclude = h('textarea', { rows: '3', class: 'mono', spellcheck: 'false', placeholder: '/admin/' }, (v.exclude || []).join('\n'));
  const active = h('input', { type: 'checkbox', checked: !!v.active });
  const maxRequests = h('input', { type: 'number', min: '1', max: '3000', value: v.maxRequests ? String(v.maxRequests) : '', placeholder: '400' });
  const perSecond = h('input', { type: 'number', min: '1', max: '20', value: v.perSecond ? String(v.perSecond) : '', placeholder: '5' });
  const every = h('input', { type: 'number', min: '0', max: '720', value: String(v.everyHours || 0) });
  const users = h('div');
  const rows = [];
  const addUser = h('button', { type: 'button', class: 'btn small' }, '+ ' + t('appAddUser'));
  const user = u => {
    const r = {
      name: text(u.name, { maxlength: '40', placeholder: 'ayse' }),
      header: text(u.header || 'Authorization', { class: 'mono', maxlength: '100' }),
      value: h('input', { type: 'password', autocomplete: 'new-password', placeholder: u.valueSet ? t('appKeep') : 'Bearer …' }),
    };
    r.el = h('div', { class: 'field-row app-user' }, dialogField(t('appUserName'), r.name), dialogField(t('appHeader'), r.header), dialogField(t('appToken'), r.value),
      button('✕', () => {
        rows.splice(rows.indexOf(r), 1);
        r.el.remove();
        addUser.disabled = rows.length >= 5;
      }, 'small'));
    rows.push(r);
    users.append(r.el);
    addUser.disabled = rows.length >= 5;
  };
  addUser.addEventListener('click', () => user({}));
  v.identities.forEach(user);
  const objLabel = h('span', null);
  const urlPart = dialogField(t('appURL'), url);
  const k8sPart = h('div', null,
    h('div', { class: 'field-row three' }, dialogField(t('appNamespace'), ns), h('label', { class: 'field' }, objLabel, obj), dialogField(t('appPort'), port)),
    h('label', { class: 'check-line' }, https, t('appHTTPS')));
  const show = () => {
    const u = kind.value === 'url';
    urlPart.hidden = !u;
    k8sPart.hidden = u;
    port.disabled = u; // hidden, it is not checked
    objLabel.textContent = t('appObject.' + (u ? 'service' : kind.value));
  };
  kind.addEventListener('change', show);
  show();
  const note = formNote();
  const save = h('button', { type: 'submit', class: 'btn primary' }, t('appSave'));
  const cluster = state.cluster;
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      const body = {
        name: name.value.trim(), kind: kind.value, url: url.value.trim(), namespace: ns.value.trim(), object: obj.value.trim(),
        port: Number(port.value) || 0, https: https.checked, paths: lines(paths), exclude: lines(exclude),
        identities: rows.map(r => ({ name: r.name.value.trim(), header: r.header.value.trim(), value: r.value.value })),
        active: active.checked, maxRequests: Number(maxRequests.value) || 0, perSecond: Number(perSecond.value) || 0, everyHours: Number(every.value) || 0,
      };
      save.disabled = true;
      try {
        const saved = await api(clusterPath(cluster) + '/appscan/targets' + (x ? '/' + enc(x.id) : ''), { method: x ? 'PUT' : 'POST', body });
        close();
        appSavedToast(saved);
        appUI.target = saved.id;
        if (state.view === 'appscan') refresh();
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        save.disabled = false;
      }
    },
  },
  h('h2', null, x ? t('appEditTitle') : t('appNewTitle')),
  h('div', { class: 'field-row' }, dialogField(t('appName'), name, t('appNameHelp')), dialogField(t('appKind'), kind)),
  urlPart, k8sPart, nsList,
  h('div', { class: 'field-row' }, dialogField(t('appPaths'), paths, t('appPathsHelp')), dialogField(t('appExclude'), exclude, t('appExcludeHelp'))),
  h('fieldset', null, h('legend', null, t('appUsers')), h('p', { class: 'muted small-text' }, t('appUsersHelp')), users, addUser),
  h('label', { class: 'check-line' }, active, t('appActive')),
  h('p', { class: 'muted small-text' }, t('appActiveHelp')),
  h('div', { class: 'field-row' }, dialogField(t('appMaxRequests'), maxRequests), dialogField(t('appPerSecond'), perSecond),
    dialogField(t('appEveryHours'), every, t('appEveryHelp'))),
  note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), save));
  const close = modal(form);
  name.focus();
}

// appTokenNote tells when a user's token ends, where that matters: it has
// ended, or ends before the app's next scan, or within the hour.
function appTokenNote(x, i) {
  const left = when(i.expires) - Date.now();
  if (!Number.isFinite(left)) return null;
  if (left <= 0) return h('span', { class: 'status-bad small-text' }, ' · ⚠ ' + t('appTokenExpired', span(-left)));
  if (x.everyHours && left < x.everyHours * 3600e3) return h('span', { class: 'status-warn small-text' }, ' · ⚠ ' + t('appTokenBeforeNext', span(left)));
  if (left < 3600e3) return h('span', { class: 'status-warn small-text' }, ' · ' + t('appTokenEnds', span(left)));
  return null;
}

// appSavedToast says an app was saved, and whether a user's token ends
// before it is scanned: by its schedule, or within the hour.
function appSavedToast(saved) {
  const left = i => when(i.expires) - Date.now();
  const soon = (saved.identities || []).filter(i => Number.isFinite(left(i)) && left(i) < Math.max(3600e3, (saved.everyHours || 0) * 3600e3))
    .sort((a, b) => left(a) - left(b))[0];
  if (!soon) return toast(t('appSaved'));
  toast(left(soon) <= 0 ? t('appSavedTokenExpired', soon.name) : t('appSavedTokenShort', soon.name, span(left(soon))), true);
}

function appCounts(x) {
  if (!x.scanned) return h('span', { class: 'muted' }, x.running ? t('appRunning') : t('appNever'));
  const sevs = SEC_SEVERITIES.filter(s => (x.counts || {})[s]);
  if (!sevs.length) return h('span', { class: 'status-ok' }, '✓ ' + t('appClean'));
  return h('span', { class: 'chips' }, sevs.map(s => h('span', { class: 'label-chip app-count', title: t('sev.' + s) }, h('span', { class: 'dot ' + secKind(s) }), String(x.counts[s]))));
}

function appTargetsPanel(data) {
  const list = data.targets || [];
  const pick = x => {
    appUI.target = x.id;
    Object.assign(appUI, { check: '', sev: '' });
    renderContent();
  };
  return h('section', { class: 'panel' },
    h('div', { class: 'issue' },
      h('div', { class: 'what' }, h('div', { class: 'detail' }, t('appHint'))),
      h('div', { class: 'actions' }, h('button', { type: 'button', class: 'btn primary', onclick: () => appForm(null) }, '+ ' + t('appAdd')))),
    list.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
      h('thead', null, h('tr', null, ['name', 'where', 'users', 'last', 'found'].map(k => h('th', null, t('app.col.' + k))), h('th'))),
      h('tbody', null, list.map(x => h('tr', { class: x.id === appUI.target ? 'chosen' : null },
        h('td', null, h('a', { href: '#', class: 'ns-link', onclick: e => { e.preventDefault(); pick(x); } }, x.name),
          x.active ? h('div', null, h('span', { class: 'label-chip warn', title: t('appActiveHelp') }, t('appActiveBadge'))) : null),
        h('td', null, mono(x.address), h('div', { class: 'muted small-text' }, x.everyHours ? t('appEvery', span(x.everyHours * 3600e3)) : t('appManual'))),
        h('td', null, x.identities.length ? x.identities.map(i => h('div', null, i.name,
          h('span', { class: 'muted small-text' }, ' · ' + i.header + (i.valueSet ? '' : ' · ' + t('appNoToken'))), appTokenNote(x, i))) : h('span', { class: 'muted' }, t('appAnyone'))),
        h('td', null, x.running ? h('span', { class: 'status-warn' }, '⏳ ' + t('appRunning')) : x.scanned ? ago(x.scanned) : h('span', { class: 'muted' }, t('appNever')),
          x.error && !x.running ? h('div', { class: 'status-bad small-text' }, '⚠ ' + x.error) : null),
        h('td', null, appCounts(x)),
        h('td', { class: 'actions-cell' },
          h('button', { type: 'button', class: 'btn small', disabled: !data.capable || !!data.running || appUI.busy, onclick: () => appScanNow(x) }, t('appScanBtn')),
          button(t('appEditBtn'), () => appForm(x), 'small'),
          button(t('appRemove'), () => appRemove(x), 'small')))))))
      : h('div', { class: 'empty-note' }, t('appNone')));
}

// appAccept accepts an app's finding, or more like it: this one, those at
// its path, all of the app's of its check, or all of the cluster's apps'.
function appAccept(x, f) {
  const ns = x.namespace || '';
  const scopes = [];
  if (f.key) scopes.push({ label: t('secScopeExact', f.key), body: { namespace: ns, object: f.object, key: f.key } });
  if (f.path) scopes.push({ label: t('appScopePath', f.path.split('?')[0]), body: { namespace: ns, object: f.object } });
  scopes.push({ label: t('appScopeApp', x.name), body: { namespace: ns, object: 'App/' + x.name + '/*' } });
  scopes.push({ label: t('appScopeAll'), body: {} });
  secAcceptDialog({ ...f, namespace: ns }, { scopes, title: appTitle(f), where: [x.name, f.path, f.identity, f.key].filter(Boolean).join(' · ') });
}

function appFindingRow(x, f, accepted) {
  const s = f.suppressed ? accepted.get(f.suppressed) : null;
  // The line a secret was on, unless it says no more than its name and
  // masked value above it.
  const rest = (f.excerpt || '').split(f.masked || '\0').join('').split(f.key || '\0').join('').replace(/[\s=:"',;]/g, '');
  return h('tr', null,
    h('td', null, sevPill(f.severity)),
    h('td', null, f.path ? mono(f.path) : h('span', { class: 'muted' }, t('appWhole')),
      f.count > 1 ? h('div', { class: 'muted small-text' }, t('appCount', f.count)) : null,
      f.identity ? h('div', { class: 'muted small-text' }, t('appAs', f.identity)) : null),
    h('td', null,
      h('div', { class: 'chips' }, h('span', null, appTitle(f)),
        f.suppressed ? h('span', { class: 'label-chip warn', title: s ? s.reason + ' (' + s.by + ')' : null }, t('secAcceptedBadge')) : null),
      f.key || f.masked ? h('div', { class: 'small-text' }, f.key ? mono(f.key) : null, f.key && f.masked ? ' = ' : null, f.masked ? mono(f.masked) : null,
        f.line ? ' · ' + t('secLine', f.line) : null,
        f.fingerprint ? h('span', { class: 'muted', title: t('secFingerprint') }, ' · #' + f.fingerprint) : null) : null,
      rest ? h('div', { class: 'mono muted small-text' }, f.excerpt) : null,
      f.detail ? h('div', { class: 'muted small-text' }, appDetail(f.detail)) : null),
    h('td', { class: 'actions-cell' }, f.suppressed ? null : button(t('secAccept'), () => appAccept(x, f), 'small')));
}

// appCSV downloads the findings the filters leave, secrets only masked.
function appCSV(x, rows, accepted) {
  const cols = ['severity', 'check', 'finding', 'path', 'identity', 'key', 'masked', 'fingerprint', 'line', 'excerpt', 'detail', 'count', 'accepted', 'acceptedBy'];
  const lines = [cols.join(',')];
  for (const f of rows) {
    const s = f.suppressed ? accepted.get(f.suppressed) : null;
    lines.push([f.severity, f.check, appTitle(f), f.path, f.identity, f.key, f.masked, f.fingerprint, f.line || '', f.excerpt, f.detail,
      f.count || '', s ? s.reason : f.suppressed ? 'yes' : '', s ? s.by : ''].map(csvCell).join(','));
  }
  const day = new Date().toISOString().slice(0, 10);
  download('﻿' + lines.join('\r\n') + '\r\n', 'kartal-appscan-' + x.cluster + '-' + x.name + '-' + day + '.csv');
}

function appFindingsPanel(data, x) {
  const all = x.findings || [];
  const accepted = new Map((data.suppressions || []).map(s => [s.id, s]));
  // An alert's link names its app (App/name): that picks the app, and
  // searches nothing.
  const words = wordsOf(state.q).filter(w => !w.startsWith('app/'));
  const searched = words.length ? all.filter(f => matches(words, [f.check, appTitle(f), f.title, f.severity, t('sev.' + f.severity),
    f.path, f.identity, f.key, f.detail])) : all;
  const pool = searched.filter(f => appUI.accepted || !f.suppressed);
  const hiddenAccepted = appUI.accepted ? 0 : searched.length - pool.length;
  const ofCheck = appUI.check ? pool.filter(f => f.check === appUI.check) : pool;
  const ofSev = appUI.sev ? pool.filter(f => f.severity === appUI.sev) : pool;
  const rows = appUI.sev ? ofCheck.filter(f => f.severity === appUI.sev) : ofCheck;
  const counts = {};
  for (const f of ofCheck) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const checks = new Map();
  for (const f of ofSev) {
    const c = checks.get(f.check) || { check: f.check, title: secCheckTitle(f.check, f.title), worst: f.severity, n: 0 };
    c.n++;
    if (secRank(f.severity) < secRank(c.worst)) c.worst = f.severity;
    checks.set(f.check, c);
  }
  const chips = [...checks.values()].sort((a, b) => secRank(a.worst) - secRank(b.worst) || b.n - a.n || a.title.localeCompare(b.title));
  const toggle = (label, on, flip, title) => h('button', {
    type: 'button', class: on ? 'chip active' : 'chip', 'aria-pressed': String(on), title: title || null, onclick: () => { flip(); renderContent(); },
  }, label);
  const by = (who, scheduled) => (scheduled ? t('secBySchedule') : who ? t('secBy', who) : '');
  const say = (key, at, who, scheduled) => t(key, ago(at), by(who, scheduled)).replace(/\s+/g, ' ');
  const help = appUI.check && STRINGS.en['appHelp.' + appUI.check] ? t('appHelp.' + appUI.check) : '';
  const shown = rows.slice(0, ROW_LIMIT);
  return [
    h('section', { class: 'panel' }, h('div', { class: 'issue' }, h('div', { class: 'what' },
      h('div', { class: 'title' }, t('appFindingsOf', x.name), ' ', h('span', { class: 'muted' }, x.address)),
      x.running ? h('div', { class: 'status-warn' }, '⏳ ' + say('appScanning', x.started, x.startedBy, x.scheduled)) : null,
      x.scanned ? h('div', { class: 'detail' }, say('secScanned', x.scanned, x.scannedBy, x.scannedScheduled) + ' · ' +
        t('appLooked', x.requests || 0, x.pages || 0, (x.millis || 0) < 1000 ? (x.millis || 0) + ' ms' : span(x.millis))) : x.running ? null : h('div', { class: 'detail' }, t('appNever')),
      x.error && !x.running ? h('div', { class: 'status-bad' }, '⚠ ' + t('secFailed', ago(x.started), x.error)) : null))),
    x.scanned && chips.length ? h('section', { class: 'panel' },
      h('div', { class: 'db-list-head' }, h('strong', null, t('secChecks')),
        chips.map(c => h('button', {
          type: 'button', class: c.check === appUI.check ? 'chip active' : 'chip', 'aria-pressed': String(c.check === appUI.check),
          title: t('sev.' + c.worst), onclick: () => { appUI.check = appUI.check === c.check ? '' : c.check; renderContent(); },
        }, h('span', { class: 'dot ' + secKind(c.worst) }), c.title, h('span', { class: 'muted' }, String(c.n)))),
        appUI.check ? button('✕ ' + t('secAllChecks'), () => { appUI.check = ''; renderContent(); }, 'small') : null),
      help ? h('div', { class: 'issue' }, h('div', { class: 'what' },
        h('div', { class: 'title' }, secCheckTitle(appUI.check)), h('div', { class: 'detail' }, help))) : null) : null,
    x.scanned ? h('section', { class: 'panel' },
      h('div', { class: 'db-list-head' },
        toggle(t('secAll') + ' ' + ofCheck.length, !appUI.sev, () => { appUI.sev = ''; }),
        SEC_SEVERITIES.filter(s => counts[s] || appUI.sev === s).map(s => toggle(
          [h('span', { class: 'dot ' + secKind(s) }), t('sev.' + s) + ' ' + (counts[s] || 0)], appUI.sev === s, () => { appUI.sev = appUI.sev === s ? '' : s; })),
        h('span', { class: 'grow' }),
        toggle(t('secShowAccepted'), appUI.accepted, () => { appUI.accepted = !appUI.accepted; }),
        rows.length ? button(t('exCSV'), () => appCSV(x, rows, accepted)) : null),
      shown.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
        h('thead', null, h('tr', null, ['severity', 'where', 'finding'].map(k => h('th', null, t('sec.col.' + k))), h('th'))),
        h('tbody', null, shown.map(f => appFindingRow(x, f, accepted)))))
        : h('div', { class: 'empty-note' }, all.length ? t('secNothingShown') : t('appNothing')),
      rows.length > shown.length ? h('div', { class: 'more-note' }, t('secMore', shown.length, rows.length)) : null,
      hiddenAccepted ? h('div', { class: 'more-note' }, t('secHidden', t('secHiddenAccepted', hiddenAccepted))) : null,
      x.truncated ? h('div', { class: 'more-note status-warn' }, t('secTruncated')) : null) : null,
    (x.skipped || []).length ? panel('⚠ ' + t('secSkipped'), h('ul', null, x.skipped.map(s => h('li', null, appDetail(s)))), 'errors') : null,
  ];
}

function renderAppScan(data) {
  appWatch(data);
  if (appUI.cluster !== data.cluster) Object.assign(appUI, { cluster: data.cluster, target: '', check: '', sev: '', named: '' });
  const list = data.targets || [];
  // An alert's link names the app, App/name: that picks it, once, and the
  // apps picked after it stay picked.
  const named = state.q.startsWith('App/') ? state.q.split(/\s/)[0] : '';
  if (named && named !== appUI.named) {
    const a = list.find(a => 'App/' + a.name === named);
    if (a) Object.assign(appUI, { target: a.id, check: '', sev: '' });
  }
  appUI.named = named;
  let x = list.find(a => a.id === appUI.target);
  if (!x && list.length === 1) x = list[0];
  return [
    data.capable ? null : h('div', { class: 'banner' }, t('appOff')),
    appTargetsPanel(data),
    x ? appFindingsPanel(data, x) : null,
    secAcceptedPanel(data),
  ];
}

// ---------------------------------------------------------------- sizing

// cpuQ and memQ write requests and limits as a manifest would.
function cpuQ(m) {
  return m >= 1000 && m % 1000 === 0 ? String(m / 1000) : m + 'm';
}
function memQ(b) {
  const gi = 1024 ** 3;
  const mi = 1024 ** 2;
  return b >= gi && b % gi === 0 ? b / gi + 'Gi' : Math.ceil(b / mi) + 'Mi';
}
// sizingYAML is the resources block a workload's pods would get.
function sizingYAML(a) {
  const s = a.suggested;
  const lines = ['resources:', '  requests:', '    cpu: ' + cpuQ(s.cpuRequest), '    memory: ' + memQ(s.memoryRequest), '  limits:'];
  if (s.cpuLimit) lines.push('    cpu: ' + cpuQ(s.cpuLimit));
  lines.push('    memory: ' + memQ(s.memoryLimit));
  return lines.join('\n') + '\n';
}

const SIZE_ORDER = ['oom', 'memory-near-limit', 'no-requests', 'memory-under', 'cpu-near-limit', 'cpu-under', 'memory-over', 'cpu-over', 'little-data'];
const RISKY = new Set(['oom', 'memory-near-limit', 'no-requests', 'memory-under', 'cpu-near-limit', 'cpu-under']);

function sizeRank(a) {
  const i = Math.min(...a.issues.map(x => SIZE_ORDER.indexOf(x)).filter(x => x >= 0), SIZE_ORDER.length);
  return i;
}

function renderSizing({ workloads, metrics, kept }) {
  const words = wordsOf(state.q);
  const all = state.sizeAll === true;
  const rows = workloads.filter(a => (all || a.issues.some(x => x !== 'little-data')) &&
    matches(words, [a.namespace, a.name, a.kind, ...a.issues.map(x => t('sz.' + x))]))
    .sort((a, b) => sizeRank(a) - sizeRank(b) || (b.freeCPU + b.freeMemory / 2 ** 20) - (a.freeCPU + a.freeMemory / 2 ** 20) ||
      a.namespace.localeCompare(b.namespace) || a.name.localeCompare(b.name));
  const shown = rows.slice(0, state.limit);
  const freeCPU = workloads.reduce((n, a) => n + (a.freeCPU || 0), 0);
  const freeMem = workloads.reduce((n, a) => n + (a.freeMemory || 0), 0);
  const risky = workloads.filter(a => a.issues.some(x => RISKY.has(x))).length;
  const learning = workloads.filter(a => a.issues.includes('little-data')).length;
  const pair = (now, sug, fmt) => [now ? fmt(now) : h('span', { class: 'muted' }, t('sz.none')),
    sug != null ? [h('span', { class: 'muted' }, ' → '), h('strong', null, fmt(sug))] : null];
  return [
    metrics ? null : h('div', { class: 'banner' }, t('szNoMetrics')),
    h('section', { class: 'panel' },
      h('div', { class: 'db-list-head' },
        h('button', { type: 'button', class: all ? 'chip' : 'chip active', onclick: () => { state.sizeAll = !all; renderContent(); } }, '⚠ ' + t('problemsOnly')),
        h('span', { class: 'grow' }),
        risky ? h('span', { class: 'status-bad' }, t('szRisky', risky)) : h('span', { class: 'status-ok' }, '✓ ' + t('szNoRisk')),
        freeCPU || freeMem ? h('span', { class: 'status-warn' }, ' · ' + t('szFree', cpu(freeCPU), bytes(freeMem))) : null,
        learning ? h('span', { class: 'muted' }, ' · ' + t('szLearning', learning)) : null),
      h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, t('szHint', kept ? t('szKept') : t('szMemory'))))),
      rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat sizing' },
        h('thead', null, h('tr', null, ['namespace', 'workload', 'cpu', 'memory', 'issues'].map(k => h('th', null, t('sz.col.' + k))), h('th'))),
        h('tbody', null, shown.map(a => {
          const s = a.suggested;
          const req = a.requests || {};
          const lim = a.limits || {};
          return h('tr', null,
            h('td', null, nsLink(a.namespace)),
            h('td', null, nameLink(a.kind, a.namespace, a.name), h('div', { class: 'muted small-text' }, a.kind + ' · ' + t('szPods', a.pods))),
            h('td', null,
              h('div', null, t('sz.request'), ' ', pair(req.cpuMilli, s && s.cpuRequest, cpuQ)),
              lim.cpuMilli ? h('div', null, t('sz.limit'), ' ', pair(lim.cpuMilli, s && s.cpuLimit, cpuQ)) : null,
              a.minutes ? h('div', { class: 'muted small-text' }, t('szUse', cpuQ(a.cpu.p95), cpuQ(a.cpu.max))) : null),
            h('td', null,
              h('div', null, t('sz.request'), ' ', pair(req.memoryBytes, s && s.memoryRequest, memQ)),
              h('div', null, t('sz.limit'), ' ', pair(lim.memoryBytes, s && s.memoryLimit, memQ)),
              a.minutes ? h('div', { class: 'muted small-text' }, t('szUse', memQ(a.memory.p95), memQ(a.memory.max))) : null),
            h('td', { class: 'small-text' }, h('div', { class: 'chips' }, a.issues.map(x => h('span', {
              class: 'label-chip ' + (RISKY.has(x) ? 'off' : x === 'little-data' ? '' : 'warn'),
              title: x === 'oom' && a.lastOOM ? new Date(when(a.lastOOM)).toLocaleString() : x === 'little-data' && a.since ? t('szSince', ago(a.since)) : null,
            }, t('sz.' + x))))),
            h('td', { class: 'actions-cell' }, s ? button(t('szCopy'), () => copyText(sizingYAML(a)), 'small') : null));
        })))) : h('div', { class: 'empty-note' }, workloads.length ? (all ? t('noMatch') : t('szAllFine')) : t('szNothing')),
      moreRows(shown, rows),
      h('div', { class: 'more-note' }, t('szPerPod'))),
  ];
}

// ---------------------------------------------------------------- probes

// renderProbes lists the containers of the workloads and their probes,
// those lacking a readiness or a liveness probe unless all are asked for.
function renderProbes(workloads) {
  const words = wordsOf(state.q);
  const all = state.probeAll === true;
  const known = workloads.filter(w => Array.isArray(w.probes));
  const lacks = w => w.probes.some(c => !c.readiness || !c.liveness);
  const noReady = known.filter(w => w.probes.some(c => !c.readiness)).length;
  const noLive = known.filter(w => w.probes.some(c => !c.liveness)).length;
  const rows = known.filter(w => (all || lacks(w)) && matches(words, [w.namespace, w.name, w.kind, ...w.probes.map(c => c.container)]))
    .sort((a, b) => a.namespace.localeCompare(b.namespace) || a.name.localeCompare(b.name) || a.kind.localeCompare(b.kind));
  const shown = rows.slice(0, state.limit);
  const mark = (has, needed) => (has ? h('span', { class: 'status-ok' }, '✓') : needed ? h('span', { class: 'status-bad' }, '✗') : h('span', { class: 'muted' }, '—'));
  return [
    workloads.length > known.length ? h('div', { class: 'banner' }, t('prOld', workloads.length - known.length)) : null,
    h('section', { class: 'panel' },
      h('div', { class: 'db-list-head' },
        h('button', { type: 'button', class: all ? 'chip' : 'chip active', onclick: () => { state.probeAll = !all; renderContent(); } }, '⚠ ' + t('problemsOnly')),
        h('span', { class: 'grow' }),
        noReady || noLive ? h('span', { class: 'status-bad' }, t('prMissing', noReady, noLive)) : known.length ? h('span', { class: 'status-ok' }, '✓ ' + t('prAllFine')) : null),
      h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, t('prHint')))),
      rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
        h('thead', null, h('tr', null, h('th', null, t('sz.col.namespace')), h('th', null, t('sz.col.workload')), h('th', null, t('prContainer')),
          h('th', null, t('prReadiness')), h('th', null, t('prLiveness')), h('th', null, t('prStartup')))),
        h('tbody', null, shown.flatMap(w => w.probes.map((c, i) => h('tr', null,
          h('td', null, i ? null : nsLink(w.namespace)),
          h('td', null, i ? null : [nameLink(w.kind, w.namespace, w.name), h('div', { class: 'muted small-text' }, w.kind)]),
          h('td', { class: 'mono' }, c.container),
          h('td', null, mark(c.readiness, true)), h('td', null, mark(c.liveness, true)), h('td', null, mark(c.startup, false))))))))
        : h('div', { class: 'empty-note' }, known.length ? (all ? t('noMatch') : '✓ ' + t('prAllFine')) : t('noItems')),
      moreRows(shown, rows)),
  ];
}

// ---------------------------------------------------------------- rollouts

// tags shortens images to what tells versions apart: their tags.
function tags(images) {
  if (!images) return '—';
  return images.split(', ').map(img => {
    const at = img.indexOf('@');
    if (at >= 0) return img.slice(at + 1, at + 20);
    const slash = img.lastIndexOf('/');
    const colon = img.lastIndexOf(':');
    return colon > slash ? img.slice(colon + 1) : 'latest';
  }).join(', ');
}

function rolloutState(r) {
  const took = r.finished ? span(when(r.finished) - when(r.started)) : span(Date.now() - when(r.started));
  const problems = [r.outdated ? t('ro.outdated', r.outdated) : '', ...(r.problems || [])].filter(Boolean).join(', ');
  switch (r.state) {
    case 'done':
      return h('span', { class: r.wasStuck ? 'status-warn' : 'status-ok' }, '✓ ' + t('ro.done', took), r.wasStuck ? ' · ' + t('ro.wasStuck') : '');
    case 'progressing':
      return h('span', { class: 'status-warn' }, '⏳ ' + t('ro.progressing', took, r.ready, r.desired), problems ? ' · ' + problems : '',
        r.manual ? h('div', { class: 'muted small-text' }, t(r.kind === 'Deployment' ? 'ro.paused' : 'ro.manual')) : null);
    case 'stuck':
      return h('span', { class: 'status-bad' }, '⚠ ' + t('ro.stuck', took, r.ready, r.desired), problems ? ' · ' + problems : '');
    case 'replaced':
      return h('span', { class: 'muted' }, '↷ ' + t('ro.replaced'));
    default:
      return h('span', { class: 'muted' }, '✕ ' + t('ro.deleted'));
  }
}

function renderRollouts(items) {
  const words = wordsOf(state.q);
  const rows = items.filter(r => (!state.problems || r.state === 'stuck' || r.wasStuck || r.state === 'progressing') &&
    matches(words, [r.namespace, r.name, r.kind, r.from, r.to, r.state, r.by, ...(r.problems || [])]));
  if (!items.length) return emptyState(t('roNone'));
  return [
    h('section', { class: 'panel' },
      h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
        h('thead', null, h('tr', null, ['started', 'namespace', 'workload', 'version', 'state', 'by'].map(k => h('th', null, t('ro.col.' + k))))),
        h('tbody', null, rows.map(r => h('tr', { class: r.state === 'stuck' ? 'problem' : null },
          h('td', null, age(r.started), h('div', { class: 'muted small-text' }, new Date(when(r.started)).toLocaleString())),
          h('td', null, nsLink(r.namespace)),
          h('td', null, nameLink(r.kind, r.namespace, r.name), h('span', { class: 'muted' }, ' ' + r.kind)),
          h('td', { class: 'mono small-text', title: [r.from, r.to].filter(Boolean).join('\n→ ') || null },
            r.cause === 'template' ? h('span', { class: 'muted' }, t('ro.template') + ' · ') : null,
            r.from ? [tags(r.from), h('span', { class: 'muted' }, ' → ')] : h('span', { class: 'muted' }, t('ro.new') + ' '), h('strong', null, tags(r.to))),
          h('td', null, rolloutState(r)),
          h('td', null, r.by || h('span', { class: 'muted' }, '—'))))))),
      rows.length ? null : h('div', { class: 'empty-note' }, t('noMatch'))),
    h('div', { class: 'more-note' }, t('roHint')),
  ];
}

// ---------------------------------------------------------------- routes and hosts

// routeAsIngress shows a Traefik route in the Ingresses' list. A TCP or UDP
// route has no hosts to open: its rules show as they are written.
function routeAsIngress(r) {
  const backend = (r.services || []).join(', ');
  const kind = r.kind || 'IngressRoute';
  const rules = kind === 'IngressRoute' ? (r.hosts && r.hosts.length ? r.hosts : ['']).map(host => ({ host, path: '', backend }))
    : (r.rules && r.rules.length ? r.rules : [{}]).map(x => ({ plain: x.match || kind.slice(-3), host: '', path: '', backend }));
  return {
    kind, namespace: r.namespace, name: r.name, class: 'traefik', tls: r.tls, createdAt: r.createdAt,
    entryPoints: r.entryPoints, tlsSecrets: r.tlsSecret ? [r.tlsSecret] : [], resolver: r.certResolver, rules,
  };
}

// hostMatches tells whether a certificate's name covers a host; a wildcard
// covers one label.
function hostMatches(name, host) {
  name = (name || '').toLowerCase();
  if (name === host) return true;
  return name.startsWith('*.') && host.endsWith(name.slice(1)) && !host.slice(0, -name.length + 1).includes('.');
}

function hostOf(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

// tlsHosts lists every host served over TLS, with where its certificate is
// known from: the Secret the route names, a certificate in the cluster
// whose names cover it, or a URL check of it.
function tlsHosts(ingresses, routes, certs, checks) {
  const out = new Map();
  const add = (host, from, secret, resolver) => {
    host = (host || '').toLowerCase();
    if (!host || host.includes('*')) return;
    const x = out.get(host) || { host, from: [], secrets: [], resolver: '' };
    if (from) x.from.push(from);
    if (secret && !x.secrets.some(s => s.ns === secret.ns && s.name === secret.name)) x.secrets.push(secret);
    if (resolver) x.resolver = resolver;
    out.set(host, x);
  };
  for (const i of ingresses) {
    if (!i.tls) continue;
    const hosts = (i.tlsHosts && i.tlsHosts.length) ? i.tlsHosts : (i.rules || []).map(r => r.host);
    // Which of an Ingress's Secrets is a host's is told by its certificate.
    const secrets = i.tlsSecrets && i.tlsSecrets.length ? i.tlsSecrets : [''];
    for (const host of new Set(hosts)) {
      secrets.forEach((s, n) => add(host, n ? null : { kind: 'Ingress', namespace: i.namespace, name: i.name }, s && { ns: i.namespace, name: s }));
    }
  }
  for (const r of routes) {
    if (!r.tls) continue;
    for (const host of r.hosts || []) {
      add(host, { kind: 'IngressRoute', namespace: r.namespace, name: r.name }, r.tlsSecret && { ns: r.namespace, name: r.tlsSecret }, r.certResolver);
    }
  }
  return [...out.values()].sort((a, b) => a.host.localeCompare(b.host)).map(x => {
    const covers = c => !c.error && (c.dnsNames || []).some(n => hostMatches(n, x.host));
    const named = x.secrets.map(s => certs.find(c => c.namespace === s.ns && c.secret === s.name)).filter(Boolean);
    let cert = named.find(covers) || named[0] || null;
    let how = cert ? 'secret' : '';
    if (!cert) {
      const covering = certs.filter(covers);
      cert = covering.find(c => x.from.some(f => f.namespace === c.namespace)) || covering[0] || null;
      if (cert) how = 'names';
    }
    const check = checks.find(c => hostOf(c.url) === x.host && c.url.startsWith('https:'));
    return Object.assign(x, { cert, how, check, checkCert: check && check.last && check.last.cert });
  });
}

function hostsPanel({ ingresses, routes, certs, checks }) {
  const list = tlsHosts(ingresses || [], routes || [], certs || [], checks || []);
  if (!list.length) return null;
  const words = wordsOf(state.q);
  const rows = list.filter(x => matches(words, [x.host, ...x.from.map(f => f.namespace + '/' + f.name)]));
  const admin = canEverywhere('admin');
  return panel(t('hostsTitle'), [
    h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, t('hostsHint')))),
    h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
      h('thead', null, h('tr', null, ['host', 'servedBy', 'certificate', 'expires', 'urlCheck'].map(k => h('th', null, t('hosts.col.' + k))))),
      h('tbody', null, rows.map(x => {
        const notAfter = x.checkCert ? x.checkCert.notAfter : x.cert ? x.cert.notAfter : null;
        return h('tr', null,
          h('td', null, hostLink(x.host, '', true)),
          h('td', { class: 'small-text' }, x.from.map(f => h('div', null, nsLink(f.namespace), ' / ', f.kind === 'Ingress' ? nameLink('Ingress', f.namespace, f.name) : mono(f.name),
            h('span', { class: 'muted' }, ' ' + f.kind)))),
          h('td', { class: 'small-text' },
            x.cert ? [nameLink('Secret', x.cert.namespace, x.cert.secret), h('span', { class: 'muted' }, ' ' + t('hosts.' + x.how))]
              : x.resolver ? h('span', { class: 'muted' }, t('hostsResolver', x.resolver))
                : h('span', { class: 'status-warn' }, t('hostsUnknown'))),
          h('td', null, notAfter ? expiresCell(notAfter) : '—'),
          h('td', { class: 'small-text' }, x.check ? [x.check.last ? pill(t(x.check.last.ok ? 'check.up' : 'check.down'), x.check.last.ok ? 'ok' : 'bad') : pill(t('check.waiting'), 'warn'),
            h('span', { class: 'muted' }, ' ' + x.check.name)]
            : admin ? button('+ ' + t('hostsAddCheck'), () => checkDialog(null, { name: x.host, url: siteURL(x.host, '/', true).href }), 'small')
              : h('span', { class: 'muted' }, '—')));
      })))),
  ], 'hosts');
}

// ingressList puts the IngressRoutes after the Ingresses, as one list.
function ingressList(ingresses, routes) {
  const memo = ingressList.memo;
  if (memo && memo.ingresses === ingresses && memo.routes === routes) return memo.out;
  const out = ingresses.concat((routes || []).map(routeAsIngress));
  ingressList.memo = { ingresses, routes, out };
  return out;
}

// ---------------------------------------------------------------- network policies

// unreachable tells whether a failed read of a pod's metrics looks like a
// connection that was dropped on the way, as NetworkPolicies do.
function unreachable(err) {
  return /deadline exceeded|i\/o timeout|timed out|Client\.Timeout/i.test(err || '');
}

async function podOfTarget(ns, target, err) {
  const m = (err || '').match(/\/pods\/([a-z0-9][a-z0-9.-]*?)(?::\d+)?\/proxy/);
  if (m) return m[1];
  if (target.startsWith('Pod/')) return target.slice(4);
  const pods = await api(clusterPath() + '/pods?namespace=' + enc(ns));
  const mine = pods.filter(p => p.owner === target);
  return (mine.find(p => p.phase === 'Running') || mine[0] || {}).name;
}

function policyHint(ns, target, port, err) {
  if (!unreachable(err)) return null;
  return h('div', { class: 'muted small-text policy-hint' }, t('npHint'), ' ',
    h('button', { type: 'button', class: 'link-button', onclick: () => policyDialog(ns, target, port, err) }, t('npLook')));
}

async function policyDialog(ns, target, port, err) {
  const body = h('div', { class: 'np-body' }, h('p', null, t('loading')));
  const actions = h('div', { class: 'dialog-actions' }, button(t('close'), () => close()));
  const close = modal(h('div', { class: 'dialog wide' }, h('h2', null, t('npTitle', target, port)), body, actions));
  try {
    const pod = await podOfTarget(ns, target, err);
    if (!pod) throw new Error(t('npNoPod'));
    const rep = await api(clusterPath() + '/namespaces/' + enc(ns) + '/pods/' + enc(pod) + '/network-policies?port=' + enc(port));
    fill(body,
      h('p', { class: rep.verdict === 'open' || rep.verdict === 'none' ? 'note' : 'note warn' }, t('np.' + rep.verdict, port)),
      h('p', { class: 'muted small-text' }, t('npPod', ns + '/' + rep.pod)),
      rep.policies.map(p => h('div', { class: 'np-policy' },
        h('div', null, h('strong', null, p.name), ' ', pill(t('npAdmits.' + p.admits), p.admits === 'all' ? 'ok' : p.admits === 'ranges' ? 'warn' : 'bad')),
        h('ul', { class: 'small-text' }, p.rules.length ? p.rules.map(r => h('li', { class: 'mono' }, r)) : h('li', null, t('npNoRules'))))),
      rep.suggestion ? [h('p', { class: 'note' }, t('npSuggest', port)), h('pre', { class: 'yaml np-yaml' }, rep.suggestion)] : null);
    if (rep.suggestion) actions.prepend(button(t('copy'), () => copyText(rep.suggestion)));
  } catch (e) {
    if (e.status !== 401) fill(body, h('p', { class: 'note bad' }, e.message));
  }
}

// ownPasswordDialog lets a user added in the UI change their password,
// given the current one.
function ownPasswordDialog() {
  const current = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const pass = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const again = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const note = formNote();
  const form = h('form', {
    class: 'dialog',
    onsubmit: async e => {
      e.preventDefault();
      if (pass.value !== again.value) {
        note.say(t('userPasswordsDiffer'), 'bad');
        return;
      }
      try {
        await api('me/password', { method: 'POST', body: { current: current.value, password: pass.value } });
        close();
        toast(t('ownPasswordSaved'));
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
      }
    },
  }, h('h2', null, t('ownPassword')),
  dialogField(t('currentPassword'), current),
  dialogField(t('newPassword'), pass, t('userPasswordHelp')),
  dialogField(t('userPasswordAgain'), again),
  note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), h('button', { type: 'submit', class: 'btn primary' }, t('save'))));
  const close = modal(form);
  current.focus();
}

function renderAudit(items) {
  const words = wordsOf(state.q);
  const rows = items.filter(e => matches(words, [e.user, e.action, e.cluster, e.namespace, e.project, e.object, e.detail, e.error]));
  if (!items.length) return [emptyState(t('auditEmpty')), h('div', { class: 'more-note' }, t('auditHint'))];
  const shown = rows.slice(0, state.limit);
  return [
    h('table', null,
      h('thead', null, h('tr', null, ['time', 'user', 'action', 'cluster', 'object', 'detail', 'result'].map(k => h('th', null, t('col.' + k))))),
      h('tbody', null, shown.map(e => h('tr', { class: e.ok ? null : 'problem' },
        h('td', null, age(e.time)),
        h('td', null, h('strong', null, e.user), e.role ? h('span', { class: 'muted' }, ' · ' + t('role.' + e.role)) : null,
          e.via === 'mcp' ? h('span', { class: 'badge', title: t('viaMCP') }, 'MCP') : null,
          e.via === 'registry' ? h('span', { class: 'badge', title: t('viaRegistry') }, '⬡') : null),
        h('td', null, e.action),
        h('td', null, e.cluster || (e.project ? t('admin.registryScope') + ': ' + e.project : '—')),
        h('td', null, e.object, e.namespace ? h('span', { class: 'muted' }, ' · ' + e.namespace) : null),
        h('td', null, mono(e.detail || '')),
        h('td', null, e.ok ? pill(t('ok'), 'ok') : h('span', { class: 'status-bad' }, e.error)))))),
    moreRows(shown, rows),
    h('div', { class: 'more-note' }, t('auditHint')),
  ];
}

// ---------------------------------------------------------------- changes and versions

// shortImage drops an image's registry and path and shortens its digest.
function shortImage(image) {
  return String(image).split('/').pop().replace(/@sha256:([0-9a-f]{12})[0-9a-f]+$/, '@$1');
}

// imageChange shows the images that changed: "web:1 → web:2".
function imageChange(from, to) {
  const a = from ? from.split(', ') : [];
  const b = to ? to.split(', ') : [];
  const gone = a.filter(x => !b.includes(x));
  const came = b.filter(x => !a.includes(x));
  const moved = gone.length || came.length;
  const list = xs => mono(xs.map(shortImage).join(', ') || '—');
  return h('span', { title: (from || '—') + ' → ' + (to || '—') }, list(moved ? gone : a), ' → ', list(moved ? came : b));
}

// changeText says what changed and, where that helps, from what to what.
function changeText(c) {
  const word = t('what.' + c.what);
  const label = h('span', { class: 'change-what' }, word === 'what.' + c.what ? c.what : word);
  switch (c.what) {
    case 'image': return [label, ' ', imageChange(c.from, c.to)];
    case 'replicas': return [label, ' ', mono(c.from + ' → ' + c.to)];
    case 'schedule': return [label, ' ', mono(c.from), ' → ', mono(c.to)];
    case 'scale': return c.to ? [label, ' ', mono('→ ' + c.to)] : label;
    case 'rollback': return c.to ? [label, ' ', mono('→ #' + c.to)] : label;
    case 'exec': return [label, ' ', mono(c.to || '')];
    case 'not-ready': return c.to ? [label, ' ', h('span', { class: 'muted' }, c.to)] : label;
    case 'created': case 'deleted': {
      const v = c.to || c.from;
      if (!v) return label;
      return [label, ' ', h('span', { class: 'muted', title: v }, c.kind === 'CronJob' ? v : v.split(', ').map(shortImage).join(', '))];
    }
    default: return label;
  }
}

// changeObject names what changed, as a link while it is still there.
function changeObject(c) {
  const gone = c.what === 'deleted' || c.what === 'delete';
  return [
    gone ? h('strong', null, c.name) : nameLink(c.kind, c.namespace, c.name),
    h('span', { class: 'muted' }, ' · ' + c.kind + (c.namespace && !state.ns ? ' · ' + c.namespace : '')),
  ];
}

function changesTable(items, { object = true } = {}) {
  // Who made a change is shown to operators only, so the column may be empty.
  const by = items.some(c => c.by);
  const cols = ['time'].concat(object ? ['object'] : [], ['change'], by ? ['by'] : []);
  return h('table', object ? null : { class: 'compact' },
    h('thead', null, h('tr', null, cols.map(k => h('th', null, t('col.' + k))))),
    h('tbody', null, items.map(c => h('tr', { class: c.what === 'not-ready' ? 'problem' : null },
      h('td', null, age(c.time)),
      object ? h('td', null, changeObject(c)) : null,
      h('td', null, changeText(c)),
      by ? h('td', null, c.by ? h('strong', null, c.by) : h('span', { class: 'muted' }, '—')) : null))));
}

function renderChanges(items) {
  if (!items.length) return [emptyState(t('noChanges2')), h('div', { class: 'more-note' }, t('changesHint'))];
  const words = wordsOf(state.q);
  const rows = items.filter(c => matches(words, [c.kind, c.name, c.namespace, c.what, t('what.' + c.what), c.from, c.to, c.by]));
  if (!rows.length) return emptyState(t('noMatch'));
  const shown = rows.slice(0, state.limit);
  return [
    changesTable(shown),
    moreRows(shown, rows),
    h('div', { class: 'more-note' }, t('changesHint')),
  ];
}

// renderReleases puts every app's images side by side, a column per cluster.
// An app whose versions differ between clusters is marked; one missing from
// a cluster shows a dash there.
function renderReleases(items) {
  if (!items.length) return [emptyState(t('noItems')), h('div', { class: 'more-note' }, t('versionsHint'))];
  const known = (state.clusters || []).map(c => c.name);
  const clusters = [...new Set(known.concat(items.map(r => r.cluster)))].filter(n => items.some(r => r.cluster === n));
  const version = r => (r.images || []).slice().sort().join(', ');
  const apps = new Map();
  for (const r of items) {
    const key = r.namespace + '/' + r.kind + '/' + r.name;
    if (!apps.has(key)) apps.set(key, { namespace: r.namespace, kind: r.kind, name: r.name, in: {} });
    apps.get(key).in[r.cluster] = r;
  }
  const words = wordsOf(state.q);
  let rows = [...apps.values()];
  for (const app of rows) {
    const found = Object.values(app.in);
    app.differs = new Set(found.map(version)).size > 1;
    app.missing = clusters.length > 1 && found.length < clusters.length;
    app.text = [app.namespace, app.kind, app.name].concat(found.flatMap(r => [r.cluster].concat(r.images || [])));
  }
  rows = rows.filter(app => matches(words, app.text) && (!state.problems || app.differs || app.missing));
  if (!rows.length) return emptyState(t('noMatch'));
  rows.sort((a, b) => a.namespace.localeCompare(b.namespace) || a.name.localeCompare(b.name) || a.kind.localeCompare(b.kind));
  const shown = rows.slice(0, state.limit);
  // A cell opens the app in its cluster; the versions stay in view.
  const cell = (app, cluster) => {
    const r = app.in[cluster];
    if (!r) return h('td', { class: 'release-cell' }, h('span', { class: 'muted' }, '—'));
    const obj = objParam({ gvr: KIND_API[r.kind], ns: r.namespace, name: r.name });
    return h('td', { class: 'release-cell' },
      h('a', { href: routeHash({ cluster, view: 'releases', ns: '', q: state.q, problems: state.problems, obj }), title: (r.images || []).join('\n') },
        (r.images || []).map(i => h('div', { class: 'mono' }, shortImage(i)))),
      h('div', { class: r.ready < r.desired ? 'status-warn' : 'muted' }, r.ready + '/' + r.desired + ' ' + t('ready')));
  };
  return [
    h('table', null,
      h('thead', null, h('tr', null, h('th', null, t('col.app')), h('th', null, t('col.namespace')), clusters.map(c => h('th', null, c)))),
      h('tbody', null, shown.map(app => h('tr', { class: app.differs ? 'differs' : null },
        h('td', null, h('strong', null, app.name), h('span', { class: 'muted' }, ' · ' + app.kind),
          app.differs ? h('span', { class: 'badge warn', title: t('onlyDifferences') }, '≠') : null),
        h('td', null, app.namespace),
        clusters.map(c => cell(app, c)))))),
    moreRows(shown, rows),
    h('div', { class: 'more-note' }, t('versionsHint')),
  ];
}

// ---------------------------------------------------------------- updates and security

// What is newer than what runs: the browser asks GitHub and OSV.dev itself
// (versions.js), as the server may have no way out to the internet. What it
// found is kept in this browser for VERS_TTL, so that not every page load
// asks again; a lookup that failed is tried again after VERS_RETRY.
const VERS_KEY = 'kartal.versions.v1';
const VERS_TTL = 6 * 3600e3;
const VERS_RETRY = 30 * 60e3;
const vers = Object.assign({ page: null, busy: false, asked: 0, self: null, kube: {}, rel: null }, versStored());

function versStored() {
  try {
    const v = JSON.parse(readStore('localStorage', VERS_KEY) || 'null');
    if (!v || typeof v !== 'object') return {};
    return { self: v.self && typeof v.self === 'object' ? v.self : null, kube: v.kube && typeof v.kube === 'object' ? v.kube : {},
      rel: v.rel && typeof v.rel === 'object' ? v.rel : null };
  } catch {
    return {};
  }
}

// versFresh says a lookup need not be made again yet. One made at a time
// still to come, as by a clock that was set ahead and put right since, is
// not: it would otherwise stay fresh until then.
function versFresh(entry) {
  const age = entry ? Date.now() - entry.at : NaN;
  return age >= 0 && age < (entry.error ? VERS_RETRY : VERS_TTL);
}

function lookupText(e) {
  return e instanceof LookupError ? e.message : String((e && e.message) || e);
}

// upstreamsOf are the Kubernetes releases the clusters run, each once.
function upstreamsOf(page) {
  return [...new Set(page.clusters.flatMap(c => c.kubernetes.map(k => k.upstream)))];
}

// versDraw draws the updates page again with what the lookups found; while
// text on it is being selected (an ID to copy, say), once it is not.
function versDraw() {
  if (state.view !== 'updates') return;
  if (redrawHeld()) state.dirty = true;
  else renderContent();
}

// checkVersions looks up what it does not know, or no longer: at most every
// VERS_TTL, after a failure every VERS_RETRY, and now when forced.
async function checkVersions(page, force) {
  if (page) vers.page = page;
  page = vers.page;
  if (!page || !page.server.lookups || vers.busy) return;
  const key = page.server.version + '@' + page.server.repo;
  const due = upstreamsOf(page).filter(v => force || !versFresh(vers.kube[v]));
  const selfDue = force || !versFresh(vers.self) || vers.self.key !== key;
  // Kubernetes' releases, for every cluster at once, where any runs it.
  const relDue = upstreamsOf(page).length > 0 && (force || !versFresh(vers.rel));
  if (!selfDue && !due.length && !relDue) return;
  vers.busy = true;
  versDraw();
  try {
    if (selfDue) {
      try {
        vers.self = { key, at: Date.now(), value: await lookSelf(page.server.version, page.server.repo) };
      } catch (e) {
        vers.self = { key, at: Date.now(), error: lookupText(e) };
      }
    }
    // Kubernetes' releases before the vulnerabilities: two requests, drawn
    // as soon as they come, while the vulnerabilities may take many, each
    // waiting as long as lookup.timeoutMs where the network drops them.
    if (relDue) {
      try {
        vers.rel = { at: Date.now(), releases: await lookKubeReleases() };
      } catch (e) {
        // What was found before stays, with why it could not be asked again.
        vers.rel = { at: Date.now(), releases: (vers.rel && vers.rel.releases) || null, error: lookupText(e) };
      }
      versDraw();
    }
    for (const v of due) {
      try {
        vers.kube[v] = { at: Date.now(), vulns: await lookVulns(v) };
      } catch (e) {
        // What was found before stays, with why it could not be asked again.
        vers.kube[v] = { at: Date.now(), vulns: (vers.kube[v] && vers.kube[v].vulns) || null, error: lookupText(e) };
      }
    }
    // Releases no cluster runs any more are forgotten.
    const run = new Set(upstreamsOf(page));
    for (const v of Object.keys(vers.kube)) if (!run.has(v)) delete vers.kube[v];
    writeStore('localStorage', VERS_KEY, JSON.stringify({ self: vers.self, kube: vers.kube, rel: vers.rel }));
  } finally {
    vers.busy = false;
  }
  versDraw();
  renderNav();
}

// maybeVersions keeps the menu's count of what the updates page marks: the
// server's part is asked for once an hour, the lookups when they are due.
function maybeVersions() {
  if (Date.now() - vers.asked < 3600e3) return;
  vers.asked = Date.now();
  api('versions').then(page => checkVersions(page), () => {});
}

// versionIssues counts what the updates page marks for a cluster: an agent
// of another version than the server, each vulnerability of its Kubernetes
// that a newer version fixes, each Kubernetes release of it that gets no
// more patches or has a newer patch out, and, for admins of everything, a
// newer Kartal Gözü.
function versionIssues(c) {
  if (!c) return 0;
  let n = c.agentDiffers ? 1 : 0;
  const page = vers.page;
  if (!page || !page.server.lookups) return n;
  const pc = page.clusters.find(x => x.name === c.name);
  const ids = new Set();
  for (const k of (pc && pc.kubernetes) || []) {
    for (const v of (vers.kube[k.upstream] && vers.kube[k.upstream].vulns) || []) if (v.fixed) ids.add(v.id);
    const st = vers.rel && kubeStanding(k.upstream, vers.rel.releases);
    if (st && (st.state === 'ended' || st.state === 'behind')) ids.add('release:' + k.upstream);
  }
  n += ids.size;
  if (canEverywhere('admin') && vers.self && vers.self.value && vers.self.value.state === 'behind') n++;
  return n;
}

// outLink links to a page of the web, in a tab of its own. The address
// comes from a service's answer, so it is used only when it is one.
function outLink(href, ...children) {
  return h('a', { href: /^https:\/\//.test(String(href)) ? href : null, target: '_blank', rel: 'noopener noreferrer' }, ...children);
}

function sevPill(severity) {
  const kind = !severity ? 'idle' : severity === 'CRITICAL' || severity === 'HIGH' ? 'bad' : severity === 'MODERATE' || severity === 'MEDIUM' ? 'warn' : 'idle';
  return h('span', { class: 'upd-sev status-' + kind }, t(severity ? 'sev.' + severity : 'sev.unknown'));
}

function knownVersion(v) {
  return !!v && v.trim() !== '' && v.trim() !== 'dev';
}

function renderUpdates(page) {
  const looks = page.server.lookups;
  const words = wordsOf(state.q);
  return [
    panel(null, h('div', { class: 'issue' },
      h('div', { class: 'what' },
        h('div', { class: 'detail' }, t('updHint')),
        looks ? null : h('div', { class: 'detail status-warn' }, t('updOff'))),
      looks ? h('div', { class: 'actions' },
        h('button', { type: 'button', class: 'btn', disabled: vers.busy, onclick: () => checkVersions(page, true) },
          vers.busy ? t('updLooking') : t('updAgain'))) : null)),
    updSelf(page),
    updAgents(page, words),
    updKube(page, words),
  ];
}

// updSelf is the server's version against its repository.
function updSelf(page) {
  const s = page.server;
  const got = vers.self && vers.self.key === s.version + '@' + s.repo ? vers.self : null;
  const v = got && got.value;
  let mark = null;
  if (!s.lookups) mark = null;
  else if (!got) mark = h('span', { class: 'muted' }, vers.busy ? t('updLooking') : t('updNotYet'));
  else if (got.error) mark = h('span', { class: 'status-bad' }, t('updFailed', got.error));
  else if (v.state === 'current') mark = pill('✓ ' + t('updCurrent'), 'ok');
  else if (v.state === 'behind') mark = pill(v.behind === 1 ? t('updOneBehind') : t('updBehind', v.behind), 'warn');
  const rows = [h('div', { class: 'issue' },
    h('div', { class: 'what' },
      h('div', { class: 'title' }, t('updServer'), ' ', mono(s.version || 'dev')),
      h('div', { class: 'detail' }, t('updFrom', s.repo), ' · ', outLink('https://github.com/' + s.repo, 'GitHub'), ' · ',
        h('a', { href: '_ui/licenses.txt', target: '_blank' }, t('updLicenses')),
        v && v.dirty ? ' · ' + t('updDirty') : null,
        got && !got.error ? ' · ' + t('updChecked', ago(got.at)) : null),
      v && v.state === 'unknown' ? h('div', { class: 'detail status-warn' }, t('upd.' + v.reason, v.sha || v.ref || '', v.count || 0)) : null),
    mark)];
  if (v && v.state === 'behind') {
    for (const c of v.commits) {
      rows.push(h('div', { class: 'issue' }, h('div', { class: 'what' },
        h('div', { class: 'title' }, outLink(c.url, c.title || c.sha.slice(0, 7))),
        h('div', { class: 'detail' }, mono(c.sha.slice(0, 7)), ' · ', age(c.date)))));
    }
    rows.push(h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' },
      v.behind > v.commits.length ? t('updMore', v.behind - v.commits.length) + ' · ' : null, outLink(v.url, t('updAll'))))));
  }
  return panel('Kartal Gözü', rows);
}

// updAgents compares each cluster's agent with the server.
function updAgents(page, words) {
  const rows = page.clusters.filter(c => matches(words, [c.name, c.agentVersion]));
  if (!rows.length) return null;
  const comparable = knownVersion(page.server.version);
  return panel(t('updAgents'), [
    rows.map(c => h('div', { class: 'issue' },
      h('div', { class: 'what' },
        h('div', { class: 'title' }, h('a', { href: routeHash({ cluster: c.name, view: 'overview', ns: '' }) }, c.name)),
        h('div', { class: 'detail' }, c.agentVersion ? mono(c.agentVersion) : t('updAgentNone'))),
      !c.agentVersion || !comparable || !knownVersion(c.agentVersion) ? null
        : c.agentDiffers ? pill('≠ ' + t('updAgentDiffers', page.server.version), 'warn') : pill('✓ ' + t('updAgentSame'), 'ok'))),
    h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, t('updAgentHint')))),
  ]);
}

// updKube is each cluster's Kubernetes versions with their known
// vulnerabilities, a panel each.
function updKube(page, words) {
  const looks = page.server.lookups;
  const out = [];
  for (const c of page.clusters) {
    for (const k of c.kubernetes) {
      const found = looks ? vers.kube[k.upstream] : null;
      const all = (found && found.vulns) || [];
      const vulns = all.filter(v => matches(words, [c.name, k.version, v.id, v.summary].concat(v.aliases)));
      if (words.length && !vulns.length && !matches(words, [c.name, k.version])) continue;
      const where = [k.apiServer ? t('updWhereAPI') : null,
        k.nodes && k.nodes.length ? (k.nodes.length === 1 ? t('updOneNode') : t('updNodes', k.nodes.length)) : null].filter(Boolean).join(', ');
      let mark = null;
      if (looks && !found) mark = h('span', { class: 'muted' }, vers.busy ? t('updLooking') : t('updNotYet'));
      else if (found && found.vulns && !all.length) mark = pill('✓ ' + t('updNoVulns'), 'ok');
      else if (all.length) {
        const fixable = all.filter(v => v.fixed).length;
        mark = h('span', { class: fixable ? 'status-warn' : 'muted' }, t('updVulns', all.length, fixable));
      }
      const title = h('span', null, c.name, ' · ', mono(k.version), where ? h('span', { class: 'muted', title: (k.nodes || []).join(', ') || null }, ' · ' + where) : null);
      const rows = vulns.map(v => h('div', { class: 'issue' },
        sevPill(v.severity),
        h('div', { class: 'what' },
          h('div', { class: 'title' }, v.summary || v.id),
          h('div', { class: 'detail' }, outLink(v.url, mono(v.id)), v.aliases.length ? ' · ' + v.aliases.join(', ') : null)),
        v.fixed ? h('span', { class: 'status-warn' }, t('updFixedIn', v.fixed)) : h('span', { class: 'muted' }, t('updNoFix'))));
      if (found && found.error) {
        rows.unshift(h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail status-bad' }, t('updFailed', found.error)))));
      }
      if (looks) rows.unshift(updRelease(k));
      out.push(panel(null, [h('h2', null, t('updKube'), ' ', title, h('span', { class: 'toolbar-end' }, mark)), rows]));
    }
  }
  if (!out.length) return words.length ? emptyState(t('noMatch')) : emptyState(t('updNoKube'));
  return [out, h('div', { class: 'more-note' }, t('updDistro'))];
}

// updRelease is how a Kubernetes release that runs stands against the
// newest ones: its minor version gets no more patches, a newer patch of it
// is out, or it is the newest.
function updRelease(k) {
  const rel = vers.rel;
  if (!rel) return h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail muted' }, vers.busy ? t('updLooking') : t('updNotYet'))));
  if (!rel.releases) return h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail status-bad' }, t('updFailed', rel.error))));
  const st = kubeStanding(k.upstream, rel.releases);
  const minor = k.upstream.split('.').slice(0, 2).join('.');
  const newest = h('div', { class: 'detail' }, st.newest ? [t('updRelNewest', st.newest, ago(st.newestDate)), ' · '] : null,
    outLink(KUBE_RELEASES, 'GitHub'), rel.error ? ' · ' + t('updFailed', rel.error) : null);
  let title;
  let mark;
  let more = null;
  if (st.state === 'ended') {
    title = t('updRelEnded', minor);
    more = h('div', { class: 'detail status-bad' }, t('updRelEndedHint', st.oldest),
      st.patch ? ' ' + t('updRelLast', st.patch) : null);
    mark = pill('⚠ ' + t('updRelEndedPill'), 'bad');
  } else if (st.state === 'behind') {
    title = t('updRelBehind', st.patch, minor);
    mark = pill(t('updRelBehindPill'), 'warn');
  } else if (st.state === 'current') {
    title = t('updRelCurrent', minor);
    mark = pill('✓ ' + t('updRelCurrentPill'), 'ok');
  } else {
    title = t('updRelUnknown', k.upstream);
  }
  return h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'title' }, title), more, newest), mark);
}

// ---------------------------------------------------------------- URL checks

// hourBars draws a check's last 24 hours, a bar an hour.
function hourBars(hours) {
  return h('div', { class: 'hour-bars' }, hours.map(x => {
    const from = new Date(when(x.start)).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const level = !x.checks ? 'none' : !x.failed ? 'ok' : x.failed * 10 <= x.checks ? 'warn' : 'bad';
    return h('span', { class: 'hour ' + level, title: x.checks ? t('hourFailed', from, x.failed, x.checks) : t('hourNone', from) });
  }));
}

function renderUptime({ checks, where, loadError }) {
  const head = panel(null, h('div', { class: 'issue' },
    h('div', { class: 'what' },
      h('div', { class: 'detail' }, t('checksHint')),
      canEverywhere('admin') ? h('div', { class: where ? 'detail' : 'detail status-warn' }, where ? t('mailWhere', where) : t('mailNotKept')) : null,
      loadError ? h('div', { class: 'detail status-bad' }, t('mailLoadError', loadError)) : null),
    h('div', { class: 'actions' }, actionButton(t('addCheck'), () => checkDialog(), { role: 'admin', cap: null, where: null }))));
  if (!checks.length) return [head, emptyState(t('noChecks'))];
  const words = wordsOf(state.q);
  const rows = checks.filter(c => matches(words, [c.name, c.url, c.last && c.last.error]));
  if (!rows.length) return [head, emptyState(t('noMatch'))];
  const admin = canEverywhere('admin');
  const status = c => {
    if (!c.last) return pill(t('check.waiting'), 'warn');
    return [pill(t(c.last.ok ? 'check.up' : 'check.down'), c.last.ok ? 'ok' : 'bad'),
      c.since ? h('div', { class: 'muted small-text' }, t('upFor', ago(c.since))) : null];
  };
  const uptime = c => {
    if (c.uptime == null) return '—';
    const v = Math.floor(c.uptime * 10) / 10;
    return h('span', { class: v >= 99.5 ? null : v >= 95 ? 'status-warn' : 'status-bad' }, v + '%');
  };
  return [
    head,
    h('table', null,
      h('thead', null, h('tr', null, ['status', 'check', 'last24h', 'uptime', 'response', 'certificate'].map(k => h('th', null, t('col.' + k))),
        admin ? h('th') : null)),
      h('tbody', null, rows.map(c => h('tr', { class: c.last && !c.last.ok ? 'problem' : null },
        h('td', null, status(c)),
        h('td', { class: 'check-cell' },
          h('strong', null, c.name),
          h('div', null, h('a', { class: 'check-url mono', href: c.url, target: '_blank', rel: 'noopener noreferrer' }, c.url)),
          c.last && !c.last.ok ? h('div', { class: 'status-bad small-text' }, c.last.error) : null),
        h('td', null, hourBars(c.hours)),
        h('td', null, uptime(c)),
        h('td', { title: c.avgMs ? 'Ø ' + c.avgMs + ' ms' : null }, c.last ? c.last.ms + ' ms' : '—'),
        h('td', { title: c.last && c.last.cert ? c.last.cert.subject + (c.last.cert.issuer ? ' · ' + c.last.cert.issuer : '') : null },
          c.last && c.last.cert ? expiresCell(c.last.cert.notAfter) : '—'),
        admin ? h('td', { class: 'actions-cell' }, h('div', { class: 'actions' },
          button(t('edit'), () => checkDialog(c)),
          button(t('removeCheck'), () => removeCheck(c), 'danger'))) : null)))),
  ];
}

async function removeCheck(c) {
  const ok = await ask({ title: t('removeCheckTitle'), message: t('removeCheckConfirm', c.name), confirm: t('removeCheck'), danger: true });
  if (!ok) return;
  try {
    await api('checks/' + enc(c.id), { method: 'DELETE' });
    toast(t('checkRemoved'));
    refresh();
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
  }
}

// checkDialog adds a check, or changes c; it can try the address first.
function checkDialog(c, preset) {
  const field = (label, input, help) => h('label', { class: 'field' }, h('span', null, label), input,
    help ? h('span', { class: 'muted small-text' }, help) : null);
  const name = h('input', { type: 'text', value: c ? c.name : (preset && preset.name) || '', maxlength: '100', autocomplete: 'off', spellcheck: 'false' });
  const url = h('input', { type: 'text', inputmode: 'url', value: c ? c.url : (preset && preset.url) || '', placeholder: 'portal.example.org/healthz', autocomplete: 'off', spellcheck: 'false' });
  const every = c ? c.interval : 60;
  // A check set through the API may ask at another interval; it stays.
  const intervals = [...new Set([30, 60, 120, 300, 600, 1800, 3600, every])].sort((a, b) => a - b);
  const interval = h('select', null, intervals.map(s => h('option', { value: String(s), selected: s === every }, span(s * 1000))));
  const timeout = h('input', { type: 'number', min: '1', max: '60', value: String(c ? c.timeout : 10) });
  const status = h('input', { type: 'number', min: '100', max: '599', value: c && c.status ? String(c.status) : '', placeholder: '200' });
  const contains = h('input', { type: 'text', value: (c && c.contains) || '', maxlength: '200', spellcheck: 'false' });
  const insecure = h('input', { type: 'checkbox', checked: !!(c && c.insecure) });
  const note = h('div', { class: 'form-status', role: 'status' });
  const say = (text, kind) => {
    note.className = kind ? 'form-status ' + kind : 'form-status';
    note.textContent = text;
  };
  const body = () => ({
    name: name.value, url: url.value, interval: Number(interval.value), timeout: Number(timeout.value) || 0,
    status: Number(status.value) || 0, contains: contains.value, insecure: insecure.checked,
  });
  const buttons = [];
  const busy = on => buttons.forEach(b => { b.disabled = on; });
  const tryIt = async () => {
    busy(true);
    say(t('trying'));
    try {
      const r = await api('checks/try', { method: 'POST', body: body() });
      const cert = r.cert ? ' · ' + t('certUntil', new Date(when(r.cert.notAfter)).toLocaleDateString()) : '';
      say((r.ok ? t('tryOK', r.status, r.ms) : '✗ ' + r.error) + cert, r.ok ? 'ok' : 'bad');
    } catch (e) {
      if (e.status !== 401) say(e.message, 'bad');
    }
    busy(false);
  };
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      busy(true);
      try {
        await api(c ? 'checks/' + enc(c.id) : 'checks', { method: c ? 'PUT' : 'POST', body: body() });
        close();
        toast(t('checkSaved'));
        refresh();
      } catch (err) {
        if (err.status !== 401) say(err.message, 'bad');
        busy(false);
      }
    },
  },
  h('h2', null, c ? t('editCheck') : t('newCheck')),
  field(t('checkURL'), url, t('checkURLHelp')),
  field(t('checkName'), name),
  h('div', { class: 'field-row' }, field(t('checkInterval'), interval), field(t('checkTimeout'), timeout)),
  h('div', { class: 'field-row' }, field(t('checkStatus'), status, t('checkStatusHelp')), field(t('checkContains'), contains)),
  h('label', { class: 'check-line' }, insecure, t('checkInsecure')),
  note,
  h('div', { class: 'dialog-actions' },
    buttons[0] = button(t('tryCheck'), tryIt),
    h('span', { class: 'grow' }),
    buttons[1] = button(t('cancel'), () => close()),
    buttons[2] = h('button', { type: 'submit', class: 'btn primary' }, t('save'))));
  const close = modal(form);
  url.focus();
}

// ---------------------------------------------------------------- app metrics

// metricValue writes a watched value for people, going by what the
// metric's name says it measures.
function metricValue(w, v) {
  if (v == null || !Number.isFinite(v)) return '—';
  const per = w.rate ? '/s' : '';
  if (/_bytes(_total)?$/.test(w.metric)) return bytes(Math.max(0, v)) + per;
  // Past that it is a time of day, not how long something took.
  if (/_(seconds|saniye)$/.test(w.metric) && !w.rate && Math.abs(v) < 1e9) return fmtSeconds(v);
  return compact(v) + per;
}
function compact(v) {
  const a = Math.abs(v);
  if (a >= 1e9) return +(v / 1e9).toFixed(2) + 'G';
  if (a >= 1e6) return +(v / 1e6).toFixed(2) + 'M';
  if (a >= 1e4) return +(v / 1e3).toFixed(1) + 'k';
  if (a >= 100) return String(Math.round(v));
  return String(+v.toPrecision(3));
}
// labelsText writes labels the way Prometheus does: {code="500"}.
function labelsText(labels) {
  const keys = Object.keys(labels || {}).sort();
  return keys.length ? '{' + keys.map(k => k + '="' + labels[k] + '"').join(', ') + '}' : '';
}
function watchPath(ns, id) {
  return clusterPath() + '/namespaces/' + enc(ns) + '/watches' + (id ? '/' + enc(id) : '');
}
// targetLink opens the workload or pod a watch reads.
function targetLink(ns, target) {
  const [kind, name] = target.split('/');
  return openLink(kind, ns, name, target);
}

function renderAppMetrics({ watches, where, loadError }, store) {
  const hours = state.watchHours || 1;
  const head = panel(null, h('div', { class: 'issue' },
    h('div', { class: 'what' },
      h('div', { class: 'detail' }, t('watchesHint')),
      canIn('operator', state.ns) ? h('div', { class: where ? 'detail' : 'detail status-warn' }, where ? t('mailWhere', where) : t('mailNotKept')) : null,
      loadError ? h('div', { class: 'detail status-bad' }, t('mailLoadError', loadError)) : null),
    h('div', { class: 'actions' },
      agentAllows('scrape') ? button(t('findSources'), findSources, 'primary') : null,
      [1, 6, 24].map(n => h('button', {
        type: 'button', class: n === hours ? 'chip active' : 'chip',
        onclick: () => {
          state.watchHours = n;
          state.data = null;
          renderContent();
          refresh();
        },
      }, n === 1 ? t('last1h') : n === 6 ? t('last6h') : t('last24h'))))));
  const found = sourcesPanel();
  const kept = storePanel(store);
  if (!watches.length) return [head, found, kept, found ? null : emptyState(t('noWatches'))];
  const words = wordsOf(state.q);
  const rows = watches.filter(w => matches(words, [w.name, w.metric, w.target, w.namespace, labelsText(w.labels)]));
  return [head, found, kept, rows.length ? h('div', { class: 'watch-grid' }, rows.map(watchCard)) : emptyState(t('noMatch'))];
}

// Sources are the workloads found to expose metrics, kept while the page
// shows the same cluster and namespace. Finding them asks a pod of every
// workload, so it is done only on request.
function sourcesKey() { return state.cluster + '|' + state.ns; }

async function findSources() {
  const key = sourcesKey();
  state.sources = { key, loading: true };
  renderContent();
  try {
    const value = await api(clusterPath() + '/metric-sources' + (state.ns ? '?namespace=' + enc(state.ns) : ''));
    if (state.sources && state.sources.key === key) state.sources = { key, value };
  } catch (e) {
    if (e.status === 401) return;
    if (state.sources && state.sources.key === key) state.sources = { key, error: e };
  }
  if (state.view === 'appmetrics') renderContent();
}

function sourcesPanel() {
  const s = state.sources;
  if (!s || s.key !== sourcesKey()) return null;
  if (s.loading) return panel(t('findSources'), h('div', { class: 'empty-note' }, t('findingSources')));
  if (s.error) return errorPanel(s.error);
  const { sources, tried, unfinished } = s.value;
  const words = wordsOf(state.q);
  const rows = sources.filter(x => matches(words, [x.namespace, x.workload, x.pod]));
  return panel(t('sourcesTitle', sources.length), [
    h('div', { class: 'issue' }, h('div', { class: 'what' },
      h('div', { class: 'detail' }, sources.length ? t('sourcesHint') : t('noSources', tried)),
      unfinished ? h('div', { class: 'detail status-warn' }, t('sourcesUnfinished')) : null)),
    rows.length ? h('table', { class: 'flat' },
      h('thead', null, h('tr', null, ['namespace', 'workload', 'address', 'metrics'].map(k => h('th', null, t('col.' + k))), h('th'))),
      h('tbody', null, rows.map(x => h('tr', null,
        h('td', null, nsLink(x.namespace)),
        h('td', null, h('strong', null, x.workload)),
        h('td', { class: 'mono' }, ':' + x.port + x.path),
        h('td', null, x.metrics),
        h('td', { class: 'actions-cell' }, button(t('openMetrics'), () => openSource(x)),
          state.storeOn && canIn('operator', x.namespace)
            ? button(t('collectAlways'), () => collectDialog({ ns: x.namespace, owner: x.workload, pod: x.pod, port: x.port, path: x.path }))
            : null))))) : null,
  ], 'sources');
}

// pendingScrape is where the next Metrics tab opened from a source reads,
// instead of the port it would pick itself.
let pendingScrape = null;

function openSource(x) {
  let [kind, name] = x.workload.split('/');
  // Only these kinds have the tab; for the others, such as a Job's pod or a
  // node's static pod, the pod itself is opened.
  if (!['Deployment', 'StatefulSet', 'DaemonSet'].includes(kind)) [kind, name] = ['Pod', x.pod];
  pendingScrape = { ns: x.namespace, name, pod: x.pod, port: x.port, path: x.path };
  openDetail({ gvr: KIND_API[kind], ns: x.namespace, name }, 'scrape');
}

function watchCard(w) {
  const guides = [];
  if (w.above != null) guides.push({ label: upper(t('limitAbove')), value: w.above });
  if (w.below != null) guides.push({ label: upper(t('limitBelow')), value: w.below });
  const what = [t('agg.' + w.aggregate), w.metric + labelsText(w.labels), w.rate ? t('perSecond') : null].filter(Boolean).join(' · ');
  return h('section', { class: w.past ? 'watch-card past' : 'watch-card' },
    lineChart({ title: w.name, points: w.points || [], value: p => p.v, format: v => metricValue(w, v), guides, empty: w.error ? '—' : t('noPointsYet') }),
    h('div', { class: 'watch-meta' },
      h('div', null, nsLink(w.namespace), ' · ', targetLink(w.namespace, w.target), w.pods ? h('span', { class: 'muted' }, ' · ' + t('podsRead', w.pods)) : null),
      h('div', { class: 'mono muted small-text', title: ':' + w.port + w.path }, what)),
    w.error ? h('div', { class: 'status-bad small-text' }, w.error) : null,
    state.storeOn || canIn('operator', w.namespace) ? h('div', { class: 'actions' },
      state.storeOn ? button(t('explore'), () => exploreWatch(w)) : null,
      canIn('operator', w.namespace) ? [
        button(t('edit'), () => watchDialog({ watch: w })),
        button(t('removeWatch'), () => removeWatch(w), 'danger')] : null) : null);
}

async function removeWatch(w) {
  const ok = await ask({ title: t('removeWatchTitle'), message: t('removeWatchConfirm', w.name), confirm: t('removeWatch'), danger: true });
  if (!ok) return;
  try {
    await api(watchPath(w.namespace, w.id), { method: 'DELETE' });
    toast(t('watchRemoved'));
    refresh();
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
  }
}


// ---------------------------------------------------------------- metric store

// loadStore reads the metric store and the targets it collects here; null
// when the server keeps no store.
async function loadStore(signal) {
  const q = new URLSearchParams({ cluster: state.cluster });
  if (state.ns) q.set('namespace', state.ns);
  try {
    const [stats, targets] = await Promise.all([api('store', { signal }), api('store/targets?' + q, { signal })]);
    state.storeOn = true;
    return { stats, targets };
  } catch (e) {
    if (e.status !== 404) throw e;
    state.storeOn = false;
    return null;
  }
}

// storeKnown finds out once whether the server keeps a store, for the
// pages that offer to collect.
function storeKnown(then) {
  if (state.storeOn !== undefined || Date.now() < (state.storeAgain || 0)) return;
  // A server that does not answer is asked again later, not by the page
  // drawn when it did not.
  state.storeAgain = Date.now() + 30000;
  api('store').then(() => { state.storeOn = true; }, e => { if (e.status === 404 || e.status === 403) state.storeOn = false; })
    .then(() => { if (state.storeOn !== undefined) then(); });
}

function collectPath(ns, id) {
  return clusterPath() + '/namespaces/' + enc(ns) + '/collect' + (id ? '/' + enc(id) : '');
}

function storePanel(store) {
  if (!store) return null;
  const { stats, targets } = store;
  const admin = canEverywhere('admin');
  const summary = [bytes(stats.bytes), t('storeDays', stats.days.length), t('storeSeries', stats.series),
    t('storeEvery', span(stats.interval * 1000)), stats.retentionDays ? t('keptDays', stats.retentionDays) : t('keptForever')].join(' · ');
  const words = wordsOf(state.q);
  const rows = targets.filter(x => matches(words, [x.namespace, x.target, x.include, x.exclude]));
  return panel(t('storeTitle'), [
    h('div', { class: 'issue' },
      h('div', { class: 'what' },
        h('div', null, h('strong', null, summary)),
        h('div', { class: 'detail' }, t('storeHint')),
        stats.loadError ? h('div', { class: 'detail status-bad' }, t('mailLoadError', stats.loadError)) : null),
      admin ? h('div', { class: 'actions' },
        button(t('storeSettings'), () => storeSettingsDialog(stats)),
        button(t('storeDelete'), () => storeDeleteDialog(stats), 'danger')) : null),
    rows.length ? h('table', { class: 'flat' },
      h('thead', null, h('tr', null, ['namespace', 'target', 'address', 'pods', 'samples', 'lastRead', 'status'].map(k => h('th', null, t('col.' + k))), h('th'))),
      h('tbody', null, rows.map(x => h('tr', null,
        h('td', null, nsLink(x.namespace)),
        h('td', null, targetLink(x.namespace, x.target)),
        h('td', { class: 'mono', title: [x.include && '+ ' + x.include, x.exclude && '− ' + x.exclude].filter(Boolean).join('\n') || null },
          ':' + x.port + x.path, x.include || x.exclude ? h('span', { class: 'muted' }, ' ⧩') : null),
        h('td', null, x.last ? String(x.pods) : '—', x.failed ? h('span', { class: 'status-bad' }, ' · ' + t('podsFailed', x.failed)) : null),
        h('td', null, x.last ? compact(x.samples) : '—'),
        h('td', null, x.last ? age(x.last) : '—'),
        h('td', { class: 'small-text' }, x.error ? [h('span', { class: 'status-bad' }, x.error), policyHint(x.namespace, x.target, x.port, x.error)]
          : x.last ? pill('✓', 'ok') : h('span', { class: 'muted' }, t('notReadYet'))),
        h('td', { class: 'actions-cell' }, button(t('explore'), () => exploreTarget(x)), canIn('operator', x.namespace) ? [
          button(t('edit'), () => collectDialog({ target: x })),
          button(t('collectRemove'), () => removeCollect(x), 'danger')] : null))))) : h('div', { class: 'empty-note' }, targets.length ? t('noMatch') : t('noTargets')),
  ], 'store');
}

async function removeCollect(x) {
  const ok = await ask({ title: t('collectRemoveTitle'), message: t('collectRemoveConfirm', x.target), confirm: t('collectRemove'), danger: true });
  if (!ok) return;
  try {
    await api(collectPath(x.namespace, x.id), { method: 'DELETE' });
    toast(t('collectRemoved'));
    refresh();
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
  }
}

function dialogField(label, input, help) {
  return h('label', { class: 'field' }, h('span', null, label), input, help ? h('span', { class: 'muted small-text' }, help) : null);
}
function formNote() {
  const note = h('div', { class: 'form-status', role: 'status' });
  note.say = (text, kind) => {
    note.className = kind ? 'form-status ' + kind : 'form-status';
    note.textContent = text;
  };
  return note;
}

// collectDialog collects every metric of a workload or pod, or changes
// what target collects.
function collectDialog({ target: x, ns, owner, pod, port, path }) {
  if (x) ns = x.namespace;
  // Only these kinds are collected whole; any other pod is collected by itself.
  if (!/^(Deployment|StatefulSet|DaemonSet)\//.test(owner || '')) owner = null;
  const targets = x ? [x.target] : [...new Set([owner, pod && 'Pod/' + pod].filter(Boolean))];
  const pick = h('select', { disabled: !!x }, targets.map(v => h('option', { value: v }, v)));
  const portIn = h('input', { type: 'text', inputmode: 'numeric', value: x ? x.port : port || '', autocomplete: 'off' });
  const pathIn = h('input', { type: 'text', class: 'mono', value: x ? x.path : path || '/metrics', autocomplete: 'off', spellcheck: 'false' });
  const include = h('input', { type: 'text', class: 'mono', value: (x && x.include) || '', maxlength: '500', placeholder: 'http_.*|process_.*', spellcheck: 'false' });
  const exclude = h('input', { type: 'text', class: 'mono', value: (x && x.exclude) || '', maxlength: '500', placeholder: 'go_gc_.*', spellcheck: 'false' });
  const note = formNote();
  const save = h('button', { type: 'submit', class: 'btn primary' }, t('save'));
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      save.disabled = true;
      try {
        await api(collectPath(ns, x && x.id), {
          method: x ? 'PUT' : 'POST',
          body: { target: pick.value, port: portIn.value.trim(), path: pathIn.value.trim(), include: include.value.trim(), exclude: exclude.value.trim() },
        });
        close();
        toast(t('collectSaved'));
        if (state.view === 'appmetrics') refresh();
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        save.disabled = false;
      }
    },
  },
  h('h2', null, t('collectTitle')),
  h('p', { class: 'muted' }, t('collectHelp')),
  dialogField(t('col.target'), pick),
  h('div', { class: 'field-row' }, dialogField(t('port'), portIn), dialogField(t('path'), pathIn)),
  dialogField(t('collectInclude'), include, t('collectPatternHelp')),
  dialogField(t('collectExclude'), exclude),
  note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), save));
  const close = modal(form);
  (x ? include : portIn.value ? save : portIn).focus();
}

function storeSettingsDialog(stats) {
  const every = stats.interval;
  const intervals = [...new Set([10, 15, 30, 60, 120, 300, 600, 1800, 3600, every])].sort((a, b) => a - b);
  const interval = h('select', null, intervals.map(s => h('option', { value: String(s), selected: s === every }, span(s * 1000))));
  const days = h('input', { type: 'number', min: '0', max: '36500', step: '1', value: String(stats.retentionDays || 0) });
  const note = formNote();
  const save = h('button', { type: 'submit', class: 'btn primary' }, t('save'));
  const form = h('form', {
    class: 'dialog',
    onsubmit: async e => {
      e.preventDefault();
      save.disabled = true;
      try {
        await api('store/config', { method: 'PUT', body: { interval: Number(interval.value), retentionDays: Number(days.value) || 0 } });
        close();
        toast(t('storeSaved'));
        refresh();
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        save.disabled = false;
      }
    },
  },
  h('h2', null, t('storeSettingsTitle')),
  stats.dir ? h('p', { class: 'muted small-text' }, t('storeDir', stats.dir)) : null,
  h('div', { class: 'field-row' }, dialogField(t('storeInterval'), interval), dialogField(t('storeRetention'), days, t('storeRetentionHelp'))),
  note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), save));
  const close = modal(form);
  interval.focus();
}

// localInput writes a moment for a datetime-local field, and fromLocal reads
// one back.
function localInput(ms) {
  const d = new Date(ms - new Date(ms).getTimezoneOffset() * 60000);
  return d.toISOString().slice(0, 16);
}
function fromLocal(v) {
  const ms = Date.parse(v);
  return Number.isFinite(ms) ? ms : NaN;
}

function storeDeleteDialog(stats) {
  const first = stats.days.length ? Date.parse(stats.days[0].day + 'T00:00:00Z') : Date.now() - 86400000;
  const fromIn = h('input', { type: 'datetime-local', value: localInput(first) });
  const toIn = h('input', { type: 'datetime-local', value: localInput(Date.now()) });
  const set = (from, to) => {
    fromIn.value = localInput(from);
    toIn.value = localInput(to);
  };
  const day = 86400000;
  const chips = h('div', { class: 'chips' },
    [7, 30, 90].map(n => h('button', { type: 'button', class: 'chip', onclick: () => set(first, Date.now() - n * day) }, t('storeOlder', n))),
    h('button', { type: 'button', class: 'chip', onclick: () => set(first, Date.now()) }, t('storeAll')));
  const list = stats.days.length ? h('div', { class: 'day-list' }, h('table', { class: 'flat' },
    h('tbody', null, stats.days.slice().reverse().map(d => h('tr', null, h('td', { class: 'mono' }, d.day), h('td', null, bytes(d.bytes)),
      h('td', { class: 'actions-cell' }, h('button', {
        type: 'button', class: 'chip', onclick: () => {
          const start = Date.parse(d.day + 'T00:00:00Z');
          set(start, start + day - 1);
        },
      }, t('storeThisDay')))))))) : null;
  const note = formNote();
  const del = h('button', { type: 'submit', class: 'btn primary danger-primary' }, t('storeDelete'));
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      const from = fromLocal(fromIn.value);
      const to = fromLocal(toIn.value);
      if (!Number.isFinite(from) || !Number.isFinite(to) || from > to) {
        note.say(t('storeBadRange'), 'bad');
        return;
      }
      const sure = await ask({ title: t('storeDeleteTitle'), message: t('storeDeleteConfirm', new Date(from).toLocaleString(), new Date(to).toLocaleString()), confirm: t('storeDelete'), danger: true });
      if (!sure) return;
      del.disabled = true;
      try {
        // The field has no seconds: its last minute goes as a whole.
        const res = await api('store/delete', { method: 'POST', body: { from: Math.max(0, from), to: to + 59999 } });
        close();
        toast(t('storeDeleted', bytes(Math.max(0, res.freed))));
        refresh();
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        del.disabled = false;
      }
    },
  },
  h('h2', null, t('storeDeleteTitle')),
  h('p', { class: 'muted' }, t('storeDeleteHelp')),
  h('div', { class: 'field-row' }, dialogField(t('storeFrom'), fromIn), dialogField(t('storeTo'), toIn)),
  chips,
  list,
  note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), del));
  const close = modal(form);
  fromIn.focus();
}

// ---------------------------------------------------------------- explore

// Explore charts queries over the metric store, as Grafana's Explore does:
// several queries at once, any range of time, zooming by dragging across
// the chart, a legend to pick series, a table of their values and a CSV.

// A series is drawn with a mark: one of the theme's eight colours (--series-1
// … in app.css, told apart side by side, and recoloured with the theme), then
// the same colours again with dashed lines, then with dotted ones. Past those
// a series is drawn grey, and told by its name in the legend and under the
// pointer, not by a colour that would say it is another one.
const SERIES_COLORS = 8;
const SERIES_DASHES = ['', 'dashed', 'dotted'];
const SERIES_MARKS = SERIES_COLORS * SERIES_DASHES.length;
const EX_RANGES = ['5m', '15m', '1h', '3h', '6h', '12h', '24h', '2d', '7d', '30d'];
const EX_STEPS = [0, 15, 30, 60, 300, 900, 3600];
const EX_REFRESH = [0, 10, 30, 60, 300];
const EX_UNITS = ['auto', 'none', 'bytes', 'bytesSec', 'seconds', 'ms', 'percentUnit', 'percent', 'perSec'];
const NICE_STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400].map(s => s * 1000);
// For completion; the server knows them all the same.
const EX_FUNCS = ['abs', 'absent', 'absent_over_time', 'avg', 'avg_over_time', 'bottomk', 'ceil', 'changes', 'clamp',
  'clamp_max', 'clamp_min', 'count', 'count_over_time', 'day_of_month', 'day_of_week', 'days_in_month', 'delta', 'deriv',
  'exp', 'floor', 'group', 'histogram_quantile', 'hour', 'idelta', 'increase', 'irate', 'label_join', 'label_replace',
  'last_over_time', 'ln', 'log10', 'log2', 'max', 'max_over_time', 'min', 'min_over_time', 'minute', 'month',
  'predict_linear', 'present_over_time', 'quantile', 'quantile_over_time', 'rate', 'resets', 'round', 'scalar', 'sgn',
  'sort', 'sort_desc', 'sqrt', 'stddev', 'stddev_over_time', 'stdvar', 'stdvar_over_time', 'sum', 'sum_over_time',
  'time', 'topk', 'vector', 'year'];
const EX_WORDS = ['by', 'without', 'on', 'ignoring', 'group_left', 'group_right', 'bool', 'offset', 'and', 'or', 'unless',
  '$__rate_interval', '$__interval', '$__range'];

const ex = {
  el: null, queries: [], range: '1h', from: 0, to: 0, step: 0, unit: 'auto', mode: 'lines', tab: 'graph',
  hidden: new Set(), auto: 0, timer: 0, interval: 30, seq: 0, ctl: null, zooms: [], last: null, running: false,
  appliedX: null, cache: new Map(), sources: [], ink: new Map(),
};
let exQueryID = 0;

// A query reads the metric store (src ''), or a data source: a Prometheus
// in PromQL as the store, an Elasticsearch through es.
function newQuery(expr = '', legend = '', hidden = false, src = '', es = null) {
  return { id: ++exQueryID, expr, legend, hidden, src, es, builder: false, b: null, res: null, logs: null, error: '' };
}

// sourceOf is a query's data source; null for the metric store.
function sourceOf(q) {
  return q.src ? ex.sources.find(s => s.id === q.src) || { id: q.src, name: q.src, type: 'missing' } : null;
}
function isES(q) {
  const s = sourceOf(q);
  return !!s && s.type === 'elasticsearch';
}
// apiBase is where a query's metric names and labels come from.
function apiBase(q) {
  return q && q.src ? 'datasources/' + enc(q.src) : 'store';
}
function esDefaults(src) {
  return { mode: 'metrics', index: (src && src.index) || '', query: '', metric: 'count', field: '', groupBy: '', size: 10, lines: 100 };
}

function rangeMs(r) {
  const m = /^(\d+)([mhd])$/.exec(r);
  return m ? Number(m[1]) * { m: 60000, h: 3600000, d: 86400000 }[m[2]] : 3600000;
}
function rangeLabel(r) {
  const m = /^(\d+)([mhd])$/.exec(r);
  return m ? m[1] + t('unitShort.' + m[2]) : r;
}
// durText writes milliseconds the way queries do: 90s, 5m, 2h.
function durText(ms) {
  const s = Math.max(1, Math.ceil(ms / 1000));
  if (s % 86400 === 0) return s / 86400 + 'd';
  if (s % 3600 === 0) return s / 3600 + 'h';
  if (s % 60 === 0) return s / 60 + 'm';
  return s + 's';
}

// exploreParam is what the address keeps of the page, to share or reload.
function exploreParam() {
  const x = {
    r: ex.range || [ex.from, ex.to],
    q: ex.queries.map(queryEntry),
  };
  if (ex.step) x.s = ex.step;
  if (ex.dash) x.d = ex.dash;
  if (ex.unit !== 'auto') x.u = ex.unit;
  if (ex.mode !== 'lines') x.m = ex.mode;
  return JSON.stringify(x);
}
function applyExploreParam(raw) {
  let x = null;
  try { x = JSON.parse(raw || 'null'); } catch { x = null; }
  if (!x || typeof x !== 'object') x = {};
  if (Array.isArray(x.r) && x.r.length === 2 && x.r.every(Number.isFinite) && x.r[0] < x.r[1]) {
    ex.range = '';
    [ex.from, ex.to] = x.r;
  } else {
    ex.range = EX_RANGES.includes(x.r) ? x.r : ex.range || '1h';
  }
  ex.step = Number.isFinite(x.s) && x.s >= 1000 ? x.s : 0;
  ex.unit = EX_UNITS.includes(x.u) ? x.u : 'auto';
  ex.mode = ['lines', 'area', 'stacked'].includes(x.m) ? x.m : 'lines';
  const qs = Array.isArray(x.q) ? x.q.filter(Array.isArray).slice(0, 10) : [];
  ex.queries = qs.length ? qs.map(entryQuery) : [newQuery()];
  // A dashboard's panel whose queries are edited here.
  const d = x.d;
  ex.dash = d && typeof d === 'object' && typeof d.id === 'string' && typeof d.p === 'string'
    ? { id: d.id, p: d.p, t: String(d.t || ''), pt: String(d.pt || ''), v: d.v && typeof d.v === 'object' ? d.v : {} } : null;
  ex.hidden.clear();
  ex.zooms = [];
}

// openExplore charts queries, from anywhere in the UI: each one a query,
// or a query and its legend.
function openExplore(queries, range) {
  const x = JSON.stringify({ r: range || ex.range || '1h', q: queries.map(q => (Array.isArray(q) ? q : [q])) });
  go({ view: 'explore', ns: state.ns, x });
}

// targetLabels are the labels the collector gave a target's series.
function targetLabels(cluster, ns, target) {
  const [kind, name] = target.split('/');
  return kind === 'Pod' ? { cluster, namespace: ns, pod: name } : { cluster, namespace: ns, workload: target };
}

// exploreFamily charts a metric that a workload's (or a lone pod's) page
// shows.
function exploreFamily(f, ns, owner, pod) {
  const labels = owner ? targetLabels(state.cluster, ns, owner) : targetLabels(state.cluster, ns, 'Pod/' + pod);
  const name = f.type === 'histogram' ? f.name + '_bucket' : f.name;
  openExplore([[queryFor(name, f.type, labels), f.type === 'histogram' ? 'p95' : '']]);
}

// exploreWatch charts a watched metric over any time: as the watch
// joins it, and pod by pod.
function exploreWatch(w) {
  // The pod's own labels named as the collector's are kept as exported_*.
  const own = {};
  for (const [k, v] of Object.entries(w.labels || {})) own[['cluster', 'namespace', 'pod', 'workload'].includes(k) ? 'exported_' + k : k] = v;
  let q = selectorText(w.metric, Object.assign(targetLabels(w.cluster, w.namespace, w.target), own));
  if (w.rate) q = 'rate(' + q + '[$__rate_interval])';
  openExplore([[(w.aggregate || 'sum') + ' (' + q + ')', w.name], ['sum by (pod) (' + q + ')', '{{pod}}']]);
}

// exploreTarget charts whether a collected target's pods answer.
function exploreTarget(x) {
  openExplore([[selectorText('up', targetLabels(x.cluster, x.namespace, x.target)), '{{pod}}']]);
}

// selectorText writes a selector of a metric with labels.
function selectorText(name, labels) {
  const parts = Object.entries(labels).filter(([, v]) => v !== '' && v != null).map(([k, v]) => k + '="' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"');
  return name + (parts.length ? '{' + parts.join(', ') + '}' : '');
}

// queryFor is a good first query of a metric: the rate of a counter, the
// 95th percentile of a histogram, a gauge as it is.
function queryFor(name, type, labels = {}) {
  if (type === 'histogram' && /_bucket$/.test(name)) {
    return 'histogram_quantile(0.95, sum by (le) (rate(' + selectorText(name, labels) + '[$__rate_interval])))';
  }
  if (type === 'counter' || /_total$/.test(name) || (['histogram', 'summary'].includes(type) && /_(sum|count)$/.test(name))) {
    return 'rate(' + selectorText(name, labels) + '[$__rate_interval])';
  }
  return selectorText(name, labels);
}

function currentRange() {
  if (ex.range) {
    const to = Date.now();
    return [to - rangeMs(ex.range), to];
  }
  return [ex.from, ex.to];
}
function stepFor(from, to) {
  // A step chosen by hand grows if the range would hold more steps than
  // the server gives (11 000).
  if (ex.step) return Math.max(ex.step, Math.ceil((to - from) / 10000 / 1000) * 1000);
  return autoStep(from, to, ex.interval);
}
// autoStep is a round step that splits a range into about points steps,
// none shorter than how often the data is read.
function autoStep(from, to, interval, points = 500) {
  const want = Math.max(interval * 1000, (to - from) / points);
  return NICE_STEPS.find(s => s >= want) || Math.ceil(want / 86400000) * 86400000;
}
// substitute fills in Grafana's variables: $__interval is the step,
// $__rate_interval a window that always holds a few samples, $__range the
// whole range; _ms and _s are them as numbers.
function substitute(expr, step, from, to, interval = ex.interval) {
  const rate = Math.max(4 * interval * 1000, step + interval * 1000);
  // ${__range_s} is $__range_s.
  return expr.replace(/\$\{(__[a-z_]+)\}/g, '$$$1').replace(/\$__rate_interval\b/g, durText(rate))
    .replace(/\$__interval_ms\b/g, String(step)).replace(/\$__interval\b/g, durText(step))
    .replace(/\$__range_ms\b/g, String(Math.round(to - from))).replace(/\$__range_s\b/g, String(Math.round((to - from) / 1000)))
    .replace(/\$__range\b/g, durText(to - from));
}

function renderExplore() {
  if (exploreOff()) {
    // An admin can add a source even without the store.
    return panel(null, h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, t('exStoreOff'))),
      canEverywhere('admin') ? h('div', { class: 'actions' }, button(t('dsButton'), () => dataSourcesDialog(), 'primary')) : null));
  }
  if (!ex.el) buildExplore();
  if (state.x !== ex.appliedX) {
    if (state.x || !ex.queries.length) applyExploreParam(state.x);
    else ex.dash = null;
    ex.appliedX = state.x;
    drawExploreBanner();
    drawExploreToolbar();
    drawQueries();
    runExplore();
  }
  drawResults();
  return ex.el;
}

function buildExplore() {
  ex.toolbar = h('div', { class: 'ex-toolbar' });
  ex.queriesEl = h('div', { class: 'ex-queries' });
  ex.resultsEl = h('div', { class: 'ex-results' });
  ex.bannerEl = h('div');
  ex.el = h('div', { class: 'explore' }, ex.bannerEl, h('section', { class: 'panel' }, ex.toolbar, ex.queriesEl,
    h('div', { class: 'muted small-text ex-help' }, t('exHelp'))), ex.resultsEl);
}

// exploreStore learns how often the store reads, for steps and windows,
// and which data sources the user may query.
async function exploreStore() {
  const [st, sources] = await Promise.allSettled([api('store'), api('datasources')]);
  if (st.status === 'fulfilled') {
    state.storeOn = true;
    if (st.value.interval > 0) ex.interval = st.value.interval;
  } else if (st.reason.status === 404) {
    state.storeOn = false;
  }
  if (sources.status === 'fulfilled') ex.sources = sources.value;
}

// exploreOff tells that there is nothing to query: no store, no source.
function exploreOff() {
  return state.storeOn === false && !ex.sources.length;
}

function setRange(r) {
  if (ex.range || ex.from) ex.zooms.push({ range: ex.range, from: ex.from, to: ex.to });
  ex.range = r;
  drawExploreToolbar();
  runExplore();
}
function setAbsolute(from, to) {
  ex.zooms.push({ range: ex.range, from: ex.from, to: ex.to });
  ex.range = '';
  ex.from = Math.round(from);
  ex.to = Math.round(to);
  drawExploreToolbar();
  runExplore();
}

function drawExploreToolbar() {
  const chip = (label, active, onclick, title) => h('button', { type: 'button', class: active ? 'chip active' : 'chip', onclick, title }, label);
  const sep = () => h('span', { class: 'ex-sep' });
  const [from, to] = currentRange();
  let custom = null;
  if (!ex.range) {
    const fromIn = h('input', { type: 'datetime-local', value: localInput(from), 'aria-label': t('storeFrom') });
    const toIn = h('input', { type: 'datetime-local', value: localInput(to), 'aria-label': t('storeTo') });
    const apply = () => {
      const a = fromLocal(fromIn.value);
      const b = fromLocal(toIn.value);
      if (Number.isFinite(a) && Number.isFinite(b) && a < b) setAbsolute(a, b);
      else toast(t('storeBadRange'), true);
    };
    custom = h('span', { class: 'ex-custom' }, fromIn, '–', toIn, button(t('exApply'), apply));
  }
  const stepSel = h('select', { 'aria-label': t('exStep'), onchange: e => { ex.step = Number(e.target.value) * 1000; runExplore(); } },
    EX_STEPS.map(s => h('option', { value: String(s), selected: s * 1000 === ex.step }, s ? durText(s * 1000) : t('exAuto'))));
  if (ex.step && !EX_STEPS.includes(ex.step / 1000)) stepSel.append(h('option', { value: String(ex.step / 1000), selected: true }, durText(ex.step)));
  const autoSel = h('select', {
    'aria-label': t('exRefresh'), title: t('exRefresh'),
    onchange: e => { ex.auto = Number(e.target.value); scheduleExplore(); },
  }, EX_REFRESH.map(s => h('option', { value: String(s), selected: s === ex.auto }, s ? '↻ ' + durText(s * 1000) : '↻ ' + t('exOff'))));
  fill(ex.toolbar,
    EX_RANGES.map(r => chip(rangeLabel(r), ex.range === r, () => setRange(r))),
    chip(t('exCustom'), !ex.range, () => { if (ex.range) setAbsolute(...currentRange()); }),
    custom,
    sep(),
    h('button', { type: 'button', class: 'chip', title: t('exZoomOut'), onclick: () => {
      const [a, b] = currentRange();
      const c = (a + b) / 2;
      setAbsolute(c - (b - a), Math.min(Date.now(), c + (b - a)));
    } }, '⊖ ' + t('exZoomOut')),
    ex.zooms.length ? h('button', { type: 'button', class: 'chip', title: t('exBack'), onclick: () => {
      const z = ex.zooms.pop();
      Object.assign(ex, { range: z.range, from: z.from, to: z.to });
      drawExploreToolbar();
      runExplore();
    } }, '↶ ' + t('exBack')) : null,
    sep(),
    h('label', { class: 'ex-inline' }, t('exStep'), stepSel),
    autoSel,
    h('span', { class: 'grow' }),
    ex.runEl = button('', () => runExplore(), 'primary'));
  drawRunning();
}
// drawRunning tells on the Run button whether the queries run. The rest of
// the toolbar stays as it is: a time may be being typed there.
function drawRunning() {
  if (ex.runEl) ex.runEl.textContent = ex.running ? t('exRunning') : t('exRun');
}

// EX_QUERIES is how many queries the address, and a dashboard's panel, keep.
const EX_QUERIES = 10;
function addQuery(q) {
  if (ex.queries.length >= EX_QUERIES) {
    toast(t('exTooMany', EX_QUERIES), true);
    return false;
  }
  ex.queries.push(q);
  return true;
}

function drawQueries() {
  fill(ex.queriesEl, ex.queries.map((q, i) => queryRow(q, i)),
    h('div', { class: 'actions' }, button('+ ' + t('exAddQuery'), () => {
      if (!addQuery(newQuery())) return;
      drawQueries();
      const last = ex.queries[ex.queries.length - 1];
      if (last.ta) last.ta.focus();
    }), button(t('exBrowse'), () => metricBrowser()),
    canEverywhere('admin') ? button(t('dsButton'), () => dataSourcesDialog()) : null));
}

// inkSeries gives each series of a chart its mark, and book remembers whose
// is which: a series keeps its mark while it is there, so that hiding a
// query, running again or another series coming or going repaints none of
// the rest. A new series takes the first mark nobody had, else the mark of
// one no longer there; a chart whose series are all new (another query,
// other variables) starts again from the first mark.
function inkSeries(book, list) {
  if (list.length && !list.some(s => book.has(s.key))) book.clear();
  const taken = new Set();
  // The keys this drawing has given a mark: a second series under one of
  // them gets a mark for this drawing only, and the book keeps the first's.
  const owned = new Set();
  const fresh = [];
  for (const s of list) {
    const m = owned.has(s.key) ? null : book.get(s.key);
    if (m != null && !taken.has(m)) {
      taken.add(m);
      owned.add(s.key);
      s.mark = m;
    } else {
      fresh.push(s);
    }
  }
  const held = new Set(book.values());
  const free = [];
  for (let m = 0; m < SERIES_MARKS; m++) if (!taken.has(m) && !held.has(m)) free.push(m);
  for (let m = 0; m < SERIES_MARKS; m++) if (!taken.has(m) && held.has(m)) free.push(m);
  for (const s of fresh) {
    const m = free.shift();
    s.mark = m == null ? null : m;
    if (m == null) continue;
    taken.add(m);
    if (owned.has(s.key)) continue;
    owned.add(s.key);
    for (const [k, v] of book) if (v === m) book.delete(k);
    book.set(s.key, m);
  }
  for (const s of list) {
    // Grey, and faint; the plot draws this rest under the series with marks.
    s.rest = s.mark == null;
    s.color = s.rest ? 'color-mix(in srgb, var(--muted) 50%, transparent)' : 'var(--series-' + ((s.mark % SERIES_COLORS) + 1) + ')';
    s.dash = s.rest ? '' : SERIES_DASHES[Math.floor(s.mark / SERIES_COLORS)];
  }
  return list;
}

// greyNote says how many series are drawn grey, when some are.
function greyNote(list) {
  const n = list.filter(s => s.rest).length;
  return n ? h('div', { class: 'more-note' }, t('exGrey', n, SERIES_MARKS)) : null;
}

// sourcePicker chooses where a query reads: the metric store or a data
// source. Another source starts the query over.
function sourcePicker(q) {
  if (!ex.sources.length) return null;
  const opts = [];
  if (state.storeOn !== false) opts.push(h('option', { value: '', selected: !q.src }, t('exStore')));
  for (const s of ex.sources) {
    // The type, unless the name says it.
    const kind = s.type === 'elasticsearch' ? 'Elasticsearch' : 'Prometheus';
    opts.push(h('option', { value: s.id, selected: s.id === q.src }, s.name.toLowerCase().includes(kind.toLowerCase()) ? s.name : s.name + ' · ' + kind));
  }
  if (q.src && !ex.sources.some(s => s.id === q.src)) opts.push(h('option', { value: q.src, selected: true }, t('exSourceGone')));
  return h('select', {
    class: 'ex-source', 'aria-label': t('exSource'), title: t('exSource'),
    onchange: e => {
      q.src = e.target.value;
      q.es = isES(q) ? esDefaults(sourceOf(q)) : null;
      Object.assign(q, { res: null, logs: null, error: '', b: null, builder: false });
      drawQueries();
      runExplore();
    },
  }, opts);
}

const ES_STATS = ['count', 'avg', 'sum', 'min', 'max', 'cardinality', 'p50', 'p75', 'p90', 'p95', 'p99'];
const ES_NUMERIC = new Set(['long', 'integer', 'short', 'byte', 'double', 'float', 'half_float', 'scaled_float', 'unsigned_long']);

// esEditor sets up an Elasticsearch query: documents matching a Lucene
// query, counted or measured by a field per step, for each of the most
// common values of another, or the newest of them as logs.
function esEditor(q) {
  const es = q.es;
  const src = sourceOf(q);
  const field = (label, input, cls) => h('label', { class: cls }, h('span', null, label), input);
  const onEnter = e => {
    if (e.key === 'Enter') {
      e.preventDefault();
      e.target.dispatchEvent(new Event('change'));
      runExplore();
    }
  };
  const text = (value, set, attrs) => h('input', Object.assign({
    type: 'text', class: 'mono', value, spellcheck: 'false', autocomplete: 'off', onkeydown: onEnter,
    onchange: e => { set(e.target.value.trim()); },
  }, attrs));
  const pick = (value, options, set) => h('select', { onchange: e => { set(e.target.value); runExplore(); } },
    options.map(([v, label]) => h('option', { value: String(v), selected: String(v) === String(value) }, label)));
  const numericID = 'ex-num-' + q.id;
  const termsID = 'ex-terms-' + q.id;
  const lists = h('span');
  cached(apiBase(q) + '/fields?index=' + enc(es.index || src.index || '')).then(fields => {
    fill(lists,
      h('datalist', { id: numericID }, fields.filter(f => ES_NUMERIC.has(f.type)).map(f => h('option', { value: f.name }))),
      h('datalist', { id: termsID }, fields.filter(f => f.aggregatable && f.type !== 'date').map(f => h('option', { value: f.name }))));
  }).catch(() => {});
  return h('div', { class: 'ex-es' },
    h('div', { class: 'chips ex-es-mode' }, [['metrics', t('exGraph')], ['logs', t('exLogs')]].map(([m, label]) => h('button', {
      type: 'button', class: es.mode === m ? 'chip active' : 'chip',
      onclick: () => {
        es.mode = m;
        Object.assign(q, { res: null, logs: null });
        drawQueries();
        runExplore();
      },
    }, label))),
    field(t('exIndex'), text(es.index, v => { es.index = v; }, { placeholder: src.index || 'logs-*' }), 'ex-es-index'),
    field(t('exLucene'), text(es.query, v => { es.query = v; }, { placeholder: 'log.level:ERROR AND kubernetes.namespace:shop' }), 'ex-es-query'),
    es.mode === 'logs'
      ? field(t('exLogLines'), pick(es.lines || 100, [50, 100, 200, 500].map(n => [n, String(n)]), v => { es.lines = Number(v); }))
      : [
        field(t('exStat'), pick(es.metric, ES_STATS.map(m => [m, /^p\d\d$/.test(m) ? t('exPercentile', m.slice(1)) : t('es.' + m)]), v => {
          es.metric = v;
          drawQueries();
        })),
        es.metric === 'count' ? null : field(t('exField'), text(es.field, v => { es.field = v; }, { list: numericID, placeholder: 'event.duration' })),
        field(t('exBy'), text(es.groupBy, v => { es.groupBy = v; drawQueries(); }, { list: termsID, placeholder: 'kubernetes.pod.name' })),
        es.groupBy ? field(t('exTop'), pick(es.size || 10, [5, 10, 20, 50].map(n => [n, String(n)]), v => { es.size = Number(v); })) : null,
      ],
    lists);
}

function queryRow(q, i) {
  if (!q.src && state.storeOn === false && ex.sources.length) q.src = ex.sources[0].id;
  if (isES(q) && !q.es) q.es = esDefaults(sourceOf(q));
  const hideButton = h('button', { type: 'button', class: 'icon-btn', title: q.hidden ? t('exShow') : t('exHide'), onclick: () => {
    q.hidden = !q.hidden;
    drawQueries();
    drawResults();
  } }, q.hidden ? '◌' : '●');
  const removeButton = h('button', { type: 'button', class: 'icon-btn', title: t('exRemove'), onclick: () => {
    ex.queries = ex.queries.filter(x => x !== q);
    if (!ex.queries.length) ex.queries.push(newQuery());
    drawQueries();
    drawResults();
  } }, '✕');
  if (isES(q)) {
    q.statusEl = h('div', { class: 'ex-status' });
    const legendIn = h('input', {
      type: 'text', class: 'mono ex-legend', value: q.legend, placeholder: t('exLegend'), 'aria-label': t('exLegend'),
      oninput: e => { q.legend = e.target.value; drawResults(); },
    });
    return h('div', { class: q.hidden ? 'ex-query off' : 'ex-query' },
      h('div', { class: 'ex-qhead' }, h('span', { class: 'ex-letter' }, String.fromCharCode(65 + i)), sourcePicker(q),
        h('span', { class: 'grow' }), q.es.mode === 'logs' ? null : legendIn, hideButton, removeButton),
      esEditor(q), q.statusEl);
  }
  const ta = h('textarea', { class: 'mono ex-expr', rows: '1', spellcheck: 'false', autocomplete: 'off', placeholder: t('exPlaceholder'), 'aria-label': t('exQuery') });
  ta.value = q.expr;
  q.ta = ta;
  const size = () => {
    ta.style.height = 'auto';
    ta.style.height = Math.min(220, ta.scrollHeight + 2) + 'px';
  };
  const sugg = h('div', { class: 'ex-suggest', hidden: true });
  const complete = autoComplete(ta, sugg, () => { q.expr = ta.value; size(); }, q);
  ta.addEventListener('input', () => {
    q.expr = ta.value;
    size();
    complete.update();
  });
  ta.addEventListener('keydown', e => {
    if (complete.key(e)) return;
    if (e.key === 'Enter' && (e.shiftKey || e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      runExplore();
    }
  });
  ta.addEventListener('blur', () => setTimeout(() => complete.close(), 150));
  requestAnimationFrame(size);
  const legend = h('input', {
    type: 'text', class: 'mono ex-legend', value: q.legend, placeholder: t('exLegend'), 'aria-label': t('exLegend'),
    oninput: e => { q.legend = e.target.value; drawResults(); },
  });
  q.statusEl = h('div', { class: 'ex-status' });
  q.builderEl = h('div', { class: 'ex-builder' });
  q.builderEl.hidden = !q.builder;
  if (q.builder) drawBuilder(q);
  const letter = h('span', { class: 'ex-letter' }, String.fromCharCode(65 + i));
  return h('div', { class: q.hidden ? 'ex-query off' : 'ex-query' },
    h('div', { class: 'ex-qhead' }, letter, sourcePicker(q),
      h('div', { class: 'ex-expr-box' }, ta, sugg),
      legend,
      h('button', { type: 'button', class: q.builder ? 'chip active' : 'chip', title: t('exBuilder'), onclick: () => {
        q.builder = !q.builder;
        q.builderEl.hidden = !q.builder;
        if (q.builder) drawBuilder(q);
      } }, t('exBuilder')),
      hideButton, removeButton),
    q.builderEl, q.statusEl);
}

// rangeQuery is the time part of the store's listing calls, to the minute,
// so that what completion asks for stays cached while the range moves on.
function rangeQuery(atLeast = 0) {
  const minute = 60000;
  const [from, to] = currentRange();
  return 'from=' + Math.floor(Math.min(from, to - atLeast) / minute) * minute + '&to=' + Math.ceil(to / minute) * minute;
}

// cached fetches what completion and the builder need, once a minute: a
// request on its way is shared, one that failed is forgotten.
function cached(path) {
  const now = Date.now();
  const hit = ex.cache.get(path);
  if (hit && now - hit.at < 60000) return hit.value;
  for (const [k, v] of ex.cache) if (now - v.at >= 60000) ex.cache.delete(k);
  const value = api(path);
  ex.cache.set(path, { at: now, value });
  value.catch(() => ex.cache.delete(path));
  return value;
}
// The metrics and labels of the store, or of a Prometheus: base is
// apiBase of the query they are for.
function storeMetrics(base = 'store') {
  // At least the last day's, so that a short range still offers them all.
  return cached(base + '/metrics?' + rangeQuery(86400000));
}
function storeLabelNames(base, match) {
  return cached(base + '/labels?' + rangeQuery() + (match ? '&match=' + enc(match) : ''));
}
function storeLabelValues(base, name, match) {
  return cached(base + '/labels/' + enc(name) + '/values?' + rangeQuery() + (match ? '&match=' + enc(match) : ''));
}

// autoComplete offers metric names, functions, label names and values as
// the query is typed.
function autoComplete(ta, box, changed, q) {
  let items = [];
  let active = 0;
  let replace = [0, 0];
  let after = '';
  let ask = 0;
  const close = () => {
    box.hidden = true;
    items = [];
  };
  const pick = i => {
    const it = items[i];
    if (!it) return;
    const v = ta.value;
    ta.value = v.slice(0, replace[0]) + it.text + it.after + v.slice(replace[1]);
    const at = replace[0] + it.text.length + it.after.length;
    ta.setSelectionRange(at, at);
    close();
    changed();
    ta.focus();
  };
  const draw = () => {
    if (!items.length) return close();
    fill(box, items.map((it, i) => h('div', {
      class: i === active ? 'active' : null,
      onmousedown: e => { e.preventDefault(); pick(i); },
    }, h('span', null, it.text), it.hint ? h('span', { class: 'muted' }, it.hint) : null)));
    box.hidden = false;
  };
  const update = async () => {
    const my = ++ask;
    const pos = ta.selectionStart;
    const before = ta.value.slice(0, pos);
    const end = pos + (/^[a-zA-Z0-9_:]*/.exec(ta.value.slice(pos)) || [''])[0].length;
    // The metric a selector is about: the name just before its brace.
    const metricOf = () => {
      const brace = before.lastIndexOf('{');
      const m = /([a-zA-Z_:][a-zA-Z0-9_:]*)\s*$/.exec(before.slice(0, brace));
      return m ? m[1] : '';
    };
    const inBraces = before.lastIndexOf('{') > before.lastIndexOf('}');
    let list = [];
    let prefix = '';
    try {
      let m;
      if (inBraces && (m = /([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*"([^"]*)$/.exec(before))) {
        prefix = m[3];
        replace = [pos - prefix.length, pos + (/^[^"]*/.exec(ta.value.slice(pos)) || [''])[0].length];
        after = ta.value[replace[1]] === '"' ? '' : '"';
        const values = await storeLabelValues(apiBase(q), m[1], metricOf());
        list = values.map(v => ({ text: v.replace(/\\/g, '\\\\').replace(/"/g, '\\"'), after, hint: m[1] }));
      } else if (inBraces && (m = /[{,]\s*([a-zA-Z_][a-zA-Z0-9_]*)?$/.exec(before))) {
        prefix = m[1] || '';
        replace = [pos - prefix.length, end];
        const names = await storeLabelNames(apiBase(q), metricOf());
        list = names.map(n => ({ text: n, after: '="', hint: t('exLabel') }));
      } else if ((m = /\b(by|without|on|ignoring|group_left|group_right)\s*\(([^)]*,\s*)?([a-zA-Z_][a-zA-Z0-9_]*)?$/.exec(before))) {
        prefix = m[3] || '';
        replace = [pos - prefix.length, end];
        const names = await storeLabelNames(apiBase(q), '');
        list = names.map(n => ({ text: n, after: '', hint: t('exLabel') }));
      } else if ((m = /([a-zA-Z_:$][a-zA-Z0-9_:]*)$/.exec(before)) && m[1].length >= 2) {
        prefix = m[1];
        replace = [pos - prefix.length, end];
        const metrics = await storeMetrics(apiBase(q));
        list = metrics.map(x => ({ text: x.name, after: '', hint: x.type }))
          .concat(EX_FUNCS.map(f => ({ text: f, after: '(', hint: t('exFunction') })))
          .concat(EX_WORDS.map(w => ({ text: w, after: '', hint: '' })));
      }
    } catch {
      list = [];
    }
    if (my !== ask) return;
    const p = prefix.toLowerCase();
    items = list.filter(x => x.text.toLowerCase().includes(p) && x.text !== prefix)
      .sort((a, b) => (b.text.toLowerCase().startsWith(p) - a.text.toLowerCase().startsWith(p)) || cmp(a.text, b.text))
      .slice(0, 50);
    active = 0;
    draw();
  };
  const key = e => {
    if (box.hidden || !items.length) return false;
    switch (e.key) {
      case 'ArrowDown':
        active = (active + 1) % items.length;
        break;
      case 'ArrowUp':
        active = (active - 1 + items.length) % items.length;
        break;
      case 'Enter':
        if (e.shiftKey || e.ctrlKey || e.metaKey) return false;
        pick(active);
        break;
      case 'Tab':
        pick(active);
        break;
      case 'Escape':
        close();
        break;
      default:
        return false;
    }
    e.preventDefault();
    e.stopPropagation();
    if (!box.hidden) draw();
    const el = box.children[active];
    if (el) el.scrollIntoView({ block: 'nearest' });
    return true;
  };
  return { update, key, close };
}

// The builder writes a query from choices: a metric, a function, an
// aggregation, labels to group by and to filter on.
const BUILDER_FNS = ['', 'rate', 'increase', 'irate', 'delta', 'avg_over_time', 'max_over_time', 'min_over_time', 'p50', 'p90', 'p95', 'p99'];
const BUILDER_AGGS = ['', 'sum', 'avg', 'max', 'min', 'count'];
const BUILDER_FILTERS = ['cluster', 'namespace', 'workload', 'pod'];
const BUILDER_LABELS = ['cluster', 'namespace', 'job', 'workload', 'service', 'instance', 'pod', 'container'];

function builderQuery(b) {
  if (!b.metric) return '';
  const sel = selectorText(b.metric, b.filters);
  const pct = /^p(\d\d)$/.exec(b.fn);
  if (pct) {
    const by = ['le', ...b.by.filter(x => x !== 'le')];
    return 'histogram_quantile(0.' + pct[1] + ', sum by (' + by.join(', ') + ') (rate(' + sel + '[$__rate_interval])))';
  }
  let q = b.fn ? b.fn + '(' + sel + '[$__rate_interval])' : sel;
  if (b.agg) q = b.agg + (b.by.length ? ' by (' + b.by.join(', ') + ')' : '') + ' (' + q + ')';
  return q;
}

async function drawBuilder(q) {
  // The store's series name their cluster; another Prometheus's may not.
  if (!q.b) q.b = { metric: '', type: '', fn: '', agg: '', by: [], filters: q.src ? {} : { cluster: state.cluster } };
  const b = q.b;
  // Drawn again before the metric's labels came, only the last one counts.
  const mine = q.drawing = (q.drawing || 0) + 1;
  const apply = () => {
    const text = builderQuery(b);
    if (!text) return;
    q.expr = text;
    q.ta.value = text;
    q.ta.dispatchEvent(new Event('input'));
    runExplore();
  };
  const field = (label, input) => h('label', null, h('span', null, label), input);
  let metrics = [];
  try { metrics = await storeMetrics(apiBase(q)); } catch { metrics = []; }
  const listId = 'ex-metrics-' + q.id;
  const metric = h('input', { type: 'text', class: 'mono', value: b.metric, list: listId, placeholder: 'http_requests_total', spellcheck: 'false' });
  metric.addEventListener('change', () => {
    b.metric = metric.value.trim();
    const m = metrics.find(x => x.name === b.metric);
    b.type = m ? m.type : '';
    if (b.type === 'histogram' && /_bucket$/.test(b.metric)) { b.fn = 'p95'; b.agg = ''; } else if (b.type === 'counter' || /_total$/.test(b.metric)) { b.fn = 'rate'; b.agg = 'sum'; } else { b.fn = ''; }
    drawBuilder(q);
    apply();
  });
  const fn = h('select', { onchange: e => { b.fn = e.target.value; apply(); } },
    BUILDER_FNS.map(f => h('option', { value: f, selected: f === b.fn }, f ? (f[0] === 'p' && f.length === 3 ? t('exPercentile', f.slice(1)) : f) : t('exNone'))));
  const agg = h('select', { onchange: e => { b.agg = e.target.value; apply(); } },
    BUILDER_AGGS.map(a => h('option', { value: a, selected: a === b.agg }, a || t('exNone'))));
  let names = [];
  if (b.metric) {
    try { names = await storeLabelNames(apiBase(q), b.metric); } catch { names = []; }
  }
  const by = h('div', { class: 'chips' }, names.filter(n => n !== 'le').map(n => h('button', {
    type: 'button', class: b.by.includes(n) ? 'chip active' : 'chip',
    onclick: e => {
      b.by = b.by.includes(n) ? b.by.filter(x => x !== n) : [...b.by, n];
      e.target.className = b.by.includes(n) ? 'chip active' : 'chip';
      apply();
    },
  }, n)));
  // Filters on the labels people pick by most, of those the metric has.
  const filterNames = q.src ? BUILDER_LABELS.filter(l => names.includes(l)).slice(0, 5) : BUILDER_FILTERS;
  const filters = await Promise.all(filterNames.map(async l => {
    let values = [];
    if (b.metric) {
      try { values = await storeLabelValues(apiBase(q), l, b.metric); } catch { values = []; }
    }
    const cur = b.filters[l] || '';
    if (cur && !values.includes(cur)) values = [cur, ...values];
    return field(l, h('select', { onchange: e => { b.filters[l] = e.target.value; apply(); } },
      h('option', { value: '' }, t('exAny')), values.map(v => h('option', { value: v, selected: v === cur }, v))));
  }));
  if (mine !== q.drawing) return;
  fill(q.builderEl,
    field(t('exMetric'), metric), h('datalist', { id: listId }, metrics.map(m => h('option', { value: m.name }, m.type))),
    field(t('exFn'), fn), field(t('exAgg'), agg), filters,
    names.length ? field(t('exBy'), by) : null);
}

// metricBrowser lists the metrics of the store, or of a Prometheus; one
// picked becomes a query of it.
async function metricBrowser() {
  const proms = ex.sources.filter(s => s.type === 'prometheus');
  const first = ex.queries.find(q => q.src && proms.some(s => s.id === q.src));
  let src = state.storeOn === false || first ? (first ? first.src : proms.length ? proms[0].id : '') : '';
  let list = [];
  const search = h('input', { type: 'text', class: 'filter', placeholder: t('exSearch'), 'aria-label': t('exSearch') });
  const body = h('div', { class: 'ex-browse' });
  const draw = () => {
    const words = wordsOf(search.value);
    const rows = list.filter(m => matches(words, [m.name, m.type]));
    fill(body, rows.length ? h('table', { class: 'flat' },
      h('thead', null, h('tr', null, h('th', null, t('exMetric')), h('th', null, t('col.type')), src ? null : h('th', null, t('col.series')))),
      h('tbody', null, rows.slice(0, 500).map(m => h('tr', { class: 'clickable', onclick: () => {
        const text = queryFor(m.name, m.type);
        const empty = ex.queries.find(q => !q.expr.trim() && !isES(q));
        if (empty) Object.assign(empty, { expr: text, src, es: null });
        else if (!addQuery(newQuery(text, '', false, src))) return;
        close();
        drawQueries();
        runExplore();
      } }, h('td', { class: 'mono' }, m.name), h('td', { class: 'muted' }, m.type || '—'), src ? null : h('td', null, String(m.series))))))
      : h('div', { class: 'empty-note' }, list.length ? t('noMatch') : t('exNoMetrics')));
  };
  const load = async () => {
    fill(body, h('div', { class: 'empty-note' }, t('loading')));
    const of = src;
    try {
      const got = await storeMetrics(of ? 'datasources/' + enc(of) : 'store');
      // Another source was picked meanwhile: this is not its list.
      if (of !== src) return;
      list = got;
    } catch (e) {
      if (of !== src) return;
      list = [];
      if (e.status !== 401) fill(body, h('div', { class: 'empty-note status-bad' }, e.message));
      return;
    }
    draw();
  };
  const options = (state.storeOn === false ? [] : [['', t('exStore')]]).concat(proms.map(s => [s.id, s.name]));
  const picker = options.length > 1 ? h('select', { 'aria-label': t('exSource'), onchange: e => { src = e.target.value; load(); } },
    options.map(([v, label]) => h('option', { value: v, selected: v === src }, label))) : null;
  search.addEventListener('input', draw);
  const close = modal(h('div', { class: 'dialog wide ex-browser' },
    h('h2', null, t('exBrowseTitle')), h('p', { class: 'muted small-text' }, t('exBrowseHint')),
    h('div', { class: 'ex-browse-head' }, picker, search), body,
    h('div', { class: 'dialog-actions' }, button(t('close'), () => close()))));
  search.focus();
  load();
}

// refreshSources reads again which data sources the user may query.
async function refreshSources() {
  try {
    ex.sources = await api('datasources');
  } catch {
    return;
  }
  drawQueries();
}

// dataSourcesDialog lets an admin set up the Prometheus and Elasticsearch
// servers Explore queries.
async function dataSourcesDialog() {
  let data;
  try {
    data = await api('settings/datasources');
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  const listEl = h('div');
  const reload = async () => {
    try {
      data = await api('settings/datasources');
    } catch (e) {
      if (e.status !== 401) toast(e.message, true);
      return;
    }
    drawList();
    refreshSources();
  };
  const drawList = () => {
    fill(listEl, data.sources.length ? h('table', { class: 'flat' },
      h('thead', null, h('tr', null, ['dsName', 'dsType', 'dsURL', 'dsVia', 'dsCluster'].map(k => h('th', null, t(k))), h('th'))),
      h('tbody', null, data.sources.map(d => h('tr', null,
        h('td', null, h('strong', null, d.name)),
        h('td', null, d.type === 'elasticsearch' ? 'Elasticsearch' : 'Prometheus'),
        h('td', { class: 'mono small-text' }, d.url),
        h('td', null, d.via ? t('dsViaAgent', d.via) : t('dsViaServer')),
        h('td', null, d.cluster ? d.cluster + ' · ' + d.namespaceLabel : h('span', { class: 'muted' }, t('dsClusterNone'))),
        h('td', { class: 'actions-cell' },
          button(t('edit'), () => dataSourceForm(d, reload)),
          button(t('dsRemove'), async () => {
            const ok = await ask({ title: t('dsRemoveTitle'), message: t('dsRemoveConfirm', d.name), confirm: t('dsRemove'), danger: true });
            if (!ok) return;
            try {
              await api('settings/datasources/' + enc(d.id), { method: 'DELETE' });
              toast(t('dsRemoved'));
              reload();
            } catch (e) {
              if (e.status !== 401) toast(e.message, true);
            }
          }, 'danger'))))))
      : h('div', { class: 'empty-note' }, t('dsNone')));
  };
  drawList();
  const close = modal(h('div', { class: 'dialog wide ds-dialog' },
    h('h2', null, t('dsTitle')),
    h('p', { class: 'muted small-text' }, t('dsHint')),
    data.where ? null : h('p', { class: 'small-text status-warn' }, t('mailNotKept')),
    data.loadError ? h('p', { class: 'small-text status-bad' }, t('mailLoadError', data.loadError)) : null,
    listEl,
    h('div', { class: 'dialog-actions' },
      button('+ ' + t('dsAdd'), () => dataSourceForm(null, reload), 'primary'),
      h('span', { class: 'grow' }),
      button(t('close'), () => close()))));
}

// dataSourceForm adds a source, or changes d; it can try it first.
function dataSourceForm(d, done) {
  const v = Object.assign({ type: 'prometheus', auth: 'none', interval: 0 }, d || {});
  const field = (label, input, help) => h('label', { class: 'field' }, h('span', null, label), input,
    help ? h('span', { class: 'muted small-text' }, help) : null);
  const input = (value, attrs) => h('input', Object.assign({ type: 'text', value: value || '', autocomplete: 'off', spellcheck: 'false' }, attrs));
  const name = input(v.name, { maxlength: '100' });
  const type = h('select', null, [['prometheus', 'Prometheus'], ['elasticsearch', 'Elasticsearch / OpenSearch']].map(([k, label]) =>
    h('option', { value: k, selected: k === v.type }, label)));
  const url = input(v.url, { class: 'mono', inputmode: 'url', placeholder: 'http://prometheus-server.monitoring.svc:9090' });
  const clusters = (state.clusters || []).map(c => c.name);
  const via = h('select', null, h('option', { value: '' }, t('dsViaServer')),
    clusters.map(c => h('option', { value: c, selected: c === v.via }, t('dsViaAgent', c))));
  const cluster = h('select', null, h('option', { value: '' }, t('dsClusterNone')),
    clusters.map(c => h('option', { value: c, selected: c === v.cluster }, c)));
  const nsLabel = input(v.namespaceLabel, { class: 'mono' });
  const auth = h('select', null, ['none', 'basic', 'bearer', 'apikey'].map(a => h('option', { value: a, selected: a === v.auth }, t('dsAuth.' + a))));
  const username = input(v.username);
  const password = input('', { type: 'password', autocomplete: 'new-password', placeholder: v.passwordSet ? t('dsKeep') : '' });
  const token = input('', { type: 'password', autocomplete: 'new-password', placeholder: v.tokenSet ? t('dsKeep') : '' });
  const insecure = h('input', { type: 'checkbox', checked: !!v.insecure });
  const interval = h('input', { type: 'number', min: '1', max: '3600', value: v.interval ? String(v.interval) : '', placeholder: '30' });
  const index = input(v.index, { class: 'mono', placeholder: 'filebeat-*' });
  const timeField = input(v.timeField, { class: 'mono', placeholder: '@timestamp' });
  const messageField = input(v.messageField, { class: 'mono', placeholder: 'message' });
  const promPart = h('div', null, field(t('dsInterval'), interval, t('dsIntervalHelp')));
  const esPart = h('div', null, field(t('dsIndex'), index), h('div', { class: 'field-row' }, field(t('dsTimeField'), timeField), field(t('dsMessageField'), messageField)));
  const userPart = h('div', { class: 'field-row' }, field(t('dsUser'), username), field(t('dsPassword'), password));
  const tokenPart = field(t('dsToken'), token);
  const nsField = field(t('dsNsLabel'), nsLabel, t('dsNsHelp'));
  const show = () => {
    const es = type.value === 'elasticsearch';
    promPart.hidden = es;
    // What is hidden is not checked, or it would keep the form from being
    // saved without a word.
    interval.disabled = es;
    esPart.hidden = !es;
    nsLabel.placeholder = es ? 'kubernetes.namespace' : 'namespace';
    url.placeholder = es ? 'https://elastic.example.org:9200' : 'http://prometheus-server.monitoring.svc:9090';
    nsField.hidden = !cluster.value;
    userPart.hidden = auth.value !== 'basic';
    tokenPart.hidden = auth.value !== 'bearer' && auth.value !== 'apikey';
  };
  [type, cluster, auth].forEach(el => el.addEventListener('change', show));
  show();
  const note = formNote();
  const body = () => ({
    id: v.id || '', name: name.value, type: type.value, url: url.value, via: via.value, cluster: cluster.value,
    namespaceLabel: nsLabel.value, auth: auth.value, username: username.value, password: password.value, token: token.value,
    insecure: insecure.checked, interval: Number(interval.value) || 0, index: index.value, timeField: timeField.value,
    messageField: messageField.value,
  });
  const buttons = [];
  const busy = on => buttons.forEach(b => { b.disabled = on; });
  const tryIt = async () => {
    busy(true);
    note.say(t('dsTesting'));
    try {
      const r = await api('settings/datasources/test', { method: 'POST', body: body() });
      note.say(r.ok ? t('dsTestOK', r.version) : '✗ ' + r.error, r.ok ? 'ok' : 'bad');
    } catch (e) {
      if (e.status !== 401) note.say(e.message, 'bad');
    }
    busy(false);
  };
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      busy(true);
      const b = body();
      delete b.id;
      try {
        await api(d ? 'settings/datasources/' + enc(d.id) : 'settings/datasources', { method: d ? 'PUT' : 'POST', body: b });
        close();
        toast(t('dsSaved'));
        done();
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        busy(false);
      }
    },
  },
  h('h2', null, d ? t('dsEdit') : t('dsNew')),
  h('div', { class: 'field-row' }, field(t('dsName'), name), field(t('dsType'), type)),
  field(t('dsURL'), url, t('dsURLHelp')),
  h('div', { class: 'field-row' }, field(t('dsVia'), via, t('dsViaHelp')), field(t('dsCluster'), cluster, t('dsClusterHelp'))),
  nsField,
  field(t('dsAuth'), auth), userPart, tokenPart,
  h('label', { class: 'check-line' }, insecure, t('dsInsecure')),
  promPart, esPart,
  note,
  h('div', { class: 'dialog-actions' },
    buttons[0] = button(t('dsTest'), tryIt),
    h('span', { class: 'grow' }),
    buttons[1] = button(t('cancel'), () => close()),
    buttons[2] = h('button', { type: 'submit', class: 'btn primary' }, t('save'))));
  const close = modal(form);
  name.focus();
}

function scheduleExplore() {
  clearTimeout(ex.timer);
  if (!ex.auto || !ex.range) return;
  ex.timer = setTimeout(() => {
    if (state.view !== 'explore') return;
    if (document.hidden) scheduleExplore();
    else runExplore();
  }, ex.auto * 1000);
}

async function runExplore() {
  const my = ++ex.seq;
  if (ex.ctl) ex.ctl.abort();
  const ctl = new AbortController();
  ex.ctl = ctl;
  clearTimeout(ex.timer);
  if (exploreOff()) {
    ex.running = false;
    return;
  }
  let [from, to] = currentRange();
  const until = Math.floor(to);
  const step = stepFor(from, to);
  // Steps on round times keep the points still from one run to the next.
  from = Math.floor(from / step) * step;
  to = Math.floor(to / step) * step;
  ex.running = true;
  drawRunning();
  // A dashboard's panel being edited here has its variables filled in.
  const vars = ex.dash ? unpackVars(ex.dash.v) : null;
  await Promise.all(ex.queries.map(async q => {
    q.error = '';
    try {
      Object.assign(q, await fetchQuery(q, { from, to, until, step, signal: ctl.signal, vars }));
    } catch (e) {
      if (e.name === 'AbortError') return;
      Object.assign(q, { res: null, logs: null, error: e.message });
    }
  }));
  if (my !== ex.seq) return;
  ex.running = false;
  ex.last = { from, to, step };
  if (state.view === 'explore') {
    state.x = exploreParam();
    ex.appliedX = state.x;
    replaceRoute();
  }
  drawRunning();
  drawResults();
  scheduleExplore();
}

// queryInterval is how often what a query reads is scraped: a
// Prometheus's windows go by its own interval.
function queryInterval(q) {
  const src = sourceOf(q);
  return src ? src.interval || 30 : ex.interval;
}

// fetchQuery reads a query over a range: its series, and the documents of
// an Elasticsearch logs query. until is where the range ends when to is
// the last step before it; vars fills in a dashboard's variables.
async function fetchQuery(q, { from, to, until, step, signal, vars }) {
  const src = sourceOf(q);
  if (src && src.type === 'missing') throw new Error(t('exSourceGone'));
  if (src && src.type === 'elasticsearch') {
    const es = q.es || esDefaults(src);
    // Documents are counted from a step on, and shown at its end, as a rate
    // is: of the step that begins at the end of the range nothing is there
    // yet, and every graph would seem to fall there.
    const n = Math.round((to - from) / step);
    const atEnds = res => Object.assign(res, {
      start: from, end: to,
      series: res.series.map(s => Object.assign(s, { values: (n ? [null] : []).concat(s.values.slice(0, n || 1)) })),
    });
    const body = { index: es.index, query: vars ? fillVars(es.query, vars, 'lucene') : es.query, start: n ? from : from - step, end: to - 1, step };
    if (es.mode === 'logs') {
      // The newest documents are those of now, not of the last full step.
      const logs = await api(apiBase(q) + '/logs', { method: 'POST', body: Object.assign(body, { end: until, size: es.lines || 100 }), signal });
      return { res: atEnds(logs.counts), logs };
    }
    const res = await api(apiBase(q) + '/series', {
      method: 'POST', signal,
      body: Object.assign(body, { metric: es.metric, field: es.field, groupBy: es.groupBy, size: es.size || 10 }),
    });
    return { res: atEnds(res), logs: null };
  }
  if (!q.expr.trim()) return { res: null, logs: null };
  const expr = substitute(vars ? fillVars(q.expr, vars, 'promql') : q.expr, step, from, to, queryInterval(q));
  const p = new URLSearchParams({ query: expr, start: String(from), end: String(to), step: String(step) });
  return { res: await api(apiBase(q) + '/query_range?' + p, { signal }), logs: null };
}

// legendName writes a series' name: the legend format with {{label}}
// filled in, or its labels the way Prometheus writes them.
function legendName(q, labels) {
  // Elasticsearch's fields have dots, and slashes where a pod's label has
  // them: {{kubernetes.labels.app.kubernetes.io/name}}.
  if (q.legend) return q.legend.replace(/\{\{\s*([\p{L}\p{N}_@][^\s{}]*)\s*\}\}/gu, (_, k) => labels[k] || '');
  const { __name__: name = '', ...rest } = labels;
  const text = name + labelsText(rest);
  return text || q.expr.trim();
}

function exploreSeries() {
  const out = [];
  ex.queries.forEach((q, qi) => {
    if (q.hidden || !q.res) return;
    for (const s of q.res.series) {
      out.push({ key: q.id + '|' + JSON.stringify(s.labels), q, qi, labels: s.labels, name: legendName(q, s.labels), values: s.values });
    }
  });
  return inkSeries(ex.ink, out);
}

function fmtSeconds(v) {
  const a = Math.abs(v);
  if (a === 0) return '0';
  if (a < 1e-3) return +(v * 1e6).toPrecision(3) + ' µs';
  if (a < 1) return +(v * 1000).toPrecision(3) + ' ms';
  if (a < 60) return +v.toPrecision(3) + ' s';
  if (a < 3600) return +(v / 60).toPrecision(3) + ' min';
  if (a < 86400) return +(v / 3600).toPrecision(3) + ' h';
  return +(v / 86400).toPrecision(3) + ' d';
}
function signedBytes(v) {
  return v < 0 ? '-' + bytes(-v) : bytes(v);
}

// unitFormat writes values of the chosen unit; auto goes by what the
// queries are about.
function unitFormat(unit = ex.unit, queries = ex.queries) {
  if (unit === 'auto') {
    const exprs = queries.filter(q => !q.hidden && q.expr.trim()).map(q => q.expr);
    const all = re => exprs.length && exprs.every(e => re.test(e));
    if (all(/_bytes(_total)?\b/)) unit = exprs.every(e => /\b(i?rate|deriv)\(/.test(e)) ? 'bytesSec' : 'bytes';
    else if (all(/_seconds(_bucket|_sum)?\b/) && exprs.every(e => /histogram_quantile|_seconds\b(?!_)/.test(e) && !/_count/.test(e))) unit = 'seconds';
    else unit = 'none';
  }
  switch (unit) {
    case 'bytes': return signedBytes;
    case 'bytesSec': return v => signedBytes(v) + '/s';
    case 'seconds': return fmtSeconds;
    case 'ms': return v => fmtSeconds(v / 1000);
    // Almost all is not all: 99.996% is not rounded up to 100%.
    case 'percentUnit': return v => (v > 0.999 && v < 1 ? Math.floor(+(v * 1e5).toFixed(4)) / 1000 : +(v * 100).toFixed(2)) + '%';
    case 'percent': return v => +v.toFixed(2) + '%';
    case 'perSec': return v => compact(v) + '/s';
  }
  return compact;
}

function seriesStats(values) {
  let n = 0;
  let sum = 0;
  let mn = Infinity;
  let mx = -Infinity;
  let last = null;
  for (const v of values) {
    if (typeof v !== 'number' || !Number.isFinite(v)) continue;
    n++;
    sum += v;
    if (v < mn) mn = v;
    if (v > mx) mx = v;
    last = v;
  }
  return n ? { mean: sum / n, min: mn, max: mx, last } : { mean: null, min: null, max: null, last: null };
}

function drawResults() {
  if (!ex.resultsEl) return;
  for (const q of ex.queries) {
    if (!q.statusEl) continue;
    const warn = q.res && q.res.warnings ? q.res.warnings : [];
    fill(q.statusEl,
      q.error ? h('span', { class: 'status-bad' }, q.error) : null,
      !q.error && q.res ? h('span', { class: 'muted' }, t('exSeries', q.res.series.length)) : null,
      warn.map(w => h('span', { class: 'status-warn' }, ' · ' + w)));
  }
  const all = exploreSeries();
  const words = wordsOf(state.q);
  const listed = all.filter(s => matches(words, [s.name]));
  const shown = listed.filter(s => !ex.hidden.has(s.key));
  const format = unitFormat();
  const last = ex.last;
  const sel = (label, value, options, onchange) => h('label', { class: 'ex-inline' }, label,
    h('select', { onchange: e => onchange(e.target.value) }, options.map(([v, text]) => h('option', { value: v, selected: v === value }, text))));
  const tabs = h('div', { class: 'ex-tabs' },
    ['graph', 'table'].map(id => h('button', { type: 'button', class: ex.tab === id ? 'chip active' : 'chip', onclick: () => { ex.tab = id; drawResults(); } }, t(id === 'graph' ? 'exGraph' : 'exTable'))),
    h('span', { class: 'grow' }),
    last ? h('span', { class: 'muted small-text' }, t('exRangeInfo', new Date(last.from).toLocaleString(), new Date(last.to).toLocaleString(), durText(last.step))) : null,
    ex.tab === 'graph' ? sel(t('exMode'), ex.mode, [['lines', t('exLines')], ['area', t('exArea')], ['stacked', t('exStacked')]], v => { ex.mode = v; replaceExplore(); drawResults(); }) : null,
    sel(t('exUnit'), ex.unit, EX_UNITS.map(u => [u, t('unit.' + u)]), v => { ex.unit = v; replaceExplore(); drawResults(); }),
    button(t('exCSV'), () => exploreCSV(shown), null),
    !ex.dash && roleAtLeast('operator') && ex.queries.some(q => q.expr.trim() || isES(q)) ? button(t('exAddToDash'), () => addToDashboard()) : null);
  const anyQuery = ex.queries.some(q => q.expr.trim() || isES(q));
  const failed = ex.queries.some(q => q.error);
  let body;
  if (!anyQuery) body = h('div', { class: 'empty-note' }, t('exEmpty'));
  else if (!last) body = h('div', { class: 'empty-note' }, t('loading'));
  else if (!all.length) body = h('div', { class: 'empty-note' }, failed ? t('exFailed') : t('exNoData'));
  else if (ex.tab === 'graph') {
    body = [
      plot({ series: shown, start: last.from, step: last.step, count: Math.round((last.to - last.from) / last.step) + 1, height: 320, format, mode: ex.mode, onZoom: setAbsolute, empty: t('exAllHidden') }),
      exploreLegend(listed, format),
    ];
  } else {
    body = exploreTable(listed, format);
  }
  fill(ex.resultsEl, h('section', { class: 'panel ex-result' }, tabs, body),
    ex.queries.map((q, i) => (q.logs && !q.hidden ? logsPanel(q, i) : null)));
}

// logsPanel lists the documents a logs query found, newest first; the
// filter above the page keeps the lines that have its words.
function logsPanel(q, i) {
  const src = sourceOf(q);
  const words = wordsOf(state.q);
  const lines = q.logs.lines.filter(l => matches(words, [l.message]));
  const total = q.logs.totalMore ? t('exMoreThan', q.logs.total) : String(q.logs.total);
  return h('section', { class: 'panel ex-logs' },
    h('h2', null, t('exLogsOf', String.fromCharCode(65 + i), src ? src.name : ''),
      h('span', { class: 'muted small-text' }, ' · ' + t('exLogsCount', lines.length, total))),
    lines.length ? h('div', { class: 'ex-log-list' }, lines.map(logLine)) : h('div', { class: 'empty-note' }, t('exNoLogs')));
}

// logLevel finds how serious a document says it is.
function logLevel(source) {
  const level = String(source.level || (source.log && source.log.level) || source['log.level'] || source.severity || '').toLowerCase();
  if (/^(err|error|fatal|crit|critical|alert|emerg|panic)/.test(level)) return 'bad';
  if (/^warn/.test(level)) return 'warn';
  return '';
}

function logLine(l) {
  let source = {};
  try { source = typeof l.source === 'object' && l.source ? l.source : JSON.parse(l.source || '{}'); } catch { source = {}; }
  const level = logLevel(source);
  const details = h('pre', { class: 'ex-log-doc mono', hidden: true });
  const row = h('div', { class: level ? 'ex-log ' + level : 'ex-log' },
    h('div', {
      class: 'ex-log-head', role: 'button', tabindex: '0', title: l.index + ' · ' + l.id,
      onclick: () => {
        if (!details.textContent) details.textContent = JSON.stringify(source, null, 2);
        details.hidden = !details.hidden;
      },
    }, h('span', { class: 'ex-log-time mono' }, new Date(l.t).toLocaleString()), h('span', { class: 'ex-log-msg mono' }, l.message)),
    details);
  return row;
}

function replaceExplore() {
  if (state.view !== 'explore') return;
  state.x = exploreParam();
  ex.appliedX = state.x;
  replaceRoute();
}

// exploreLegend lists the series with their mean, largest and last values.
// A click shows only that series (again: all of them); Ctrl+click hides or
// shows it.
function exploreLegend(list, format) {
  const toggle = (s, e) => {
    if (e.ctrlKey || e.metaKey) {
      if (ex.hidden.has(s.key)) ex.hidden.delete(s.key);
      else ex.hidden.add(s.key);
    } else {
      const alone = list.every(x => x === s || ex.hidden.has(x.key)) && !ex.hidden.has(s.key);
      ex.hidden.clear();
      if (!alone) list.forEach(x => { if (x !== s) ex.hidden.add(x.key); });
    }
    drawResults();
  };
  const val = v => (v == null ? '—' : format(v));
  return h('div', { class: 'ex-legend-list' },
    h('div', { class: 'ex-leg head' }, h('span'), h('span', null, t('col.series')), h('span', null, t('exMean')), h('span', null, t('exMax')), h('span', null, t('exLast'))),
    list.slice(0, 300).map(s => {
      const st = seriesStats(s.values);
      return h('div', { class: ex.hidden.has(s.key) ? 'ex-leg off' : 'ex-leg', title: t('exLegendHelp'), onclick: e => toggle(s, e) },
        swatch(s), h('span', { class: 'mono ex-leg-name' }, s.name), h('span', null, val(st.mean)), h('span', null, val(st.max)), h('span', null, val(st.last)));
    }),
    list.length > 300 ? h('div', { class: 'more-note' }, t('exMore', list.length - 300)) : null,
    greyNote(list));
}

// letters shows which query each series is of.
function exploreTable(list, format, letters = true) {
  const keys = [...new Set(list.flatMap(s => Object.keys(s.labels)))].sort((a, b) => (a === '__name__' ? -1 : b === '__name__' ? 1 : cmp(a, b)));
  const val = v => (v == null ? '—' : format(v));
  const rows = list.map(s => ({ s, st: seriesStats(s.values) })).sort((a, b) => (b.st.last == null ? -Infinity : b.st.last) - (a.st.last == null ? -Infinity : a.st.last));
  return [h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
    h('thead', null, h('tr', null, h('th'), letters ? h('th', null, t('exQuery')) : null, keys.map(k => h('th', null, k === '__name__' ? t('exMetric') : k)),
      ['exLast', 'exMin', 'exMax', 'exMean'].map(k => h('th', { class: 'num' }, t(k))))),
    h('tbody', null, rows.slice(0, 1000).map(({ s, st }) => {
      return h('tr', null, h('td', null, swatch(s)), letters ? h('td', { title: s.name }, String.fromCharCode(65 + s.qi)) : null, keys.map(k => h('td', { class: 'mono' }, s.labels[k] || '')),
        [st.last, st.min, st.max, st.mean].map(v => h('td', { class: 'num' }, val(v))));
    })))), rows.length > 1000 ? h('div', { class: 'more-note' }, t('exMore', rows.length - 1000)) : null];
}

function exploreCSV(list) {
  const last = ex.last;
  if (!last || !list.length) return;
  // The series' names are labels the pods chose; the values are numbers.
  const lines = ['time,' + list.map(s => csvCell(s.name)).join(',')];
  const n = Math.round((last.to - last.from) / last.step) + 1;
  for (let i = 0; i < n; i++) {
    lines.push(new Date(last.from + i * last.step).toISOString() + ',' + list.map(s => (s.values[i] == null ? '' : String(s.values[i]))).join(','));
  }
  download(lines.join('\n') + '\n', 'kartal-explore.csv');
}
// ---------------------------------------------------------------- dashboards

// A dashboard is a page of panels over one range of time, with variables
// people pick values of. db is the one shown: dash as the server keeps it,
// work the copy shown and changed, which outlives a trip to Explore to edit
// a panel's queries.
const db = {
  data: null, dash: null, work: null, id: '', edit: false, dirty: false, el: null, opening: null, pending: null,
  range: '6h', from: 0, to: 0, zooms: [], picked: {}, options: {}, values: {}, auto: 0,
  timer: 0, seq: 0, ctl: null, appliedX: null, cells: new Map(), drag: null, unsaved: new Map(),
};
const DB_ROW = 64;
const DB_GAP = 12;
const DB_HEAD = 34;
const DB_TYPES = ['graph', 'stat', 'table', 'logs', 'text'];
const DB_REDUCE = ['last', 'now', 'mean', 'max', 'min', 'sum'];
const DB_REFRESH = [0, 30, 60, 300, 900];
const DB_ALL = '$__all';
const DB_RANGE = /^\d{1,3}[mhd]$/;
const DB_VAR = /^(?!__)[A-Za-z_][A-Za-z0-9_]{0,40}$/;
const DB_LABEL = /^[A-Za-z_][A-Za-z0-9_]{0,99}$/;

function copyOf(v) {
  return JSON.parse(JSON.stringify(v));
}
function clampInt(v, lo, hi, def) {
  const n = Math.round(Number(v));
  return Number.isFinite(n) && v !== '' ? Math.max(lo, Math.min(hi, n)) : def;
}
function newPanelID() {
  return 'p' + Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
}
function iconButton(label, title, onclick) {
  return h('button', { type: 'button', class: 'icon-btn', title, 'aria-label': title, onclick }, label);
}
// mayEditDash tells whether the user may change a dashboard of the list,
// as the server decides: its maker, or an admin.
function mayEditDash(d) {
  return roleAtLeast('operator') && !!state.me && (d.owner === state.me.name || canEverywhere('admin'));
}
// panelHeight is how high a panel of rows rows is, in pixels.
function panelHeight(rows) {
  return rows * DB_ROW + (rows - 1) * DB_GAP;
}

// fillVars puts the values picked for a dashboard's variables in a query,
// for $name, ${name} or [[name]]. In PromQL a variable that may have
// several values becomes a regular expression, All any value; in Lucene,
// an OR of phrases; in text, a list.
function fillVars(text, vars, format) {
  if (!text || !vars) return text;
  return text.replace(/\$\{([A-Za-z_]\w*)(?::[\w-]+)?\}|\[\[([A-Za-z_]\w*)\]\]|\$([A-Za-z_]\w*)/g, (m, a, b, c) => {
    const v = vars[a || b || c];
    return v ? varText(v, format) : m;
  });
}
function reEscape(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
function varText(v, format) {
  if (format === 'text') return v.all ? t('dbAll') : v.values.join(', ');
  if (format === 'lucene') {
    if (v.all) return '*';
    if (v.values.length === 1) return v.values[0].replace(/[+\-=&|><!(){}[\]^"~*?:\\/\s]/g, '\\$&');
    return v.values.length ? '(' + v.values.map(x => '"' + x.replace(/["\\]/g, '\\$&') + '"').join(' OR ') + ')' : '""';
  }
  // PromQL: the value goes in a quoted string.
  let s;
  if (v.all) s = '.*';
  else if (!v.multi) s = v.values[0] || '';
  else s = v.values.length === 1 ? reEscape(v.values[0]) : '(' + v.values.map(reEscape).join('|') + ')';
  return s.replace(/["\\]/g, '\\$&');
}
// packVars and unpackVars are variables' values in an address.
function packVars(values) {
  const out = {};
  for (const [k, v] of Object.entries(values)) out[k] = [v.all ? [] : v.values, v.multi ? 1 : 0, v.all ? 1 : 0];
  return out;
}
function unpackVars(packed) {
  const out = {};
  for (const [k, v] of Object.entries(packed || {})) {
    if (Array.isArray(v)) out[k] = { values: strings(v[0]), multi: !!v[1], all: !!v[2] };
  }
  return out;
}

// entryQuery is a query of a panel, kept as Explore's address keeps it;
// queryEntry the other way around.
function entryQuery(e) {
  const [expr, legend, hidden, src, es] = Array.isArray(e) ? e : [];
  const q = newQuery(String(expr || ''), String(legend || ''), !!hidden, typeof src === 'string' ? src : '');
  if (es && typeof es === 'object') q.es = Object.assign(esDefaults(), es);
  else if (isES(q)) q.es = esDefaults(sourceOf(q));
  return q;
}
function queryEntry(q) {
  if (q.src) return [q.expr, q.legend, q.hidden ? 1 : 0, q.src, q.es];
  return q.legend || q.hidden ? [q.expr, q.legend, q.hidden ? 1 : 0] : [q.expr];
}
// fillEntry is an entry with the values picked in it.
function fillEntry(e, vars) {
  const out = e.slice();
  out[0] = fillVars(String(e[0] || ''), vars, 'promql');
  if (e[4] && typeof e[4] === 'object') out[4] = Object.assign({}, e[4], { query: fillVars(e[4].query || '', vars, 'lucene') });
  return out;
}

// ---- the address: the range and the values picked

function dashParam() {
  const x = { r: db.range || [db.from, db.to] };
  if (Object.keys(db.picked).length) x.v = db.picked;
  return JSON.stringify(x);
}
function applyDashParam(raw) {
  let x = null;
  try { x = JSON.parse(raw || 'null'); } catch { x = null; }
  if (!x || typeof x !== 'object') x = {};
  if (Array.isArray(x.r) && x.r.length === 2 && x.r.every(Number.isFinite) && x.r[0] < x.r[1]) {
    db.range = '';
    [db.from, db.to] = x.r;
  } else {
    db.range = typeof x.r === 'string' && DB_RANGE.test(x.r) ? x.r : db.work.range || '6h';
  }
  db.picked = {};
  const v = x.v && typeof x.v === 'object' ? x.v : {};
  for (const variable of db.work.variables || []) {
    if (Array.isArray(v[variable.name])) db.picked[variable.name] = strings(v[variable.name]).slice(0, 200);
  }
  db.zooms = [];
}
function replaceDash() {
  if (state.view !== 'dashboards' || state.rest[0] !== db.id) return;
  state.x = dashParam();
  db.appliedX = state.x;
  replaceRoute();
}
function dashRange() {
  if (db.range) {
    const to = Date.now();
    return [to - rangeMs(db.range), to];
  }
  return [db.from, db.to];
}

// ---- the list

function renderDashboards(data) {
  return data.list ? renderDashboardList(data.list) : renderDashboard(data);
}

function renderDashboardList({ dashboards, where }) {
  const words = wordsOf(state.q);
  const rows = dashboards.filter(d => matches(words, [d.title, d.description, d.owner]));
  const maker = roleAtLeast('operator');
  return [
    !where && maker ? h('div', { class: 'banner' }, t('mailNotKept')) : null,
    h('section', { class: 'panel' },
      h('div', { class: 'db-list-head' }, h('span', { class: 'muted small-text' }, t('dbHint')), h('span', { class: 'grow' }),
        maker ? button(t('dbImport'), () => importDashboard()) : null,
        maker ? button('+ ' + t('dbNew'), () => newDashboard(), 'primary') : null),
      rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
        h('thead', null, h('tr', null, h('th', null, t('dbTitle')), h('th', { class: 'num' }, t('dbPanels')), h('th', null, t('dbOwner')),
          h('th', null, t('dbUpdated')), h('th'))),
        h('tbody', null, rows.map(d => h('tr', null,
          h('td', null, h('a', { class: 'db-link', href: routeHash({ view: 'dashboards', rest: [d.id] }) }, d.title),
            db.unsaved.has(d.id) || (db.dirty && db.id === d.id) ? h('span', { class: 'status-warn small-text' }, ' · ' + t('dbUnsaved')) : null,
            d.description ? h('div', { class: 'muted small-text db-list-desc' }, d.description) : null),
          h('td', { class: 'num' }, String(d.panels)),
          h('td', null, d.owner),
          h('td', null, age(d.updated), d.updatedBy && d.updatedBy !== d.owner ? h('span', { class: 'muted' }, ' · ' + d.updatedBy) : null),
          h('td', { class: 'actions-cell' }, mayEditDash(d) ? button(t('dsRemove'), () => removeDashboard(d), 'danger') : null))))))
        : h('div', { class: 'empty-note' }, dashboards.length ? t('noMatch') : maker ? t('dbNoneMaker') : t('dbNone'))),
  ];
}

function newDashboard() {
  const title = h('input', { type: 'text', maxlength: '120', autocomplete: 'off' });
  const desc = h('textarea', { rows: '2', maxlength: '2000' });
  const note = formNote();
  const form = h('form', {
    class: 'dialog',
    onsubmit: async e => {
      e.preventDefault();
      try {
        const saved = await api('dashboards', { method: 'POST', body: { title: title.value, description: desc.value, panels: [] } });
        close();
        openDashboard(saved, true);
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
      }
    },
  }, h('h2', null, t('dbNew')), dialogField(t('dbTitle'), title), dialogField(t('dbDescription'), desc), note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), h('button', { type: 'submit', class: 'btn primary' }, t('dbCreate'))));
  const close = modal(form);
  title.focus();
}

// openDashboard goes to a dashboard just saved; edit opens it to change.
function openDashboard(saved, edit) {
  db.opening = { id: saved.id, edit };
  go({ view: 'dashboards', rest: [saved.id] });
}

async function removeDashboard(d) {
  const ok = await ask({ title: t('dbRemoveTitle'), message: t('dbRemoveConfirm', d.title), confirm: t('dsRemove'), danger: true });
  if (!ok) return;
  try {
    await api('dashboards/' + enc(d.id), { method: 'DELETE' });
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  toast(t('dbRemoved'));
  db.unsaved.delete(d.id);
  if (db.id === d.id) Object.assign(db, { id: '', dash: null, work: null, data: null, dirty: false, edit: false });
  if (state.rest[0]) go({ view: 'dashboards', rest: [] });
  else refresh();
}

// ---- one dashboard

function renderDashboard(data) {
  if (data !== db.data) {
    db.data = data;
    const dash = data.dash;
    if (dash !== db.dash) {
      if (dash.id !== db.id) {
        // Changes not saved yet wait for their dashboard to be opened again.
        if (db.dirty && db.id) db.unsaved.set(db.id, db.work);
        Object.assign(db, { id: dash.id, edit: false, dirty: false, picked: {}, options: {}, values: {}, zooms: [], appliedX: null, auto: dash.refresh || 0 });
        db.cells.clear();
        const kept = db.unsaved.get(dash.id);
        if (kept) {
          db.unsaved.delete(dash.id);
          Object.assign(db, { work: kept, dirty: true, edit: true });
        }
      }
      if (db.opening && db.opening.id === dash.id) db.edit = db.opening.edit;
      db.opening = null;
      if (!db.dirty) db.work = copyOf(dash);
      db.dash = dash;
    }
    db.el = null;
  }
  if (db.pending && db.pending.id === db.id) takePending();
  let run = false;
  if (!db.el) {
    buildDashboard();
    run = true;
  }
  if (state.x !== db.appliedX) {
    applyDashParam(state.x);
    db.appliedX = state.x;
    run = true;
  }
  if (run) {
    drawDashboard();
    runDashboard();
  }
  return db.el;
}

// takePending puts the queries edited in Explore in their panel.
function takePending() {
  const pend = db.pending;
  db.pending = null;
  const p = db.work.panels.find(x => x.id === pend.panel);
  if (!p) {
    toast(t('dbPanelGone'), true);
    return;
  }
  p.queries = pend.queries;
  if (p.type !== 'logs') p.unit = pend.unit === 'auto' ? undefined : pend.unit;
  if (p.type === 'graph') p.mode = pend.mode === 'lines' ? undefined : pend.mode;
  db.edit = true;
  db.dirty = true;
  db.el = null;
}

function buildDashboard() {
  db.headEl = h('div', { class: 'db-head' });
  db.barEl = h('div', { class: 'db-bar' });
  db.varsEl = h('div', { class: 'db-vars' });
  db.noteEl = h('div');
  db.gridEl = h('div', { class: 'db-grid' });
  db.el = h('div', { class: 'dash' }, db.headEl, db.barEl, db.varsEl, db.noteEl, db.gridEl);
}

function drawDashboard() {
  db.el.classList.toggle('editing', db.edit);
  drawDashHead();
  drawDashBar();
  drawVars();
  drawDashNote();
  drawGrid();
}

function markDirty() {
  db.dirty = true;
  drawDashNote();
}

function drawDashHead() {
  const w = db.work;
  const actions = db.edit ? [
    button('+ ' + t('dbAddPanel'), () => panelEditor(null)),
    button(t('dbSettings'), () => dashSettings()),
    button(t('dbJSON'), () => dashJSON()),
    button(t('cancel'), () => discardDashboard()),
    button(t('save'), () => saveDashboard(), 'primary'),
  ] : [
    db.dash.canEdit ? button('✎ ' + t('edit'), () => { db.edit = true; drawDashboard(); }) : null,
    button(t('dbExport'), () => exportDashboard()),
    roleAtLeast('operator') ? button(t('dbCopy'), () => copyDashboard(false)) : null,
  ];
  fill(db.headEl,
    h('div', { class: 'db-titles' },
      h('div', { class: 'db-crumbs small-text' }, h('a', { href: routeHash({ view: 'dashboards', rest: [] }) }, t('dashboards')), ' /'),
      h('h2', { class: 'db-title' }, w.title),
      w.description ? h('p', { class: 'db-desc' }, w.description) : null),
    h('span', { class: 'grow' }),
    h('div', { class: 'db-actions' }, actions));
}

function drawDashNote() {
  if (!db.noteEl) return;
  fill(db.noteEl, db.edit ? h('div', { class: 'banner db-note' }, t('dbEditHelp'), db.dirty ? h('strong', null, ' ' + t('dbUnsaved')) : null) : null);
}

function setDashRange(r) {
  db.zooms.push({ range: db.range, from: db.from, to: db.to });
  db.range = r;
  afterDashRange();
}
function setDashAbsolute(from, to) {
  db.zooms.push({ range: db.range, from: db.from, to: db.to });
  Object.assign(db, { range: '', from: Math.round(from), to: Math.round(to) });
  afterDashRange();
}
function afterDashRange() {
  replaceDash();
  drawDashBar();
  runDashboard();
}

function drawDashBar() {
  const chip = (label, active, onclick) => h('button', { type: 'button', class: active ? 'chip active' : 'chip', onclick }, label);
  const [from, to] = dashRange();
  const ranges = EX_RANGES.includes(db.work.range) ? EX_RANGES : [...EX_RANGES, db.work.range].sort((a, b) => rangeMs(a) - rangeMs(b));
  let custom = null;
  if (!db.range) {
    const fromIn = h('input', { type: 'datetime-local', value: localInput(from), 'aria-label': t('storeFrom') });
    const toIn = h('input', { type: 'datetime-local', value: localInput(to), 'aria-label': t('storeTo') });
    const apply = () => {
      const a = fromLocal(fromIn.value);
      const b = fromLocal(toIn.value);
      if (Number.isFinite(a) && Number.isFinite(b) && a < b) setDashAbsolute(a, b);
      else toast(t('storeBadRange'), true);
    };
    custom = h('span', { class: 'ex-custom' }, fromIn, '–', toIn, button(t('exApply'), apply));
  }
  const every = [...new Set([...DB_REFRESH, db.auto])].sort((a, b) => a - b);
  const auto = h('select', {
    'aria-label': t('exRefresh'), title: t('exRefresh'),
    onchange: e => { db.auto = Number(e.target.value); scheduleDashboard(); },
  }, every.map(s => h('option', { value: String(s), selected: s === db.auto }, '↻ ' + (s ? durText(s * 1000) : t('exOff')))));
  fill(db.barEl,
    ranges.map(r => chip(rangeLabel(r), db.range === r, () => setDashRange(r))),
    chip(t('exCustom'), !db.range, () => { if (db.range) setDashAbsolute(from, to); }),
    custom,
    h('span', { class: 'ex-sep' }),
    chip('⊖ ' + t('exZoomOut'), false, () => {
      const c = (from + to) / 2;
      const half = to - from;
      setDashAbsolute(c - half, Math.min(Date.now(), c + half));
    }),
    db.zooms.length ? chip('↶ ' + t('exBack'), false, () => {
      Object.assign(db, db.zooms.pop());
      replaceDash();
      drawDashBar();
      runDashboard();
    }) : null,
    h('span', { class: 'grow' }),
    auto,
    button(t('exRun'), () => runDashboard(), 'primary'));
}

// ---- variables

function drawVars() {
  const vars = db.work.variables || [];
  db.varsEl.hidden = !vars.length;
  fill(db.varsEl, vars.map(varPicker));
}

function setVar(name, values) {
  db.picked[name] = values;
  replaceDash();
  runDashboard();
}

// varPicker chooses a variable's value: one from a list, or several (or
// all) from a menu that applies them when it closes.
function varPicker(v) {
  const options = db.options[v.name] || [];
  const picked = db.picked[v.name] || [];
  const all = picked[0] === DB_ALL;
  const name = v.title || v.name;
  if (!v.multi) {
    const cur = all ? DB_ALL : picked[0] || '';
    const list = cur && cur !== DB_ALL && !options.includes(cur) ? [cur, ...options] : options;
    return h('label', { class: 'db-var' }, h('span', { class: 'muted' }, name),
      h('select', { onchange: e => setVar(v.name, [e.target.value]) },
        v.all ? h('option', { value: DB_ALL, selected: all }, t('dbAll')) : null,
        list.map(o => h('option', { value: o, selected: o === cur }, o)),
        !list.length && !v.all ? h('option', { value: '' }, '—') : null));
  }
  const chosen = new Set(all ? [] : picked);
  let allOn = all;
  let changed = false;
  const search = h('input', { type: 'text', class: 'filter', placeholder: t('dbSearchValues'), 'aria-label': t('dbSearchValues') });
  const listEl = h('div', { class: 'db-var-list' });
  // The boxes are ticked in place, so that the list keeps where it is
  // scrolled to.
  const boxes = [];
  const box = (checked, label, onchange) => {
    const input = h('input', { type: 'checkbox', checked, onchange });
    return [input, h('label', null, input, h('span', { class: 'mono' }, label))];
  };
  const drawList = () => {
    const words = wordsOf(search.value);
    boxes.length = 0;
    const [allBox, allRow] = v.all ? box(allOn, t('dbAll'), e => {
      allOn = e.target.checked;
      if (allOn) chosen.clear();
      changed = true;
      boxes.forEach(b => { b.checked = false; });
    }) : [null, null];
    const rows = options.filter(o => matches(words, [o])).slice(0, 500).map(o => {
      const [input, row] = box(!allOn && chosen.has(o), o, e => {
        if (e.target.checked) chosen.add(o);
        else chosen.delete(o);
        allOn = false;
        if (allBox) allBox.checked = false;
        changed = true;
      });
      boxes.push(input);
      return row;
    });
    fill(listEl, allRow, rows, options.length ? null : h('div', { class: 'empty-note' }, t('dbNoValues')));
  };
  search.addEventListener('input', drawList);
  drawList();
  const details = h('details', { class: 'db-var multi' },
    h('summary', null, h('span', { class: 'muted' }, name), h('span', { class: 'mono db-var-value' }, all ? t('dbAll') : picked.length ? picked.join(', ') : '—')),
    h('div', { class: 'db-var-menu' }, options.length > 8 ? search : null, listEl));
  details.addEventListener('toggle', () => {
    if (details.open) {
      if (options.length > 8) search.focus();
      return;
    }
    if (changed) setVar(v.name, allOn ? [DB_ALL] : [...chosen]);
  });
  return details;
}
// A menu of values closes when one clicks beside it.
document.addEventListener('click', e => {
  for (const d of document.querySelectorAll('details.db-var[open]')) if (!d.contains(e.target)) d.open = false;
});

// loadVariables reads the values each variable offers, in order, as a
// variable's series may use the ones before it; what was picked is kept if
// it is still offered.
async function loadVariables(from, to, my) {
  const values = {};
  const minute = 60000;
  const range = 'from=' + Math.floor(from / minute) * minute + '&to=' + Math.ceil(to / minute) * minute;
  for (const v of db.work.variables || []) {
    const base = v.source ? 'datasources/' + enc(v.source) : 'store';
    const match = v.match ? fillVars(v.match, values, 'promql') : '';
    let options = [];
    try {
      options = await cached(base + '/labels/' + enc(v.label) + '/values?' + range + (match ? '&match=' + enc(match) : ''));
    } catch {
      options = [];
    }
    // Run again meanwhile, maybe for another dashboard: what is picked is
    // that one's by now.
    if (my !== db.seq) return values;
    db.options[v.name] = options;
    let picked = (db.picked[v.name] || []).slice(0, v.multi ? 200 : 1);
    let all = picked[0] === DB_ALL && v.all;
    if (picked[0] === DB_ALL && !all) picked = [];
    if (!all && !(picked.length && (!options.length || picked.some(x => options.includes(x))))) {
      all = !!v.all;
      picked = all ? [DB_ALL] : options.slice(0, 1);
    }
    db.picked[v.name] = picked;
    values[v.name] = { all, multi: !!(v.multi || v.all), values: all ? [] : picked };
  }
  return values;
}

// ---- running the panels

async function runDashboard() {
  const my = ++db.seq;
  if (db.ctl) db.ctl.abort();
  const ctl = new AbortController();
  db.ctl = ctl;
  clearTimeout(db.timer);
  const [from, to] = dashRange();
  const values = await loadVariables(from, to, my);
  if (my !== db.seq) return;
  db.values = values;
  replaceDash();
  // A menu being used is not taken away.
  if (!db.varsEl.querySelector('details[open]')) drawVars();
  await Promise.all(db.work.panels.map(p => runPanel(p, from, to, ctl.signal)));
  if (my !== db.seq) return;
  scheduleDashboard();
}

function scheduleDashboard() {
  clearTimeout(db.timer);
  if (!db.auto || !db.range) return;
  db.timer = setTimeout(() => {
    if (state.view !== 'dashboards' || state.rest[0] !== db.id) return;
    if (document.hidden) scheduleDashboard();
    else runDashboard();
  }, db.auto * 1000);
}

function cellOf(p) {
  let c = db.cells.get(p.id);
  if (!c) {
    c = { qs: [], range: null, loading: false, hidden: new Set(), ink: new Map(), el: null, body: null, titleEl: null };
    db.cells.set(p.id, c);
  }
  return c;
}

// nowOnly tells whether a panel shows what is so at the end of its range,
// and nothing older.
function nowOnly(p) {
  return p.type === 'stat' && p.reduce === 'now';
}

// runPanel reads a panel's queries, with steps that suit its width.
async function runPanel(p, from, to, signal) {
  const cell = cellOf(p);
  if (p.type === 'text') {
    drawPanel(p);
    return;
  }
  const qs = (p.queries || []).map(entryQuery);
  for (const q of qs) q.legend = fillVars(q.legend, db.values, 'text');
  const interval = qs.length ? Math.min(...qs.map(queryInterval)) : ex.interval;
  const step = autoStep(from, to, interval, Math.max(120, Math.round((p.w / 12) * 600)));
  // What is so now is asked for now, not for the step before: that may be
  // hours ago over some weeks.
  const end = nowOnly(p) ? Math.floor(to) : Math.floor(to / step) * step;
  const range = { from: end - (Math.floor(to / step) - Math.floor(from / step)) * step, to: end, until: Math.floor(to), step };
  cell.loading = true;
  if (cell.el) cell.el.classList.add('loading');
  try {
    await Promise.all(qs.map(async q => {
      if (q.hidden) return;
      try {
        Object.assign(q, await fetchQuery(q, Object.assign({ signal, vars: db.values }, range)));
      } catch (e) {
        if (e.name === 'AbortError') throw e;
        Object.assign(q, { res: null, logs: null, error: e.message });
      }
    }));
  } catch (e) {
    if (e.name === 'AbortError') return;
  }
  // A panel changed meanwhile is read again as it is now.
  if (!db.work.panels.includes(p)) return;
  Object.assign(cell, { qs, range, loading: false });
  drawPanel(p);
}

// ---- the grid of panels

function drawGrid() {
  const panels = db.work.panels;
  if (!panels.length) {
    fill(db.gridEl, h('div', { class: 'db-empty' }, h('div', { class: 'empty-note' }, db.edit ? t('dbEmptyEdit') : t('dbEmpty')),
      db.dash.canEdit ? button('+ ' + t('dbAddPanel'), () => {
        db.edit = true;
        drawDashboard();
        panelEditor(null);
      }, 'primary') : null));
    return;
  }
  fill(db.gridEl, panels.map(panelEl));
  panels.forEach(drawPanel);
}

function clearDrop() {
  for (const el of db.gridEl.querySelectorAll('.db-panel.drop-before, .db-panel.drop-after')) el.classList.remove('drop-before', 'drop-after');
}

function panelEl(p) {
  const cell = cellOf(p);
  const title = h('span', { class: 'db-panel-title' });
  const tools = h('span', { class: 'db-tools' });
  const head = h('div', { class: 'db-panel-head' }, title, tools);
  const body = h('div', { class: 'db-body' });
  const el = h('section', { class: 'db-panel' }, head, body);
  el.style.setProperty('--w', String(p.w));
  el.style.setProperty('--h', String(p.h));
  Object.assign(cell, { el, body, titleEl: title });
  if (!db.edit) {
    fill(tools,
      p.type === 'text' ? null : iconButton('↗', t('dbExplore'), () => panelToExplore(p, false)),
      iconButton('⤢', t('dbView'), () => viewPanel(p)));
    return el;
  }
  fill(tools,
    iconButton('✎', t('edit'), () => panelEditor(p)),
    iconButton('⧉', t('dbDuplicate'), () => duplicatePanel(p)),
    iconButton('✕', t('exRemove'), () => removePanel(p)));
  // A panel moves by its title, before or after the one it is dropped on.
  head.draggable = true;
  head.addEventListener('dragstart', e => {
    db.drag = p.id;
    el.classList.add('dragging');
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', p.id);
  });
  head.addEventListener('dragend', () => {
    db.drag = null;
    el.classList.remove('dragging');
    clearDrop();
  });
  const after = e => {
    const r = el.getBoundingClientRect();
    return e.clientX > r.left + r.width / 2;
  };
  el.addEventListener('dragover', e => {
    if (!db.drag || db.drag === p.id) return;
    e.preventDefault();
    clearDrop();
    el.classList.add(after(e) ? 'drop-after' : 'drop-before');
  });
  el.addEventListener('drop', e => {
    if (!db.drag) return;
    e.preventDefault();
    movePanel(db.drag, p.id, after(e));
  });
  const grip = h('div', { class: 'db-resize', title: t('dbResize') });
  grip.addEventListener('pointerdown', e => resizePanel(e, p, el));
  el.append(grip);
  return el;
}

function movePanel(id, target, after) {
  const list = db.work.panels;
  const from = list.findIndex(x => x.id === id);
  if (from < 0 || id === target) return;
  const [p] = list.splice(from, 1);
  const to = list.findIndex(x => x.id === target) + (after ? 1 : 0);
  list.splice(to, 0, p);
  markDirty();
  drawGrid();
}

// resizePanel follows the corner being dragged, a column and a row at a
// time.
function resizePanel(e, p, el) {
  e.preventDefault();
  const grip = e.currentTarget;
  try { grip.setPointerCapture(e.pointerId); } catch { /* the moves still come while over the corner */ }
  const rect = el.getBoundingClientRect();
  const col = (db.gridEl.clientWidth - 11 * DB_GAP) / 12;
  let w = p.w;
  let rows = p.h;
  const move = ev => {
    w = Math.max(1, Math.min(12, Math.round((ev.clientX - rect.left + DB_GAP) / (col + DB_GAP))));
    rows = Math.max(1, Math.min(24, Math.round((ev.clientY - rect.top + DB_GAP) / (DB_ROW + DB_GAP))));
    el.style.setProperty('--w', String(w));
    el.style.setProperty('--h', String(rows));
  };
  const up = () => {
    grip.removeEventListener('pointermove', move);
    grip.removeEventListener('pointerup', up);
    grip.removeEventListener('pointercancel', up);
    if (w === p.w && rows === p.h) return;
    p.w = w;
    p.h = rows;
    markDirty();
    drawPanel(p);
  };
  grip.addEventListener('pointermove', move);
  grip.addEventListener('pointerup', up);
  grip.addEventListener('pointercancel', up);
}

function duplicatePanel(p) {
  const twin = Object.assign(copyOf(p), { id: newPanelID() });
  const list = db.work.panels;
  if (list.length >= 60) return toast(t('dbTooMany'), true);
  list.splice(list.indexOf(p) + 1, 0, twin);
  const cell = cellOf(p);
  db.cells.set(twin.id, Object.assign({}, cell, { hidden: new Set(cell.hidden), el: null }));
  markDirty();
  drawGrid();
}

async function removePanel(p) {
  const ok = await ask({ title: t('dbRemovePanel'), message: t('dbRemovePanelConfirm', p.title || t('dbUntitled')), confirm: t('exRemove'), danger: true });
  if (!ok) return;
  db.work.panels = db.work.panels.filter(x => x !== p);
  db.cells.delete(p.id);
  markDirty();
  drawGrid();
}

function drawPanel(p) {
  const cell = cellOf(p);
  if (!cell.el) return;
  cell.el.classList.toggle('loading', !!cell.loading);
  cell.titleEl.textContent = fillVars(p.title || '', db.values, 'text');
  cell.titleEl.title = cell.titleEl.textContent;
  cell.body.className = ['table', 'logs', 'text'].includes(p.type) ? 'db-body scroll' : 'db-body';
  fill(cell.body, panelContent(p, cell, { height: panelHeight(p.h) - DB_HEAD - 12, redraw: () => drawPanel(p), onZoom: setDashAbsolute }));
}

// panelSeries are the series a panel's queries found, each with its mark.
function panelSeries(cell) {
  const out = [];
  cell.qs.forEach((q, qi) => {
    if (q.hidden || !q.res) return;
    for (const s of q.res.series || []) {
      out.push({ key: qi + '|' + JSON.stringify(s.labels), q, qi, labels: s.labels, name: legendName(q, s.labels), values: s.values });
    }
  });
  return inkSeries(cell.ink, out);
}

function panelContent(p, cell, opts) {
  if (p.type === 'text') return h('div', { class: 'db-text' }, textBlocks(p.text));
  if (!(p.queries || []).length) return h('div', { class: 'empty-note' }, t('dbNoQueries'));
  if (!cell.range) return h('div', { class: 'empty-note' }, t('loading'));
  const failed = cell.qs.filter(q => q.error);
  const errors = failed.slice(0, 3).map(q => h('div', { class: 'db-error', title: q.error },
    (cell.qs.length > 1 ? String.fromCharCode(65 + cell.qs.indexOf(q)) + ': ' : '') + q.error));
  const height = opts.height - 18 * errors.length;
  switch (p.type) {
    case 'logs': return [errors, logsContent(cell)];
    case 'stat': return [errors, statContent(p, cell, height)];
    case 'table': return [errors, exploreTable(panelSeries(cell), unitFormat(p.unit || 'auto', cell.qs), cell.qs.length > 1)];
    default: return [errors, graphContent(p, cell, height, opts)];
  }
}

function graphContent(p, cell, height, { redraw, onZoom }) {
  const all = panelSeries(cell);
  const shown = all.filter(s => !cell.hidden.has(s.key));
  const format = unitFormat(p.unit || 'auto', cell.qs);
  const legend = all.length > 1 && all.length <= 60 && height >= 150;
  const r = cell.range;
  const toggle = (s, e) => {
    if (e.ctrlKey || e.metaKey) {
      if (cell.hidden.has(s.key)) cell.hidden.delete(s.key);
      else cell.hidden.add(s.key);
    } else {
      const alone = all.every(x => x === s || cell.hidden.has(x.key)) && !cell.hidden.has(s.key);
      cell.hidden.clear();
      if (!alone) all.forEach(x => { if (x !== s) cell.hidden.add(x.key); });
    }
    redraw();
  };
  return [
    plot({
      series: shown, start: r.from, step: r.step, count: Math.round((r.to - r.from) / r.step) + 1,
      height: Math.max(40, height - 28 - (legend ? 46 : 0)), format, mode: p.mode || 'lines', onZoom,
      empty: all.length ? t('exAllHidden') : t('dbNoData'),
    }),
    legend ? h('div', { class: 'db-legend' }, all.map(s =>
      h('span', { class: cell.hidden.has(s.key) ? 'off' : null, title: s.name + '\n' + t('exLegendHelp'), onclick: e => toggle(s, e) }, swatch(s), s.name)),
      greyNote(all)) : null,
  ];
}

// reduceValues is a series as one number.
function reduceValues(values, how) {
  if (how === 'now') {
    const v = values[values.length - 1];
    return typeof v === 'number' && Number.isFinite(v) ? v : null;
  }
  if (how === 'sum') {
    let sum = 0;
    let n = 0;
    for (const v of values) {
      if (typeof v === 'number' && Number.isFinite(v)) {
        sum += v;
        n++;
      }
    }
    return n ? sum : null;
  }
  return seriesStats(values)[DB_REDUCE.includes(how) ? how : 'last'];
}

// statLevel colors a value by its thresholds; thresholds that fall mean
// that less is worse.
function statLevel(v, warn, crit) {
  if (v == null || (warn == null && crit == null)) return '';
  const down = warn != null && crit != null && crit < warn;
  const past = x => x != null && (down ? v <= x : v >= x);
  return past(crit) ? 'bad' : past(warn) ? 'warn' : 'ok';
}

function statContent(p, cell, height) {
  const series = panelSeries(cell).filter(s => !nowOnly(p) || reduceValues(s.values, 'now') != null).slice(0, 24);
  if (!series.length) return h('div', { class: 'empty-note' }, t('dbNoData'));
  const format = unitFormat(p.unit || 'auto', cell.qs);
  const one = series.length === 1;
  const spark = one && height >= 110;
  // As the grid lays them out: each at least 110 pixels wide, 10 apart. On a
  // narrow screen those are fewer than the panel's width says.
  const width = cell.body ? cell.body.clientWidth - 20 : 0;
  const perRow = Math.max(1, width > 0 ? Math.floor((width + 10) / 120) : Math.floor(p.w / 2));
  const size = one
    ? Math.max(18, Math.min(72, (height - (spark ? 44 : 0) - 18) * 0.6))
    : Math.max(14, Math.min(34, (height / Math.ceil(series.length / perRow)) * 0.4));
  const values = series.map(s => reduceValues(s.values, p.reduce || 'last'));
  const texts = values.map(v => (v == null ? '—' : format(v)));
  // The longest of them fits in its share of the panel's width.
  const fit = 100 / (0.62 * Math.max(...texts.map(x => x.length)));
  return h('div', { class: one ? 'db-stats one' : 'db-stats' }, series.map((s, i) => {
    const level = statLevel(values[i], p.warn, p.crit);
    const value = h('div', { class: 'db-stat-value' }, texts[i]);
    value.style.fontSize = size + 'px';
    value.style.fontSize = 'min(' + size + 'px, ' + fit.toFixed(1) + 'cqw)';
    // A lone series of a query without labels needs no name.
    const named = s.q.legend || Object.keys(s.labels).some(k => k !== '__name__');
    return h('div', { class: level ? 'db-stat ' + level : 'db-stat', title: s.name },
      value, !one || named ? h('div', { class: 'db-stat-name' }, s.name) : null,
      spark ? sparkline(s.values, level ? null : s.color) : null);
  }));
}

function logsContent(cell) {
  if (!cell.qs.some(q => q.logs)) return h('div', { class: 'empty-note' }, t('dbLogsOnly'));
  const words = wordsOf(state.q);
  const lines = cell.qs.filter(q => q.logs && !q.hidden).flatMap(q => q.logs.lines)
    .filter(l => matches(words, [l.message])).sort((a, b) => when(b.t) - when(a.t));
  return lines.length ? h('div', { class: 'db-logs' }, lines.slice(0, 500).map(logLine)) : h('div', { class: 'empty-note' }, t('exNoLogs'));
}

// textBlocks writes a text panel: lines starting with # are headings, with
// - list items; **bold**, `code` and [links](address) to web pages work.
// Everything else is text, never HTML.
function textBlocks(text) {
  const out = [];
  let list = null;
  for (const line of String(text || '').split('\n')) {
    const item = /^\s*[-*]\s+(.*)$/.exec(line);
    if (item) {
      if (!list) out.push(list = h('ul'));
      list.append(h('li', null, inlineText(item[1])));
      continue;
    }
    list = null;
    const head = /^(#{1,3})\s+(.*)$/.exec(line);
    if (head) out.push(h('h' + (head[1].length + 2), null, inlineText(head[2])));
    else if (line.trim()) out.push(h('p', null, inlineText(line)));
  }
  return out;
}
function inlineText(s) {
  const parts = [];
  const re = /\*\*([^*]+)\*\*|`([^`]+)`|\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g;
  let at = 0;
  let m;
  while ((m = re.exec(s))) {
    if (m.index > at) parts.push(s.slice(at, m.index));
    if (m[1]) parts.push(h('strong', null, m[1]));
    else if (m[2]) parts.push(h('code', null, m[2]));
    else parts.push(h('a', { href: m[4], target: '_blank', rel: 'noopener noreferrer' }, m[3]));
    at = re.lastIndex;
  }
  parts.push(s.slice(at));
  return parts;
}

// viewPanel shows a panel large.
function viewPanel(p) {
  const cell = cellOf(p);
  const body = h('div', { class: 'db-view-body' });
  const draw = () => fill(body, panelContent(p, cell, {
    height: Math.max(240, Math.round(window.innerHeight * 0.6)), redraw: draw,
    onZoom: (a, b) => { close(); setDashAbsolute(a, b); },
  }));
  draw();
  const close = modal(h('div', { class: 'dialog db-view' },
    h('div', { class: 'db-view-head' }, h('h2', null, fillVars(p.title || '', db.values, 'text') || t('dbUntitled')), h('span', { class: 'grow' }),
      p.type === 'text' ? null : button(t('dbExplore'), () => { close(); panelToExplore(p, false); }),
      button(t('close'), () => close())),
    body));
}

// panelToExplore opens a panel's queries in Explore: as they run, with
// the values picked, or, to edit them, as they are, to bring back.
function panelToExplore(p, edit) {
  const queries = p.queries && p.queries.length ? p.queries : [['']];
  const x = { r: db.range || [db.from, db.to], q: edit ? queries : queries.map(e => fillEntry(e, db.values)) };
  if (p.unit) x.u = p.unit;
  if (p.mode) x.m = p.mode;
  if (edit) x.d = { id: db.id, p: p.id, t: db.work.title, pt: p.title || '', v: packVars(db.values) };
  go({ view: 'explore', ns: state.ns, x: JSON.stringify(x) });
}

// ---- editing

function panelEditor(p, isNew = !p) {
  const v = copyOf(p || { title: '', type: 'graph', w: 6, h: 4, queries: [['']] });
  const title = h('input', { type: 'text', value: v.title || '', maxlength: '120', autocomplete: 'off' });
  const type = h('select', null, DB_TYPES.map(x => h('option', { value: x, selected: x === v.type }, t('dbType.' + x))));
  const width = h('input', { type: 'number', min: '1', max: '12', value: String(v.w || 6) });
  const height = h('input', { type: 'number', min: '1', max: '24', value: String(v.h || 4) });
  const unit = h('select', null, EX_UNITS.map(u => h('option', { value: u, selected: u === (v.unit || 'auto') }, t('unit.' + u))));
  const mode = h('select', null, [['lines', t('exLines')], ['area', t('exArea')], ['stacked', t('exStacked')]].map(([k, l]) =>
    h('option', { value: k, selected: k === (v.mode || 'lines') }, l)));
  const reduce = h('select', null, DB_REDUCE.map(r => h('option', { value: r, selected: r === (v.reduce || 'last') }, t('dbReduce.' + r))));
  const warn = h('input', { type: 'number', step: 'any', value: v.warn != null ? String(v.warn) : '' });
  const crit = h('input', { type: 'number', step: 'any', value: v.crit != null ? String(v.crit) : '' });
  const text = h('textarea', { rows: '8', maxlength: '10000' });
  text.value = v.text || '';
  const qs = (v.queries || []).map(entryQuery);
  const qsEl = h('div', { class: 'db-queries' });
  const drawQs = () => fill(qsEl, qs.map((q, i) => editorQuery(q, i, {
    redraw: drawQs,
    remove: () => {
      qs.splice(i, 1);
      drawQs();
    },
  })), qs.length < 10 ? h('div', null, button('+ ' + t('exAddQuery'), () => {
    qs.push(newQuery('', '', false, state.storeOn === false && ex.sources.length ? ex.sources[0].id : ''));
    drawQs();
  })) : null);
  drawQs();
  const parts = {
    unit: dialogField(t('exUnit'), unit),
    mode: dialogField(t('exMode'), mode),
    stat: h('div', { class: 'field-row three' }, dialogField(t('dbReduce'), reduce), dialogField(t('dbWarn'), warn), dialogField(t('dbCrit'), crit)),
    text: dialogField(t('dbText'), text, t('dbTextHelp')),
    queries: h('div', { class: 'field' }, h('span', null, t('dbQueries')), qsEl),
  };
  const show = () => {
    const ty = type.value;
    parts.unit.hidden = ty === 'text' || ty === 'logs';
    parts.mode.hidden = ty !== 'graph';
    parts.stat.hidden = warn.disabled = crit.disabled = ty !== 'stat';
    parts.text.hidden = ty !== 'text';
    parts.queries.hidden = ty === 'text';
  };
  type.addEventListener('change', show);
  show();
  // collect is the panel as the form has it.
  const id = v.id || newPanelID();
  const collect = () => {
    const out = { id, title: title.value.trim(), type: type.value, w: clampInt(width.value, 1, 12, 6), h: clampInt(height.value, 1, 24, 4) };
    if (out.type === 'text') {
      out.text = text.value;
    } else {
      out.queries = qs.filter(q => q.expr.trim() || isES(q)).map(queryEntry);
      if (out.type !== 'logs' && unit.value !== 'auto') out.unit = unit.value;
      if (out.type === 'graph' && mode.value !== 'lines') out.mode = mode.value;
      if (out.type === 'stat') {
        out.reduce = reduce.value;
        if (warn.value !== '' && Number.isFinite(Number(warn.value))) out.warn = Number(warn.value);
        if (crit.value !== '' && Number.isFinite(Number(crit.value))) out.crit = Number(crit.value);
      }
    }
    return out;
  };
  const apply = () => putPanel(collect());
  const note = formNote();
  const form = h('form', {
    class: 'dialog db-wide',
    onsubmit: e => {
      e.preventDefault();
      if (isNew && db.work.panels.length >= 60) {
        note.say(t('dbTooMany'), 'bad');
        return;
      }
      apply();
      close();
    },
  },
  h('h2', null, isNew ? t('dbNewPanel') : t('dbEditPanel')),
  h('div', { class: 'field-row panel-row' }, dialogField(t('dbPanelTitle'), title), dialogField(t('dbType'), type),
    dialogField(t('dbWidth'), width), dialogField(t('dbHeight'), height)),
  parts.queries, h('div', { class: 'field-row' }, parts.unit, parts.mode), parts.stat, parts.text,
  note,
  h('div', { class: 'dialog-actions' },
    button(t('dbInExplore'), () => {
      if (isNew && db.work.panels.length >= 60) {
        note.say(t('dbTooMany'), 'bad');
        return;
      }
      const out = apply();
      close();
      panelToExplore(out, true);
    }),
    button(t('dbJSON'), () => {
      const out = collect();
      close();
      panelJSON(out);
    }),
    h('span', { class: 'grow' }),
    button(t('cancel'), () => close()),
    h('button', { type: 'submit', class: 'btn primary' }, t('exApply'))));
  const close = modal(form);
  title.focus();
}

// putPanel puts a panel in the dashboard being edited, in place of the one
// with its ID or after the others, and draws and reads it.
function putPanel(out) {
  const list = db.work.panels;
  const i = list.findIndex(x => x.id === out.id);
  if (i >= 0) list[i] = out;
  else list.push(out);
  markDirty();
  drawGrid();
  const [from, to] = dashRange();
  runPanel(out, from, to, db.ctl ? db.ctl.signal : undefined);
  return out;
}

// DB_PANEL_KEYS are what a panel holds; the server leaves out the rest.
const DB_PANEL_KEYS = ['id', 'title', 'type', 'w', 'h', 'queries', 'unit', 'mode', 'reduce', 'warn', 'crit', 'text'];

// panelJSON changes a panel as JSON, as the dashboard keeps it: like the
// panel editor, in the dashboard being edited, saved with it. The panel
// keeps its ID.
function panelJSON(v) {
  const area = h('textarea', { rows: '18', class: 'mono', spellcheck: 'false', 'aria-label': t('dbPanelJSON') });
  area.value = JSON.stringify(v, null, 2);
  const note = formNote();
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: e => {
      e.preventDefault();
      let x;
      try {
        x = JSON.parse(area.value);
      } catch (err) {
        note.say(t('dbJSONBad', err.message), 'bad');
        return;
      }
      const { panel, problem, unknown } = jsonPanel(x);
      if (problem) {
        note.say(problem, 'bad');
        return;
      }
      if (!db.work.panels.some(p => p.id === v.id) && db.work.panels.length >= 60) {
        note.say(t('dbTooMany'), 'bad');
        return;
      }
      panel.id = v.id;
      putPanel(panel);
      close();
      if (unknown.length) toast(t('dbJSONIgnored', unknown.join(', ')));
    },
  },
  h('h2', null, t('dbPanelJSON')), h('p', { class: 'muted small-text' }, t('dbPanelJSONHelp')), area, note,
  // Cancel goes back to the panel editor, with what was changed there.
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => { close(); panelEditor(v, !db.work.panels.some(p => p.id === v.id)); }),
    h('button', { type: 'submit', class: 'btn primary' }, t('exApply'))));
  const close = modal(form);
  area.focus();
}

// jsonPanel checks a panel written as JSON as the server will check it, and
// keeps what a panel holds: problem tells what is wrong, unknown what was
// left out.
function jsonPanel(x) {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return { problem: t('dbJSONBad', '{…}') };
  // The server counts a text's letters and a query's bytes; a size of 0 is
  // its default.
  const bytes = s => new TextEncoder().encode(s).length;
  const absent = k => x[k] === undefined || x[k] === null;
  const text = (k, most) => absent(k) || (typeof x[k] === 'string' && [...x[k]].length <= most);
  const whole = (k, hi) => absent(k) || (Number.isInteger(x[k]) && x[k] >= 0 && x[k] <= hi);
  const number = k => absent(k) || (typeof x[k] === 'number' && Number.isFinite(x[k]));
  const query = q => Array.isArray(q) && q.length > 0 && bytes(JSON.stringify(q)) <= 20 << 10;
  const checks = [
    ['type', DB_TYPES.includes(x.type)],
    ['title', text('title', 120)],
    ['w', whole('w', 12)],
    ['h', whole('h', 24)],
    ['queries', absent('queries') || (Array.isArray(x.queries) && x.queries.length <= 10 && x.queries.every(query))],
    ['unit', text('unit', 20)],
    ['mode', absent('mode') || ['', 'lines', 'area', 'stacked'].includes(x.mode)],
    ['reduce', absent('reduce') || ['', ...DB_REDUCE].includes(x.reduce)],
    ['warn', number('warn')],
    ['crit', number('crit')],
    ['text', text('text', 10000)],
  ];
  const bad = checks.find(([, ok]) => !ok);
  if (bad) return { problem: t('dbJSONField', bad[0]) };
  const panel = {};
  for (const k of DB_PANEL_KEYS) if (!absent(k)) panel[k] = x[k];
  panel.w = panel.w || 6;
  panel.h = panel.h || 4;
  return { panel, unknown: Object.keys(x).filter(k => !DB_PANEL_KEYS.includes(k)) };
}

// editorQuery is a query in the panel editor: PromQL is written here,
// Elasticsearch's form is in Explore.
function editorQuery(q, i, { redraw, remove }) {
  const opts = state.storeOn === false && q.src ? [] : [['', t('exStore')]];
  for (const s of ex.sources) opts.push([s.id, s.name + ' · ' + (s.type === 'elasticsearch' ? 'Elasticsearch' : 'Prometheus')]);
  if (q.src && !ex.sources.some(s => s.id === q.src)) opts.push([q.src, t('exSourceGone')]);
  const src = h('select', {
    'aria-label': t('exSource'),
    onchange: e => {
      q.src = e.target.value;
      q.es = isES(q) ? esDefaults(sourceOf(q)) : null;
      redraw();
    },
  }, opts.map(([id, name]) => h('option', { value: id, selected: id === q.src }, name)));
  const legend = h('input', { type: 'text', class: 'mono', value: q.legend, placeholder: t('exLegend'), 'aria-label': t('exLegend'), oninput: e => { q.legend = e.target.value; } });
  let body;
  if (isES(q)) {
    const es = q.es;
    const what = es.mode === 'logs' ? t('exLogs') : es.metric + (es.field ? '(' + es.field + ')' : '') + (es.groupBy ? ' · ' + t('exBy') + ' ' + es.groupBy : '');
    body = h('div', { class: 'db-es-summary small-text' }, h('span', { class: 'mono' }, [es.index || sourceOf(q).index || '*', es.query || '*', what].join(' · ')),
      h('span', { class: 'muted' }, ' — ' + t('dbESHint')));
  } else {
    body = h('textarea', { class: 'mono', rows: '2', spellcheck: 'false', placeholder: t('exPlaceholder'), 'aria-label': t('exQuery'), oninput: e => { q.expr = e.target.value; } });
    body.value = q.expr;
  }
  return h('div', { class: 'db-qrow' }, h('span', { class: 'ex-letter' }, String.fromCharCode(65 + i)), src, body,
    isES(q) && q.es.mode === 'logs' ? h('span') : legend, iconButton('✕', t('exRemove'), remove));
}

function dashSettings() {
  const w = db.work;
  const title = h('input', { type: 'text', value: w.title, maxlength: '120', autocomplete: 'off' });
  const desc = h('textarea', { rows: '2', maxlength: '2000' });
  desc.value = w.description || '';
  const ranges = EX_RANGES.includes(w.range) ? EX_RANGES : [...EX_RANGES, w.range];
  const range = h('select', null, ranges.map(r => h('option', { value: r, selected: r === w.range }, rangeLabel(r))));
  const every = [...new Set([...DB_REFRESH, w.refresh || 0])].sort((a, b) => a - b);
  const refreshSel = h('select', null, every.map(s => h('option', { value: String(s), selected: s === (w.refresh || 0) }, s ? durText(s * 1000) : t('exOff'))));
  const vars = copyOf(w.variables || []);
  const proms = ex.sources.filter(s => s.type === 'prometheus');
  const varsEl = h('div', { class: 'db-var-rows' });
  const labels = h('datalist', { id: 'db-label-names' });
  storeLabelNames('store', '').then(names => fill(labels, names.map(n => h('option', { value: n })))).catch(() => {});
  const drawRows = () => {
    const input = (v, key, attrs) => h('input', Object.assign({
      type: 'text', class: 'mono', value: v[key] || '', autocomplete: 'off', spellcheck: 'false',
      oninput: e => { v[key] = e.target.value.trim(); },
    }, attrs));
    const check = (v, key, label) => h('label', { class: 'check-line' }, h('input', { type: 'checkbox', checked: !!v[key], onchange: e => { v[key] = e.target.checked; } }), label);
    fill(varsEl,
      vars.map((v, i) => h('div', { class: 'db-var-row' },
        input(v, 'name', { placeholder: t('dbVarName'), 'aria-label': t('dbVarName'), maxlength: '41' }),
        input(v, 'title', { placeholder: t('dbVarTitle'), 'aria-label': t('dbVarTitle'), class: '', maxlength: '100' }),
        proms.length || v.source ? h('select', { 'aria-label': t('exSource'), onchange: e => { v.source = e.target.value; } },
          h('option', { value: '' }, t('exStore')), proms.map(s => h('option', { value: s.id, selected: s.id === v.source }, s.name)),
          v.source && !proms.some(s => s.id === v.source) ? h('option', { value: v.source, selected: true }, t('exSourceGone')) : null) : h('span'),
        input(v, 'label', { placeholder: t('dbVarLabel'), 'aria-label': t('dbVarLabel'), list: 'db-label-names' }),
        input(v, 'match', { placeholder: t('dbVarMatch'), 'aria-label': t('dbVarMatch') }),
        check(v, 'multi', t('dbVarMulti')), check(v, 'all', t('dbVarAll')),
        iconButton('✕', t('exRemove'), () => {
          vars.splice(i, 1);
          drawRows();
        }))),
      vars.length < 20 ? h('div', null, button('+ ' + t('dbAddVar'), () => {
        vars.push({ name: '', label: '' });
        drawRows();
      })) : null, labels);
  };
  drawRows();
  const note = formNote();
  const form = h('form', {
    class: 'dialog db-wide',
    onsubmit: e => {
      e.preventDefault();
      const kept = vars.filter(v => v.name || v.label);
      const seen = new Set();
      for (const v of kept) {
        if (!DB_VAR.test(v.name || '') || seen.has(v.name) || !DB_LABEL.test(v.label || '')) {
          note.say(t('dbVarBad'), 'bad');
          return;
        }
        seen.add(v.name);
      }
      if (!title.value.trim()) {
        note.say(t('dbNeedTitle'), 'bad');
        return;
      }
      const before = w.range;
      Object.assign(w, { title: title.value.trim(), description: desc.value.trim(), range: range.value, refresh: Number(refreshSel.value), variables: kept });
      if (w.range !== before && db.range === before) db.range = w.range;
      db.auto = w.refresh;
      close();
      markDirty();
      drawDashboard();
      runDashboard();
    },
  },
  h('h2', null, t('dbSettings')),
  h('div', { class: 'field-row' }, dialogField(t('dbTitle'), title), h('div', { class: 'field-row' }, dialogField(t('dbRange'), range), dialogField(t('dbRefresh'), refreshSel))),
  dialogField(t('dbDescription'), desc),
  h('div', { class: 'field' }, h('span', null, t('dbVariables')), h('span', { class: 'muted small-text' }, t('dbVarHelp')), varsEl),
  note,
  h('div', { class: 'dialog-actions' },
    db.dash.canEdit ? button(t('dbRemove'), () => { close(); removeDashboard(db.dash); }, 'danger') : null,
    h('span', { class: 'grow' }),
    button(t('cancel'), () => close()),
    h('button', { type: 'submit', class: 'btn primary' }, t('exApply'))));
  const close = modal(form);
  title.focus();
}

function dashBody(d) {
  return { title: d.title, description: d.description || '', range: d.range, refresh: d.refresh || 0, variables: d.variables || [], panels: d.panels, version: d.version };
}

async function saveDashboard() {
  // Clicked twice, the second would be refused as someone else's change.
  if (db.saving) return;
  const id = db.id;
  const sent = dashBody(db.work);
  const was = JSON.stringify(sent);
  let saved;
  try {
    db.saving = true;
    saved = await api('dashboards/' + enc(id), { method: 'PUT', body: sent });
  } catch (e) {
    if (e.status === 401) return;
    if (e.status === 409 && db.id === id) {
      const ok = await ask({ title: t('dbConflictTitle'), message: e.message + ' ' + t('dbConflictCopy'), confirm: t('dbSaveCopy') });
      if (ok) copyDashboard(true);
      return;
    }
    toast(e.message, true);
    return;
  } finally {
    db.saving = false;
  }
  toast(t('dbSaved'));
  // What was changed while it was being saved is still to be saved.
  if (db.id === id && db.work && JSON.stringify(dashBody(db.work)) !== was) {
    db.dash = saved;
    db.work.version = saved.version;
    db.data = state.data = { dash: saved };
    return;
  }
  tookSaved(saved, false);
}

// tookSaved shows a dashboard just saved; again reads its variables and
// panels again, for when more than the panels being edited changed.
function tookSaved(saved, again) {
  // Another one was opened meanwhile: that one stays, and the saved one's
  // changes no longer wait for it to be opened again.
  if (db.id !== saved.id) {
    db.unsaved.delete(saved.id);
    return;
  }
  const before = db.work.range;
  Object.assign(db, { dash: saved, work: copyOf(saved), dirty: false, edit: false });
  db.data = state.data = { dash: saved };
  if (again) {
    if (saved.range !== before && db.range === before) db.range = saved.range;
    db.auto = saved.refresh || 0;
  }
  drawDashboard();
  if (again) runDashboard();
}

// DB_DASH_KEYS are what a dashboard holds; DB_DASH_KEPT what the server
// adds to it, which its JSON may carry and which is left alone.
const DB_DASH_KEYS = ['title', 'description', 'range', 'refresh', 'variables', 'panels'];
const DB_DASH_KEPT = ['id', 'owner', 'version', 'updated', 'updatedBy', 'canEdit', 'where'];
const DB_VAR_KEYS = ['name', 'title', 'source', 'label', 'match', 'multi', 'all'];

// unknownKeys is what a dashboard's JSON has that a dashboard does not
// hold, and the server leaves out.
function unknownKeys(x) {
  const out = Object.keys(x).filter(k => !DB_DASH_KEYS.includes(k) && !DB_DASH_KEPT.includes(k));
  const inner = (list, keys, prefix) => (Array.isArray(list) ? list : []).forEach(o => {
    if (o && typeof o === 'object') out.push(...Object.keys(o).filter(k => !keys.includes(k)).map(k => prefix + k));
  });
  inner(x.variables, DB_VAR_KEYS, 'variables.');
  inner(x.panels, DB_PANEL_KEYS, 'panels.');
  return [...new Set(out)];
}

// dashJSON changes the dashboard being edited as JSON, as Export gives it,
// or takes over a dashboard pasted in its place, a Grafana one as Import
// does. It saves at once, with the changes made so far, through the same
// check as Save: the server tells what is wrong, and a change someone
// saved meanwhile is not overwritten.
function dashJSON() {
  const body = dashBody(db.work);
  delete body.version;
  const area = h('textarea', { rows: '22', class: 'mono', spellcheck: 'false', 'aria-label': t('dbImportPaste') });
  area.value = JSON.stringify(body, null, 2);
  const note = formNote();
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      let x;
      try {
        x = JSON.parse(area.value);
      } catch (err) {
        note.say(t('dbImportBad', err.message), 'bad');
        return;
      }
      if (x && typeof x === 'object' && x.dashboard && typeof x.dashboard === 'object') x = x.dashboard;
      if (!x || typeof x !== 'object' || Array.isArray(x)) {
        note.say(t('dbImportBad', '{…}'), 'bad');
        return;
      }
      const choices = importSources();
      const grafana = isGrafana(x);
      const { dash, skipped } = grafana ? fromGrafana(x, choices.length ? choices[0][0] : '') : { dash: plainDashboard(x), skipped: unknownKeys(x) };
      dash.version = db.work.version;
      let saved;
      try {
        saved = await api('dashboards/' + enc(db.id), { method: 'PUT', body: dash });
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        return;
      }
      close();
      toast(skipped.length ? t('dbSavedLeftOut', skipped.length, skipped.slice(0, 6).join(', ')) : t('dbSaved'));
      tookSaved(saved, true);
    },
  },
  h('h2', null, t('dbImportPaste')), h('p', { class: 'muted small-text' }, t('dbJSONHelp')), area, note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), h('button', { type: 'submit', class: 'btn primary' }, t('save'))));
  const close = modal(form);
  area.focus();
}

async function discardDashboard() {
  if (db.dirty) {
    const ok = await ask({ title: t('dbDiscardTitle'), message: t('dbDiscardConfirm'), confirm: t('dbDiscard'), danger: true });
    if (!ok) return;
  }
  Object.assign(db, { work: copyOf(db.dash), dirty: false, edit: false });
  drawDashboard();
  runDashboard();
}

// copyDashboard saves a dashboard anew: as saved, or with the changes
// being made.
async function copyDashboard(changed) {
  const body = dashBody(changed ? db.work : db.dash);
  delete body.version;
  body.title = t('dbCopyOf', body.title).slice(0, 120);
  let saved;
  try {
    saved = await api('dashboards', { method: 'POST', body });
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  if (changed) Object.assign(db, { dirty: false, edit: false, work: copyOf(db.dash) });
  toast(t('dbCopied'));
  openDashboard(saved, false);
}

function exportDashboard() {
  const d = dashBody(db.work);
  delete d.version;
  // Letters keep their base: "Üretim kümesi" is uretim-kumesi.
  const plain = d.title.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').replace(/\u0131/g, 'i').toLowerCase();
  const name = plain.replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'dashboard';
  download(JSON.stringify(d, null, 2) + '\n', name + '.json');
}

// ---- importing, from here or from Grafana

function importDashboard() {
  const area = h('textarea', { rows: '12', class: 'mono', spellcheck: 'false', placeholder: t('dbImportPaste'), 'aria-label': t('dbImportPaste') });
  const note = formNote();
  const file = h('input', { type: 'file', accept: '.json,application/json', 'aria-label': t('dbImport') });
  file.addEventListener('change', () => {
    const f = file.files[0];
    if (!f) return;
    if (f.size > 4 << 20) {
      note.say(t('dbImportBig'), 'bad');
      return;
    }
    f.text().then(s => { area.value = s; }).catch(e => note.say(e.message, 'bad'));
  });
  const choices = importSources();
  const target = choices.length > 1 ? h('select', null, choices.map(([id, name]) => h('option', { value: id }, name))) : null;
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      let x;
      try {
        x = JSON.parse(area.value);
      } catch (err) {
        note.say(t('dbImportBad', err.message), 'bad');
        return;
      }
      if (x && typeof x === 'object' && x.dashboard && typeof x.dashboard === 'object') x = x.dashboard;
      if (!x || typeof x !== 'object' || Array.isArray(x)) {
        note.say(t('dbImportBad', '{…}'), 'bad');
        return;
      }
      const src = target ? target.value : choices.length ? choices[0][0] : '';
      const { dash, skipped } = isGrafana(x) ? fromGrafana(x, src) : { dash: plainDashboard(x), skipped: [] };
      let saved;
      try {
        saved = await api('dashboards', { method: 'POST', body: dash });
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        return;
      }
      close();
      toast(skipped.length ? t('dbImportedSkipped', skipped.length, skipped.slice(0, 6).join(', ')) : t('dbImported'));
      openDashboard(saved, false);
    },
  },
  h('h2', null, t('dbImport')), h('p', { class: 'muted small-text' }, t('dbImportHelp')),
  file, area, target ? dialogField(t('dbImportSource'), target, t('dbImportSourceHelp')) : null, note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), h('button', { type: 'submit', class: 'btn primary' }, t('dbImport'))));
  const close = modal(form);
  area.focus();
}

// importSources are what a Grafana dashboard's queries may read, the first
// by default: the store, then the Prometheus data sources.
function importSources() {
  const proms = ex.sources.filter(s => s.type === 'prometheus');
  return (state.storeOn === false ? [] : [['', t('exStore')]]).concat(proms.map(s => [s.id, s.name]));
}

function plainDashboard(x) {
  return {
    title: String(x.title || ''), description: String(x.description || ''), range: x.range, refresh: x.refresh,
    variables: Array.isArray(x.variables) ? x.variables : [], panels: Array.isArray(x.panels) ? x.panels : [],
  };
}

function isGrafana(x) {
  return 'schemaVersion' in x || 'templating' in x || Array.isArray(x.rows) ||
    (Array.isArray(x.panels) && x.panels.some(p => p && typeof p === 'object' && (p.gridPos || p.targets)));
}

const GRAFANA_TYPES = {
  timeseries: 'graph', graph: 'graph', 'state-timeline': 'graph', barchart: 'graph', stat: 'stat', singlestat: 'stat',
  gauge: 'stat', bargauge: 'stat', table: 'table', 'table-old': 'table', text: 'text',
};
const GRAFANA_UNITS = {
  bytes: 'bytes', decbytes: 'bytes', Bps: 'bytesSec', binBps: 'bytesSec', s: 'seconds', ms: 'ms',
  percentunit: 'percentUnit', percent: 'percent', reqps: 'perSec', rps: 'perSec', ops: 'perSec', wps: 'perSec',
};
const GRAFANA_CALCS = { lastNotNull: 'last', last: 'last', current: 'last', mean: 'mean', avg: 'mean', max: 'max', min: 'min', sum: 'sum', total: 'sum' };

// fromGrafana takes over a Grafana dashboard: its panels of PromQL
// queries in their order on the page, their sizes, units and thresholds,
// and its label_values variables; their queries read src. It tells what
// it left out.
function fromGrafana(g, src) {
  const skipped = [];
  const num = v => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  const clampN = (v, lo, hi) => Math.max(lo, Math.min(hi, Math.round(v)));
  const pos = p => (p && p.gridPos) || {};
  let flat = [];
  if (Array.isArray(g.panels)) {
    for (const p of g.panels) {
      if (!p || typeof p !== 'object') continue;
      // A collapsed row keeps its panels.
      if (p.type === 'row') flat.push(...(Array.isArray(p.panels) ? p.panels : []));
      else flat.push(p);
    }
    flat = flat.filter(p => p && typeof p === 'object').sort((a, b) => (pos(a).y || 0) - (pos(b).y || 0) || (pos(a).x || 0) - (pos(b).x || 0));
  } else if (Array.isArray(g.rows)) {
    // Dashboards before Grafana 5 have rows of panels a span of twelve wide.
    for (const row of g.rows) {
      const height = parseInt(row && row.height, 10) || 250;
      for (const p of (row && Array.isArray(row.panels) ? row.panels : [])) {
        if (p && typeof p === 'object') flat.push(Object.assign({}, p, { gridPos: { w: (num(p.span) || 12) * 2, h: height / 30 } }));
      }
    }
  }
  const panels = [];
  for (const p of flat) {
    const name = String(p.title || p.type || '?');
    const type = GRAFANA_TYPES[p.type];
    if (!type || panels.length >= 60) {
      skipped.push(name);
      continue;
    }
    // Grafana's rows are 30px with 8px between them; its columns are 24.
    const rows = num(pos(p).h) || 8;
    const px = rows * 30 + (rows - 1) * 8;
    const out = {
      title: String(p.title || '').slice(0, 120), type,
      w: clampN((num(pos(p).w) || 12) / 2, 1, 12), h: clampN((px + DB_GAP) / (DB_ROW + DB_GAP), 1, 24),
    };
    if (type === 'text') {
      out.text = String((p.options && p.options.content) || p.content || '').slice(0, 10000);
      panels.push(out);
      continue;
    }
    // Loki's and other sources' queries are not PromQL, though they have
    // an expr too.
    const kind = x => (x && x.datasource && typeof x.datasource === 'object' && typeof x.datasource.type === 'string' ? x.datasource.type : '');
    const promql = x => {
      const k = kind(x) || kind(p);
      return !k || k === 'prometheus' || k === '-- Mixed --' || k === 'datasource';
    };
    const targets = (Array.isArray(p.targets) ? p.targets : []).filter(x => x && typeof x.expr === 'string' && x.expr.trim() && promql(x));
    if (!targets.length) {
      skipped.push(name);
      continue;
    }
    out.queries = targets.slice(0, 10).map(x => {
      const legend = typeof x.legendFormat === 'string' && x.legendFormat !== '__auto' ? x.legendFormat : '';
      return src ? [x.expr, legend, x.hide ? 1 : 0, src, null] : legend || x.hide ? [x.expr, legend, x.hide ? 1 : 0] : [x.expr];
    });
    const fc = (p.fieldConfig && p.fieldConfig.defaults) || {};
    const unit = GRAFANA_UNITS[fc.unit || p.format || (Array.isArray(p.yaxes) && p.yaxes[0] && p.yaxes[0].format) || ''];
    if (unit && type !== 'logs') out.unit = unit;
    if (type === 'graph') {
      const custom = fc.custom || {};
      if ((custom.stacking && custom.stacking.mode === 'normal') || p.stack === true) out.mode = 'stacked';
      else if (num(custom.fillOpacity) > 0) out.mode = 'area';
    }
    if (type === 'stat') {
      const calcs = (p.options && p.options.reduceOptions && p.options.reduceOptions.calcs) || [];
      out.reduce = GRAFANA_CALCS[calcs[0]] || GRAFANA_CALCS[p.valueName] || 'last';
      const steps = ((fc.thresholds && fc.thresholds.steps) || []).map(s => num(s && s.value)).filter(v => v != null);
      if (steps.length === 1) out.crit = steps[0];
      else if (steps.length > 1) [out.warn, out.crit] = [steps[0], steps[steps.length - 1]];
      else if (typeof p.thresholds === 'string') {
        const [a, b] = p.thresholds.split(',').map(s => (s.trim() === '' ? NaN : Number(s)));
        if (Number.isFinite(a)) out.warn = a;
        if (Number.isFinite(b)) out.crit = b;
      }
    }
    panels.push(out);
  }
  const variables = [];
  for (const v of (g.templating && Array.isArray(g.templating.list) ? g.templating.list : [])) {
    // Picking a data source is done here when importing.
    if (!v || typeof v !== 'object' || v.type === 'datasource') continue;
    const q = typeof v.query === 'string' ? v.query : (v.query && typeof v.query.query === 'string' ? v.query.query : '');
    const m = v.type === 'query' ? /^\s*label_values\(\s*(?:(.+?)\s*,\s*)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\)\s*$/.exec(q) : null;
    if (!m || !DB_VAR.test(String(v.name || '')) || variables.length >= 20) {
      skipped.push('$' + (v.name || '?'));
      continue;
    }
    variables.push({ name: v.name, title: String(v.label || '').slice(0, 100), source: src, label: m[2], match: (m[1] || '').slice(0, 2000), multi: !!v.multi, all: !!v.includeAll });
  }
  const from = /^now-(\d{1,3})([mhd])$/.exec((g.time && g.time.from) || '');
  const every = /^(\d+)([smhd])$/.exec(typeof g.refresh === 'string' ? g.refresh : '');
  return {
    dash: {
      title: String(g.title || 'Grafana').slice(0, 120), description: String(g.description || '').slice(0, 2000),
      range: from ? from[1] + from[2] : '6h',
      refresh: every ? Math.min(86400, Number(every[1]) * { s: 1, m: 60, h: 3600, d: 86400 }[every[2]]) : 0,
      variables, panels,
    },
    skipped,
  };
}

// ---- from Explore

// addToDashboard puts Explore's queries on a dashboard as a panel.
async function addToDashboard() {
  const entries = ex.queries.filter(q => q.expr.trim() || isES(q)).map(queryEntry);
  if (!entries.length) return;
  let list;
  try {
    list = (await api('dashboards')).dashboards.filter(mayEditDash);
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return;
  }
  const pick = h('select', null, list.map(d => h('option', { value: d.id, selected: d.id === db.id }, d.title)), h('option', { value: '' }, t('dbNewOne')));
  const newTitle = h('input', { type: 'text', maxlength: '120', autocomplete: 'off' });
  const newField = dialogField(t('dbNewTitle'), newTitle);
  const show = () => { newField.hidden = pick.value !== ''; };
  pick.addEventListener('change', show);
  show();
  const named = ex.queries.find(q => q.legend && !/\{\{/.test(q.legend));
  const title = h('input', { type: 'text', maxlength: '120', autocomplete: 'off', value: named ? named.legend : '' });
  const logs = ex.queries.some(q => isES(q) && q.es && q.es.mode === 'logs');
  const type = h('select', null, ['graph', 'stat', 'table', 'logs'].map(x => h('option', { value: x, selected: x === (logs ? 'logs' : 'graph') }, t('dbType.' + x))));
  const width = h('select', null, [[6, t('dbHalf')], [12, t('dbFull')], [4, t('dbThird')]].map(([n, label]) => h('option', { value: String(n) }, label)));
  const note = formNote();
  const form = h('form', {
    class: 'dialog',
    onsubmit: async e => {
      e.preventDefault();
      const panel = { id: newPanelID(), title: title.value.trim(), type: type.value, w: Number(width.value), h: type.value === 'stat' ? 3 : 5, queries: entries };
      if (ex.unit !== 'auto' && panel.type !== 'logs') panel.unit = ex.unit;
      if (ex.mode !== 'lines' && panel.type === 'graph') panel.mode = ex.mode;
      let saved;
      try {
        if (!pick.value) {
          saved = await api('dashboards', { method: 'POST', body: { title: newTitle.value, range: EX_RANGES.includes(ex.range) ? ex.range : '6h', panels: [panel] } });
        } else {
          const d = await api('dashboards/' + enc(pick.value));
          if (d.panels.length >= 60) throw new Error(t('dbTooMany'));
          d.panels.push(panel);
          saved = await api('dashboards/' + enc(d.id), { method: 'PUT', body: dashBody(d) });
        }
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        return;
      }
      close();
      toast(t('dbAdded', saved.title));
      openDashboard(saved, false);
    },
  },
  h('h2', null, t('dbAddTitle')),
  dialogField(t('dbWhich'), pick), newField,
  dialogField(t('dbPanelTitle'), title),
  h('div', { class: 'field-row' }, dialogField(t('dbType'), type), dialogField(t('dbWidth'), width)),
  note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), h('button', { type: 'submit', class: 'btn primary' }, t('exApply'))));
  const close = modal(form);
  (list.length ? title : newTitle).focus();
}

// The banner over Explore while a dashboard's panel is edited there.
function drawExploreBanner() {
  if (!ex.bannerEl) return;
  const d = ex.dash;
  fill(ex.bannerEl, d ? h('div', { class: 'banner ex-dash' },
    h('span', null, t('exEditingPanel', d.pt || t('dbUntitled'), d.t)), h('span', { class: 'grow' }),
    button(t('exApplyPanel'), () => {
      db.pending = { id: d.id, panel: d.p, queries: ex.queries.filter(q => q.expr.trim() || isES(q)).map(queryEntry), unit: ex.unit, mode: ex.mode };
      backToDashboard(d.id);
    }, 'primary'),
    button(t('cancel'), () => backToDashboard(d.id))) : null);
}
function backToDashboard(id) {
  go({ view: 'dashboards', ns: state.ns, rest: [id], x: db.id === id && db.appliedX ? db.appliedX : '' });
}
// Changes to a dashboard not saved yet are not lost to a closing tab.
window.addEventListener('beforeunload', e => {
  if (db.dirty || db.unsaved.size) {
    e.preventDefault();
    e.returnValue = '';
  }
});

// podOwner is the workload whose pods a pod is one of, as the agent names
// it: a ReplicaSet's pods belong to its Deployment.
function podOwner(pod) {
  const m = pod.metadata || {};
  const o = (m.ownerReferences || []).find(x => x.controller);
  if (!o) return '';
  const hash = (m.labels || {})['pod-template-hash'];
  if (o.kind === 'ReplicaSet' && hash && o.name.endsWith('-' + hash)) return 'Deployment/' + o.name.slice(0, -hash.length - 1);
  return ['Deployment', 'StatefulSet', 'DaemonSet'].includes(o.kind) ? o.kind + '/' + o.name : '';
}
// isCounter tells whether a sample only grows, so its rate is what matters.
function isCounter(type, name) {
  return type === 'counter' || (['histogram', 'summary'].includes(type) && /_(sum|count|bucket)$/.test(name)) ||
    (type === 'untyped' && /_total$/.test(name));
}

// watchDialog changes a watch w, or watches a metric of the page that pod
// (whose workload is owner, if any) exposes in namespace ns.
function watchDialog({ watch: w, ns, owner, pod, family, port, path }) {
  const field = (label, input, help) => h('label', { class: 'field' }, h('span', null, label), input,
    help ? h('span', { class: 'muted small-text' }, help) : null);
  if (w) ns = w.namespace;
  const targets = w ? [w.target] : [owner, 'Pod/' + pod].filter(Boolean);
  const target = h('select', { disabled: !!w }, targets.map(x => h('option', { value: x },
    x.startsWith('Pod/') ? t('onlyThisPod', x.slice(4)) : t('allPodsOf', x))));
  const name = h('input', { type: 'text', value: w ? w.name : '', maxlength: '100', autocomplete: 'off', spellcheck: 'false' });
  const metric = h('input', { type: 'text', class: 'mono', value: w ? w.metric : '', autocomplete: 'off', spellcheck: 'false' });
  const labels = h('input', { type: 'text', class: 'mono', value: w ? labelsInput(w.labels) : '', placeholder: 'code=500', autocomplete: 'off', spellcheck: 'false' });
  const rate = h('input', { type: 'checkbox', checked: !!(w && w.rate) });
  const aggregate = h('select', null, ['sum', 'avg', 'max', 'min'].map(a => h('option', { value: a, selected: (w ? w.aggregate : 'sum') === a }, t('agg.' + a))));
  const above = h('input', { type: 'number', step: 'any', value: w && w.above != null ? String(w.above) : '' });
  const below = h('input', { type: 'number', step: 'any', value: w && w.below != null ? String(w.below) : '' });
  const portIn = h('input', { type: 'text', inputmode: 'numeric', value: w ? w.port : port });
  const pathIn = h('input', { type: 'text', class: 'mono', value: w ? w.path : path, spellcheck: 'false' });
  // A new watch is named after what it reads, labels included, so that the
  // same metric can be watched again with other labels; until the name is
  // typed in, it follows the metric and labels.
  let named = !!w;
  const autoName = () => {
    if (named) return;
    const text = metric.value.trim() + labelsText(parseLabelsInput(labels.value) || {});
    name.value = text.length > 100 ? text.slice(0, 97) + '…' : text;
  };
  name.addEventListener('input', () => { named = true; });
  metric.addEventListener('input', autoName);
  labels.addEventListener('input', autoName);
  // The family's series to choose from: all of each sample name, or one
  // set of labels. Choosing one fills in the fields below.
  let series = null;
  if (family) {
    // A histogram's count comes first: how many a second is what is
    // usually wanted; its buckets last.
    const rank = n => (/_count$/.test(n) ? 0 : /_sum$/.test(n) ? 1 : /_bucket$/.test(n) ? 3 : 2);
    const names = [...new Set(family.samples.map(s => s.name))].sort((a, b) => rank(a) - rank(b));
    const choices = names.map(n => ({ name: n, labels: {}, text: t('allSeries', n) }));
    for (const s of family.samples.slice(0, 50)) {
      if (Object.keys(s.labels || {}).length) choices.push({ name: s.name, labels: s.labels, text: s.name + labelsText(s.labels) });
    }
    const pick = c => {
      metric.value = c.name;
      labels.value = labelsInput(c.labels);
      rate.checked = isCounter(family.type, c.name);
      autoName();
    };
    series = h('select', { class: 'mono', onchange: () => pick(choices[Number(series.value)]) },
      choices.map((c, i) => h('option', { value: String(i) }, c.text)));
    pick(choices[0]);
  }
  const note = h('div', { class: 'form-status', role: 'status' });
  const say = (text, kind) => {
    note.className = kind ? 'form-status ' + kind : 'form-status';
    note.textContent = text;
  };
  const number = v => (v.trim() === '' ? null : Number(v));
  const buttons = [];
  const busy = on => buttons.forEach(b => { b.disabled = on; });
  const form = h('form', {
    class: 'dialog wide',
    onsubmit: async e => {
      e.preventDefault();
      const parsed = parseLabelsInput(labels.value);
      if (!parsed) {
        say(t('badLabels'), 'bad');
        return;
      }
      busy(true);
      try {
        await api(w ? watchPath(ns, w.id) : watchPath(ns), {
          method: w ? 'PUT' : 'POST',
          body: {
            name: name.value, target: target.value, port: portIn.value.trim(), path: pathIn.value.trim(), metric: metric.value.trim(),
            labels: parsed, rate: rate.checked, aggregate: aggregate.value, above: number(above.value), below: number(below.value),
          },
        });
        close();
        toast(t('watchSaved'));
        if (state.view === 'appmetrics') refresh();
      } catch (err) {
        if (err.status !== 401) say(err.message, 'bad');
        busy(false);
      }
    },
  },
  h('h2', null, w ? t('editWatch') : t('watchTitle')),
  series ? field(t('watchSeries'), series) : null,
  h('div', { class: 'field-row' }, field(t('watchMetric'), metric), field(t('watchLabels'), labels, t('watchLabelsHelp'))),
  h('label', { class: 'check-line' }, rate, t('watchRate')),
  h('div', { class: 'field-row' }, field(t('watchTarget'), target), field(t('watchAggregate'), aggregate)),
  h('div', { class: 'field-row' }, field(t('watchAbove'), above, t('watchLimitHelp')), field(t('watchBelow'), below)),
  h('div', { class: 'field-row' }, field(t('col.name'), name), h('div', { class: 'field-row' }, field(t('port'), portIn), field(t('path'), pathIn))),
  note,
  h('div', { class: 'dialog-actions' },
    h('span', { class: 'grow' }),
    buttons[0] = button(t('cancel'), () => close()),
    buttons[1] = h('button', { type: 'submit', class: 'btn primary' }, t('save'))));
  const close = modal(form);
  (series || metric).focus();
}

// ---------------------------------------------------------------- actions

function workloadPath(w, action) {
  return clusterPath() + '/namespaces/' + enc(w.namespace) + '/workloads/' + enc(w.kind.toLowerCase()) + '/' + enc(w.name) + '/' + action;
}

// workloadOfPod is the workload an owner ("Deployment/web") names, if it is
// one that can be restarted: whoever wants a pod restarted looks at the pod.
function workloadOfPod(owner, namespace) {
  const [kind, name] = (owner || '').split('/');
  return WORKLOAD_KINDS.has(kind) && name ? { kind, namespace, name } : null;
}
function restartOfPod(p) {
  const w = workloadOfPod(p.owner, p.namespace);
  return w ? actionButton(t('restart'), () => restartWorkload(w), { cls: 'danger', where: p.namespace }) : null;
}

async function restartWorkload(w) {
  const ok = await ask({ title: t('restartTitle'), message: t('restartConfirm', w.kind + ' ' + w.namespace + '/' + w.name), confirm: t('restart'), danger: true });
  if (ok) runAction(workloadPath(w, 'restart'));
}

async function scaleWorkload(w) {
  const v = await ask({ title: t('scaleTitle'), message: w.kind + ' ' + w.namespace + '/' + w.name, input: String(w.desired), confirm: t('scale') });
  if (v == null) return;
  const n = Number(v);
  if (v.trim() === '' || !Number.isInteger(n) || n < 0) {
    toast(t('badReplicas'), true);
    return;
  }
  runAction(workloadPath(w, 'scale'), { body: { replicas: n } });
}

async function deletePod(p) {
  const ok = await ask({ title: t('deleteTitle'), message: t('deleteConfirm', p.namespace + '/' + p.name), confirm: t('deletePod'), danger: true });
  if (ok) runAction(clusterPath() + '/namespaces/' + enc(p.namespace) + '/pods/' + enc(p.name), { method: 'DELETE' });
}

async function cordonNode(n, cordon) {
  const ok = await ask({ title: t('cordonTitle'), message: t(cordon ? 'cordonConfirm' : 'uncordonConfirm', n.name), confirm: cordon ? t('cordon') : t('uncordon'), danger: cordon });
  if (ok) runAction(clusterPath() + '/nodes/' + enc(n.name) + '/cordon', { body: { unschedulable: cordon } });
}

async function triggerCronJob(c) {
  const ok = await ask({ title: t('runNowTitle'), message: t('runNowConfirm', c.namespace + '/' + c.name), confirm: t('runNow') });
  if (ok) runAction(clusterPath() + '/namespaces/' + enc(c.namespace) + '/cronjobs/' + enc(c.name) + '/trigger');
}

async function suspendCronJob(c, suspend) {
  const ok = await ask({ title: suspend ? t('suspend') : t('resume'), message: t(suspend ? 'suspendConfirm' : 'resumeConfirm', c.namespace + '/' + c.name), confirm: suspend ? t('suspend') : t('resume') });
  if (ok) runAction(clusterPath() + '/namespaces/' + enc(c.namespace) + '/cronjobs/' + enc(c.name) + '/suspend', { body: { suspend } });
}

async function runAction(path, { method = 'POST', body } = {}) {
  try {
    const res = await api(path, { method, body });
    toast(res.message || t('done'));
    refresh();
    if (state.obj) reloadDetail();
    return true;
  } catch (e) {
    if (e.status !== 401) toast(e.message, true);
    return false;
  }
}

function toast(message, error) {
  const el = h('div', { class: error ? 'toast error' : 'toast' }, message);
  toasts.append(el);
  setTimeout(() => el.remove(), error ? 8000 : 4000);
}

// ask shows a small dialog; it resolves to the input's value (or true) when
// confirmed and to null when cancelled.
function ask({ title, message, input, confirm, danger }) {
  return new Promise(resolve => {
    const field = input == null ? null : h('input', { type: 'number', min: '0', step: '1', value: input, 'aria-label': t('replicas') });
    let answer = null;
    const done = v => { answer = v; close(); };
    const submit = h('button', { type: 'submit', class: danger ? 'btn primary danger-primary' : 'btn primary' }, confirm);
    const form = h('form', { class: 'dialog', onsubmit: e => { e.preventDefault(); done(field ? field.value : true); } },
      h('h2', null, title), h('p', null, message), field,
      h('div', { class: 'dialog-actions' }, button(t('cancel'), () => done(null)), submit));
    const close = modal(form, () => resolve(answer));
    (field || submit).focus();
  });
}

// ---------------------------------------------------------------- detail panel

// An object in the panel is named by "group/version/resource/namespace/name"
// ("core" for the core group, "-" for no namespace), which is also its URL
// parameter.
function objParam(ref) {
  return [ref.gvr, ref.ns || '-', ref.name].join('/');
}
function parseObj(s) {
  const p = (s || '').split('/');
  if (p.length < 5) return null;
  return { gvr: p.slice(0, 3).join('/'), ns: p[3] === '-' ? '' : p[3], name: p.slice(4).join('/') };
}

// detail is the state of the panel. All of it belongs to one object; opening
// another starts over.
let detail = null;
function resetDetail() {
  if (detail) clearInterval(detail.followTimer);
  detail = {
    key: '', ref: null, kind: '', obj: null, text: '', error: null, stale: '', goneAt: 0, seq: 0,
    cache: {}, source: null, drawn: '', drawnAt: 0, logs: null, console: null, editing: null, hours: 1,
  };
}

async function openDetail(ref, tab) {
  if (objParam(ref) !== state.obj && !(await leaveEditor())) return;
  if (ref.kind) discoveredKinds.set(ref.gvr, ref.kind);
  go({ q: state.q, problems: state.problems, rest: state.rest, obj: objParam(ref), tab: tab || '' });
}
async function closeDetail() {
  if (!(await leaveEditor())) return;
  go({ q: state.q, problems: state.problems, rest: state.rest });
}
// unsavedEdit tells whether YAML is being edited that was not saved.
function unsavedEdit() {
  const ed = detail && detail.editing;
  return !!ed && ed.text !== ed.original;
}
// leaveEditor asks before YAML edits that were not saved are thrown away.
async function leaveEditor() {
  if (!unsavedEdit()) return true;
  const ok = await ask({ title: t('discardTitle'), message: t('discardConfirm'), confirm: t('discard'), danger: true });
  if (ok) detail.editing = null;
  return !!ok;
}
function showTab(tab) {
  history.replaceState(null, '', currentHash({ tab }));
  state.tab = tab;
  renderDetail();
}

// Kinds of custom objects opened from the resource browser, by their gvr.
const discoveredKinds = new Map();

function kindOf(gvr) {
  return API_KIND[gvr] || discoveredKinds.get(gvr) || gvr.split('/')[2];
}

function tabsFor(kind) {
  const tabs = ['summary'];
  if (kind === 'Pod') tabs.push('logs');
  if (['Deployment', 'StatefulSet', 'DaemonSet', 'Job', 'Node'].includes(kind)) tabs.push('pods');
  if (kind === 'CronJob') tabs.push('jobs');
  tabs.push('yaml', 'events');
  if (['Deployment', 'StatefulSet', 'DaemonSet', 'CronJob', 'Node'].includes(kind)) tabs.push('changes');
  if (kind === 'Deployment') tabs.push('history');
  const c = currentCluster();
  if ((kind === 'Pod' || kind === 'Node') && c && c.metricsAvailable) tabs.push('metrics');
  if (['Pod', 'Deployment', 'StatefulSet', 'DaemonSet'].includes(kind) && metricsAllowed()) tabs.push('scrape');
  if (kind === 'Pod' && canIn('admin', detail.ref ? detail.ref.ns : '')) tabs.push('console');
  if (COMPARE_KINDS.includes(kind)) tabs.push('compare');
  return tabs;
}
function currentTab() {
  const tabs = tabsFor(detail.kind);
  return tabs.includes(state.tab) ? state.tab : 'summary';
}

function objectPath(ref, query, cluster) {
  const [group, version, resource] = ref.gvr.split('/');
  const q = new URLSearchParams(Object.assign(ref.ns ? { namespace: ref.ns } : {}, query)).toString();
  return clusterPath(cluster) + '/resources/' + [group, version, resource, ref.name].map(enc).join('/') + (q ? '?' + q : '');
}

// loadDetailObject fetches the object. A quiet reload redraws only when the
// object changed, and keeps showing it when the reload fails.
async function loadDetailObject(quiet) {
  const d = detail;
  const my = ++d.seq;
  try {
    const text = await api(objectPath(d.ref), { text: true });
    if (detail !== d || d.seq !== my) return;
    const wasStale = d.stale;
    d.stale = '';
    d.goneAt = 0;
    if (text === d.text && !d.error) {
      if (wasStale) renderDetailHead();
      return;
    }
    d.text = text;
    d.obj = JSON.parse(text);
    d.error = null;
    if (d.obj.kind && !API_KIND[d.ref.gvr]) d.kind = d.obj.kind;
  } catch (e) {
    if (detail !== d || d.seq !== my || e.name === 'AbortError') return;
    if (quiet && d.obj) {
      d.stale = e.message;
      // Kubernetes says so itself: a server that has just started answers 404
      // too, for a cluster whose agent is not back yet.
      d.goneAt = e.status === 404 && e.message.startsWith('kubernetes api 404 ') ? Date.now() : 0;
      renderDetailHead();
      return;
    }
    d.error = e;
  }
  // The logs and the console keep what they show; only the header changes.
  if (quiet && ['logs', 'console', 'scrape'].includes(currentTab())) renderDetailHead();
  else renderDetail();
}

function reloadDetail() {
  if (!detail.ref) return;
  detail.cache = {};
  loadDetailObject();
}

// detailTick runs with every refresh of the lists: the open object and the
// data of its tab are reloaded quietly. Nothing happens while text in the
// panel is selected or its YAML is being edited.
function detailTick() {
  const d = detail;
  if (!d.ref || !d.obj || d.editing || document.hidden || selectionInside(els.detail)) return;
  if (d.goneAt && Date.now() - d.goneAt < GONE_MS) return;
  loadDetailObject(true);
  const src = d.source;
  if (src) {
    const c = d.cache[src.name];
    if (c && !c.loading && Date.now() - c.at >= src.maxAge) fetchInto(src.name, src.load);
  }
  // Ages move on even when nothing else does.
  if (Date.now() - d.drawnAt > 60000 && !['logs', 'console', 'yaml', 'scrape'].includes(currentTab())) renderDetail();
}

// Tab data is kept per object. fetchInto keeps the last value while it
// reloads and redraws only when something changed.
function fetchInto(name, load) {
  const d = detail;
  const prev = d.cache[name];
  d.cache[name] = { value: prev && prev.value, loading: true, at: prev ? prev.at : 0 };
  load().then(value => {
    if (detail !== d) return;
    const old = prev && prev.value;
    const same = old !== undefined && (old === value ||
      ((!Array.isArray(value) || value.length <= 1000) && JSON.stringify(old) === JSON.stringify(value)));
    d.cache[name] = { value, at: Date.now() };
    if (!same) renderDetail();
  }, error => {
    if (detail !== d || error.name === 'AbortError') return;
    d.cache[name] = { value: prev && prev.value, error, at: Date.now() };
    renderDetail();
  });
}

// fromCache draws a tab from its data, loading it first when needed; maxAge
// is how old the data may get before detailTick reloads it.
function fromCache(name, load, draw, maxAge = 0) {
  detail.source = { name, load, maxAge };
  if (!detail.cache[name]) fetchInto(name, load);
  const c = detail.cache[name];
  if (c.value !== undefined) draw(c.value);
  else if (c.error) fill(els.detailBody, errorPanel(c.error));
  else fill(els.detailBody, h('div', { class: 'empty-note' }, t('loading')));
}

// The panel's width is dragged at its left edge and kept in this browser.
function startResize(e) {
  e.preventDefault();
  const move = ev => {
    const w = Math.max(420, Math.min(window.innerWidth - 60, window.innerWidth - ev.clientX));
    els.detail.style.width = w + 'px';
  };
  const up = () => {
    document.removeEventListener('mousemove', move);
    document.removeEventListener('mouseup', up);
    document.body.classList.remove('resizing');
    writeStore('localStorage', 'kartal.detailWidth', String(parseInt(els.detail.style.width, 10) || ''));
    drawHeld();
  };
  document.body.classList.add('resizing');
  document.addEventListener('mousemove', move);
  document.addEventListener('mouseup', up);
}

// Column widths are dragged at a header's right edge and kept in this
// browser, per table and column.
const COL_WIDTHS_KEY = 'kartal.colWidths';
const MIN_COL = 48;
let colWidths = null;

function columnWidths() {
  if (!colWidths) {
    try { colWidths = JSON.parse(readStore('localStorage', COL_WIDTHS_KEY) || '{}'); } catch { colWidths = {}; }
    if (!colWidths || typeof colWidths !== 'object' || Array.isArray(colWidths)) colWidths = {};
  }
  return colWidths;
}

function keepColumnWidth(table, col, px) {
  const all = columnWidths();
  const cols = Object.assign({}, all[table]);
  if (px) cols[col] = px;
  else delete cols[col];
  if (Object.keys(cols).length) all[table] = cols;
  else delete all[table];
  writeStore('localStorage', COL_WIDTHS_KEY, Object.keys(all).length ? JSON.stringify(all) : null);
}

// resizableTh is the header of a column that is made wider or narrower by
// dragging the header's right edge; a double click there gives the column
// back the width the table gives it.
function resizableTh(table, col, ...children) {
  const th = h('th', { class: 'resizable col-' + col }, ...children);
  const set = px => { th.style.width = th.style.minWidth = px ? px + 'px' : ''; };
  const w = (columnWidths()[table] || {})[col];
  if (Number.isFinite(w) && w >= MIN_COL) set(w);
  const grip = h('span', { class: 'col-resize', title: t('colResize') });
  grip.addEventListener('pointerdown', e => {
    if (e.button !== 0) return;
    e.preventDefault();
    e.stopPropagation();
    const start = e.clientX;
    const from = th.getBoundingClientRect().width;
    let done = false;
    const move = ev => set(Math.max(MIN_COL, Math.round(from + ev.clientX - start)));
    const up = () => {
      if (done) return;
      done = true;
      grip.removeEventListener('pointermove', move);
      grip.removeEventListener('pointerup', up);
      grip.removeEventListener('pointercancel', up);
      grip.removeEventListener('lostpointercapture', up);
      document.body.classList.remove('resizing');
      if (th.style.width) keepColumnWidth(table, col, parseInt(th.style.width, 10) || null);
      drawHeld();
    };
    try { grip.setPointerCapture(e.pointerId); } catch { /* followed while the pointer stays on the grip */ }
    document.body.classList.add('resizing');
    grip.addEventListener('pointermove', move);
    grip.addEventListener('pointerup', up);
    grip.addEventListener('pointercancel', up);
    grip.addEventListener('lostpointercapture', up);
  });
  // A header that sorts on a click does not sort when its edge is let go of.
  grip.addEventListener('click', e => e.stopPropagation());
  grip.addEventListener('dblclick', e => {
    e.stopPropagation();
    set(0);
    keepColumnWidth(table, col, null);
  });
  th.append(grip);
  return th;
}

function renderDetail() {
  if (!els.detail) return;
  const ref = parseObj(state.obj);
  if (!ref) {
    if (detail.key) resetDetail();
    els.detail.hidden = true;
    return;
  }
  // An object of the same name in another cluster is another object.
  const key = state.cluster + '\u0000' + state.obj;
  if (detail.key !== key) {
    resetDetail();
    detail.key = key;
    detail.ref = ref;
    detail.kind = kindOf(ref.gvr);
    loadDetailObject();
  }
  els.detail.hidden = false;
  const tabs = tabsFor(detail.kind);
  const tab = tabs.includes(state.tab) ? state.tab : 'summary';
  if (tab !== 'logs') stopFollow();
  // Drawing the same tab again keeps its scroll position.
  const scroll = detail.drawn === tab && els.detailBody ? els.detailBody.scrollTop : 0;
  detail.drawn = tab;
  detail.drawnAt = Date.now();
  detail.source = null;
  els.detailHead = h('div', { class: 'detail-head' });
  els.detailBody = h('div', { class: tab === 'logs' || tab === 'console' ? 'detail-body fill' : 'detail-body' });
  fill(els.detail, els.detailResize, els.detailHead,
    h('nav', { class: 'detail-tabs', role: 'tablist' }, tabs.map(id => h('button', {
      type: 'button', role: 'tab', class: id === tab ? 'dtab active' : 'dtab', 'aria-selected': String(id === tab),
      onclick: () => showTab(id),
    }, t('tab.' + id)))),
    els.detailBody);
  renderDetailHead();
  if (detail.error) fill(els.detailBody, errorPanel(detail.error));
  else if (!detail.obj) fill(els.detailBody, h('div', { class: 'empty-note' }, t('loading')));
  else DETAIL_TABS[tab]();
  els.detailBody.scrollTop = scroll;
}

const DETAIL_TABS = {
  summary: renderSummary, yaml: renderYAMLTab, events: renderEventsTab, pods: renderPodsTab, jobs: renderJobsTab,
  changes: renderChangesTab, history: renderHistoryTab, metrics: renderMetricsTab, logs: renderLogsTab, console: renderConsoleTab,
  scrape: renderScrapeTab, compare: renderCompareTab,
};

// podOf says of a live pod what the agent says of it in its snapshot (see
// setPodState in collector.go), so that its page and the list agree.
const QUIET = new Set(['', 'Completed', 'ContainerCreating', 'PodInitializing']);
function podOf(o) {
  const spec = o.spec || {}, st = o.status || {};
  const inits = spec.initContainers || [];
  const isSidecar = name => inits.some(c => c.name === name && c.restartPolicy === 'Always');
  const why = c => { const s = c.state || {}; return (s.waiting && s.waiting.reason) || (s.terminated && s.terminated.reason) || ''; };
  const own = st.containerStatuses || [], first = st.initContainerStatuses || [];
  const holds = (type, reason) => (st.conditions || []).some(c => c.type === type && (reason ? c.reason === reason : c.status === 'True'));
  const at = first.findIndex(c => !(c.state && c.state.terminated && !c.state.terminated.exitCode) && !(isSidecar(c.name) && c.started));
  const initialized = at < 0 || holds('Initialized');
  let reason = own.map(why).reduce((a, b) => (a === '' || (QUIET.has(a) && !QUIET.has(b)) ? b : a), '');
  if (reason === 'Completed' && own.some(c => c.state && c.state.running)) reason = '';
  if (at >= 0 && (!initialized || (QUIET.has(reason) && st.phase !== 'Failed'))) {
    reason = 'Init:' + (QUIET.has(why(first[at])) ? at + '/' + inits.length : why(first[at]));
  }
  if (st.phase === 'Succeeded') reason = '';
  const unplaced = (st.conditions || []).find(c => c.type === 'PodScheduled' && c.status === 'False' && c.reason === 'Unschedulable');
  if (unplaced) {
    const of = new Set([...(unplaced.message || '').matchAll(/Insufficient ([a-z0-9./-]*[a-z0-9])/g)].map(m => m[1]));
    reason = 'Unschedulable' + (of.size ? ': Insufficient ' + [...of].join(', ') : '');
  }
  return {
    phase: st.phase, reason: st.reason || (holds('PodScheduled', 'SchedulingGated') ? 'SchedulingGated' : reason),
    ready: own.filter(c => c.ready).length + first.filter(c => c.ready && isSidecar(c.name)).length,
    total: (spec.containers || []).length + inits.filter(c => c.restartPolicy === 'Always').length,
  };
}
function objectStatus(kind, o) {
  const st = o.status || {};
  if (o.metadata && o.metadata.deletionTimestamp) return pill('Terminating', 'warn');
  switch (kind) {
    case 'Pod': {
      const p = podOf(o);
      return pill(podState(p), podHealthy(p) ? 'ok' : 'bad');
    }
    case 'Deployment': case 'StatefulSet': {
      const want = o.spec && o.spec.replicas != null ? o.spec.replicas : 1;
      const ready = st.readyReplicas || 0;
      return pill(ready + '/' + want + ' ' + t('ready'), ready < want ? 'bad' : 'ok');
    }
    case 'DaemonSet':
      return pill((st.numberReady || 0) + '/' + (st.desiredNumberScheduled || 0) + ' ' + t('ready'),
        (st.numberReady || 0) < (st.desiredNumberScheduled || 0) ? 'bad' : 'ok');
    case 'Node': {
      const ready = (st.conditions || []).find(c => c.type === 'Ready');
      const ok = ready && ready.status === 'True';
      const cordoned = !!(o.spec && o.spec.unschedulable);
      return pill((ok ? 'Ready' : 'NotReady') + (cordoned ? ', SchedulingDisabled' : ''), ok ? (cordoned ? 'warn' : 'ok') : 'bad');
    }
    case 'Job': {
      const done = (st.conditions || []).find(c => (c.type === 'Complete' || c.type === 'Failed') && c.status === 'True');
      if (done) return pill(done.type, done.type === 'Complete' ? 'ok' : 'bad');
      if (o.spec && o.spec.suspend) return pill(t('f.suspend'), 'warn');
      return st.active ? pill('Running', 'ok') : null;
    }
    case 'PersistentVolumeClaim':
      return pill(st.phase || '—', st.phase === 'Bound' ? 'ok' : 'warn');
    case 'CronJob':
      return o.spec && o.spec.suspend ? pill(t('f.suspend'), 'warn') : null;
    default:
      return st.phase ? pill(st.phase, 'ok') : null;
  }
}

function renderDetailHead() {
  if (!els.detailHead) return;
  const { ref, kind, obj } = detail;
  const fkey = KIND_VIEW[kind] ? kind + '/' + (ref.ns || '') + '/' + ref.name : null;
  const actions = [];
  const owner = kind === 'Pod' && obj ? workloadOfPod(podOwner(obj), ref.ns) : null;
  if (detail.goneAt) {
    if (owner) actions.push(linkButton(t('itsPods'), routeHash({ view: 'pods', ns: ref.ns, q: owner.name })));
  } else if (obj && !(obj.metadata && obj.metadata.deletionTimestamp)) {
    const w = { kind, namespace: ref.ns, name: ref.name, desired: obj.spec && obj.spec.replicas != null ? obj.spec.replicas : 1 };
    if (owner) actions.push(actionButton(t('restart'), () => restartWorkload(owner), { cls: 'danger', where: ref.ns }));
    if (kind === 'Pod') actions.push(actionButton(t('deletePod'), () => deletePod({ namespace: ref.ns, name: ref.name }), { cls: 'danger', where: ref.ns }));
    if (kind === 'Deployment' || kind === 'StatefulSet') actions.push(actionButton(t('scale'), () => scaleWorkload(w), { where: ref.ns }));
    if (WORKLOAD_KINDS.has(kind)) actions.push(actionButton(t('restart'), () => restartWorkload(w), { cls: 'danger', where: ref.ns }));
    if (kind === 'CronJob') {
      const c = { namespace: ref.ns, name: ref.name, suspended: !!(obj.spec && obj.spec.suspend) };
      actions.push(actionButton(t('runNow'), () => triggerCronJob(c), { where: ref.ns }),
        actionButton(c.suspended ? t('resume') : t('suspend'), () => suspendCronJob(c, !c.suspended), { where: ref.ns }));
    }
    if (kind === 'Node') {
      const cordoned = !!(obj.spec && obj.spec.unschedulable);
      actions.push(actionButton(cordoned ? t('uncordon') : t('cordon'), () => cordonNode({ name: ref.name }, !cordoned), { where: '' }));
    }
  }
  fill(els.detailHead,
    h('div', { class: 'detail-title' },
      fkey ? starButton(favs.obj.includes(fkey), () => toggleFav('obj', fkey)) : null,
      h('span', { class: 'kind-badge' }, kind),
      h('span', { class: 'detail-name', title: ref.name }, ref.name),
      h('button', { type: 'button', class: 'icon-btn small', title: t('copy'), onclick: () => copyText(ref.name) }, '⧉'),
      ref.ns ? h('span', { class: 'chip small-chip', title: t('namespace') }, ref.ns) : null,
      detail.goneAt ? h('span', { title: t('goneHint') }, pill(t('gone'), 'bad')) : obj ? objectStatus(kind, obj) : null,
      detail.stale && !detail.goneAt ? h('span', { class: 'stale-note', title: detail.stale }, '⚠ ' + t('stale', detail.stale)) : null),
    h('div', { class: 'detail-actions' }, actions,
      h('button', { type: 'button', class: 'icon-btn', title: t('refresh'), onclick: reloadDetail }, '↻'),
      h('button', { type: 'button', class: 'icon-btn', title: t('close') + ' (Esc)', onclick: closeDetail }, '✕')));
}

// ---------------------------------------------------------------- detail: summary

function facts(pairs) {
  const rows = pairs.filter(([, v]) => v != null && v !== '' && !(Array.isArray(v) && !v.length));
  return rows.length ? h('dl', { class: 'facts' }, rows.map(([k, v]) => [h('dt', null, k), h('dd', null, v)])) : null;
}
function chips(map) {
  const entries = Object.entries(map || {});
  if (!entries.length) return h('span', { class: 'muted' }, t('none'));
  return h('div', { class: 'chips' }, entries.map(([k, v]) => h('span', { class: 'label-chip', title: k + '=' + v }, k, v ? h('span', { class: 'muted' }, '=' + v) : null)));
}
function kvList(map) {
  const entries = Object.entries(map || {});
  if (!entries.length) return null;
  return h('div', { class: 'kv' }, entries.map(([k, v]) => {
    const long = String(v).length > 160;
    const val = h('span', { class: 'mono kv-value' }, long ? String(v).slice(0, 160) + '…' : String(v));
    return h('div', { class: 'kv-row' }, h('span', { class: 'kv-key mono' }, k),
      val, long ? button(t('f.showAll'), e => { val.textContent = String(v); e.target.remove(); }, 'small') : null);
  }));
}
function section(title, body) {
  return body == null ? null : h('section', { class: 'dsection' }, h('h3', null, title), body);
}
// TROUBLE are the conditions that are bad news when they hold, such as
// ReplicaFailure or a node's MemoryPressure; the others, such as Ready, are
// when they do not. STATES are news either way, bad in neither.
const TROUBLE = /Pressure|Unavailable|Unhealthy|Fail|Error|Deadlock|Readonly|Corrupt|Frequent|DisruptionTarget|Degraded|Stalled|Problem|Remaining/;
const STATES = /^(ScalingLimited|Suspended)$/;
function conditionKind(c) {
  // Unknown, as of a node that is gone, is not fine for either.
  if (c.status !== 'True' && c.status !== 'False') return 'warn';
  const holds = c.status === 'True';
  if (STATES.test(c.type)) return holds ? 'warn' : 'ok';
  if (TROUBLE.test(c.type)) return holds ? 'bad' : 'ok';
  return holds ? 'ok' : 'warn';
}
function conditionsTable(conds) {
  if (!conds || !conds.length) return null;
  return h('table', { class: 'compact' },
    h('thead', null, h('tr', null, ['type', 'status', 'reason', 'message', 'lastSeen'].map(k => h('th', null, t('col.' + k))))),
    h('tbody', null, conds.map(c => h('tr', null,
      h('td', null, c.type),
      h('td', null, pill(c.status, conditionKind(c))),
      h('td', null, c.reason || ''),
      h('td', null, c.message || ''),
      h('td', null, age(c.lastTransitionTime || c.lastUpdateTime || c.lastProbeTime))))));
}
function resourcesText(res) {
  if (!res) return '—';
  const r = res.requests || {};
  const l = res.limits || {};
  const part = (label, m) => (m.cpu || m.memory ? label + ' ' + [m.cpu && 'cpu ' + m.cpu, m.memory && 'mem ' + m.memory].filter(Boolean).join(', ') : null);
  return [part(t('request'), r), part(t('limit'), l)].filter(Boolean).join(' · ') || '—';
}
function containerState(s) {
  if (!s) return '—';
  if (s.running) return pill(t('running') + ' · ' + ago(s.running.startedAt), 'ok');
  if (s.waiting) return pill(s.waiting.reason || t('waiting'), 'bad');
  if (s.terminated) return pill((s.terminated.reason || t('terminated')) + ' (' + s.terminated.exitCode + ')', s.terminated.exitCode ? 'bad' : 'ok');
  return '—';
}
function containersTable(containers, statuses) {
  if (!containers || !containers.length) return null;
  const byName = Object.fromEntries((statuses || []).map(s => [s.name, s]));
  const withStatus = statuses != null;
  return h('table', { class: 'compact' },
    h('thead', null, h('tr', null, ['name', 'image', 'ports', 'resources'].concat(withStatus ? ['state', 'ready', 'restarts', 'lastTermination'] : []).map(k => h('th', null, t('col.' + k))))),
    h('tbody', null, containers.map(c => {
      const s = byName[c.name] || {};
      const last = s.lastState && s.lastState.terminated;
      return h('tr', { class: withStatus && s.ready === false ? 'problem' : null },
        h('td', null, h('strong', null, c.name)),
        h('td', null, imageNames([c.image])),
        h('td', null, mono((c.ports || []).map(p => p.containerPort + '/' + (p.protocol || 'TCP') + (p.name ? ' (' + p.name + ')' : '')).join(', ') || '—')),
        h('td', null, h('span', { class: 'small-text' }, resourcesText(c.resources))),
        withStatus ? [
          h('td', null, containerState(s.state)),
          h('td', null, s.ready ? '✓' : '✗'),
          h('td', null, s.restartCount ? pill(s.restartCount, 'warn') : '0'),
          h('td', null, last ? h('span', { class: last.reason === 'OOMKilled' || last.exitCode ? 'status-bad' : null },
            (last.reason || '') + ' (' + last.exitCode + ') · ' + ago(last.finishedAt)) : '—'),
        ] : null);
    })));
}
// ownerLinks links an object to what controls it. A Deployment's pods belong
// to one of its ReplicaSets, named after it plus the pod template's hash:
// the link goes to the Deployment, which is what people look for.
function ownerLinks(md, ns) {
  const owners = md.ownerReferences || [];
  if (!owners.length) return null;
  const hash = md.labels && md.labels['pod-template-hash'];
  return owners.map(o => {
    let { kind, name } = o;
    if (kind === 'ReplicaSet' && hash && name.endsWith('-' + hash)) {
      kind = 'Deployment';
      name = name.slice(0, -hash.length - 1);
    }
    // A static pod, as the API server's, is its Node's.
    return openLink(kind, ns, name, (KIND_API[kind] ? kind : o.kind) + '/' + name, o.kind + '/' + o.name);
  });
}
function nodeLink(name) {
  return name ? openLink('Node', '', name, name) : '—';
}
// ingressBackendText writes an Ingress's backend: a Service's port, or the
// kind and name of a resource.
function ingressBackendText(b) {
  if (b && b.service) return b.service.name + ':' + ((b.service.port && (b.service.port.number || b.service.port.name)) || '');
  if (b && b.resource) return (b.resource.kind || '') + '/' + (b.resource.name || '');
  return '—';
}

function renderSummary() {
  const o = detail.obj;
  const kind = detail.kind;
  const md = o.metadata || {};
  const spec = o.spec || {};
  const st = o.status || {};
  const common = [
    [t('f.created'), age(md.creationTimestamp)],
    [t('f.owner'), ownerLinks(md, detail.ref.ns)],
  ];
  let specific = [];
  let extra = [];
  switch (kind) {
    case 'Pod':
      specific = [
        [t('f.node'), nodeLink(spec.nodeName)], [t('f.podIP'), mono(st.podIP || '—')], [t('f.qos'), st.qosClass],
        [t('f.serviceAccount'), spec.serviceAccountName], [t('f.restartPolicy'), spec.restartPolicy],
        [t('f.priority'), spec.priorityClassName], [t('f.started'), age(st.startTime)],
        [t('col.disk'), podDiskOf(detail.ref.ns, detail.ref.name)],
      ];
      extra = [
        section(t('f.containers'), containersTable(spec.containers, st.containerStatuses || [])),
        section(t('f.initContainers'), containersTable(spec.initContainers, st.initContainerStatuses || [])),
        section(t('f.conditions'), conditionsTable(st.conditions)),
      ];
      break;
    case 'Deployment': case 'StatefulSet': case 'DaemonSet': {
      const tpl = (spec.template && spec.template.spec) || {};
      specific = [
        [t('f.replicas'), kind === 'DaemonSet'
          ? (st.numberReady || 0) + '/' + (st.desiredNumberScheduled || 0) + ' ' + t('ready')
          : (st.readyReplicas || 0) + '/' + (spec.replicas != null ? spec.replicas : 1) + ' ' + t('ready') + ' · ' + (st.updatedReplicas || 0) + ' ' + t('col.updated').toLowerCase()],
        [t('f.strategy'), (spec.strategy && spec.strategy.type) || (spec.updateStrategy && spec.updateStrategy.type)],
        [t('f.revision'), md.annotations && md.annotations['deployment.kubernetes.io/revision']],
        [t('f.selector'), spec.selector && spec.selector.matchLabels ? chips(spec.selector.matchLabels) : null],
      ];
      extra = [section(t('f.containers'), containersTable(tpl.containers)), section(t('f.conditions'), conditionsTable(st.conditions))];
      break;
    }
    case 'Node': {
      const info = st.nodeInfo || {};
      const snap = snapshotNode(detail.ref.name);
      specific = [
        [t('f.addresses'), (st.addresses || []).map(a => a.type + ': ' + a.address).join(' · ')],
        [t('f.os'), info.osImage], [t('f.kernel'), info.kernelVersion], [t('f.runtime'), info.containerRuntimeVersion],
        [t('f.kubelet'), info.kubeletVersion], [t('f.unschedulable'), spec.unschedulable ? t('yes') : t('no')],
        [t('col.disk'), snap ? nodeDisk(snap) : null],
      ];
      // Requests, limits and usage are summed over the node's pods, and
      // shown against what the node can hand out.
      const share = (v, total, f) => (v == null ? '—' : f(v) + (total ? ' (' + pct(v, total) + '%)' : ''));
      const of = (field, key, f) => (snap && snap[field] ? share(snap[field][key], snap.allocatable[key], f) : '—');
      const row = (r, cells) => h('tr', null, h('td', null, r), h('td', null, (st.capacity || {})[r] || '—'),
        h('td', null, (st.allocatable || {})[r] || '—'), cells.map(c => h('td', null, c)));
      extra = [
        section(t('f.capacity'), h('table', { class: 'compact' },
          h('thead', null, h('tr', null, ['resource', 'capacity', 'allocatable', 'requests', 'limits', 'usage'].map(k => h('th', null, t('col.' + k))))),
          h('tbody', null,
            row('cpu', [of('requests', 'cpuMilli', cpu), of('limits', 'cpuMilli', cpu), of('usage', 'cpuMilli', cpu)]),
            row('memory', [of('requests', 'memoryBytes', bytes), of('limits', 'memoryBytes', bytes), of('usage', 'memoryBytes', bytes)]),
            row('ephemeral-storage', [of('requests', 'diskBytes', bytes), of('limits', 'diskBytes', bytes), '—']),
            row('pods', [snap ? share(snap.podCount, snap.allocatable.pods, String) : '—', '—', '—'])))),
        section(t('f.taints'), (spec.taints || []).length ? h('table', { class: 'compact' },
          h('thead', null, h('tr', null, ['key', 'value', 'effect'].map(k => h('th', null, t('col.' + k))))),
          h('tbody', null, spec.taints.map(x => h('tr', null, h('td', null, mono(x.key)), h('td', null, x.value || ''), h('td', null, x.effect))))) : null),
        section(t('f.conditions'), conditionsTable(st.conditions)),
      ];
      break;
    }
    case 'Service':
      specific = [
        [t('f.type'), spec.type], [t('f.clusterIP'), mono((spec.clusterIPs || [spec.clusterIP]).filter(Boolean).join(', '))],
        [t('f.externalIPs'), (spec.externalIPs || []).join(', ')], [t('f.sessionAffinity'), spec.sessionAffinity],
        [t('f.selector'), spec.selector ? chips(spec.selector) : null],
      ];
      extra = [section(t('f.ports'), (spec.ports || []).length ? h('table', { class: 'compact' },
        h('thead', null, h('tr', null, ['name', 'port', 'target', 'nodePort', 'protocol'].map(k => h('th', null, t('col.' + k))))),
        h('tbody', null, spec.ports.map(p => h('tr', null, h('td', null, p.name || '—'), h('td', null, p.port), h('td', null, String(p.targetPort != null ? p.targetPort : '—')),
          h('td', null, p.nodePort || '—'), h('td', null, p.protocol || 'TCP'))))) : null)];
      break;
    case 'Ingress':
      specific = [[t('f.class'), spec.ingressClassName], [t('f.tls'), (spec.tls || []).flatMap(x => x.hosts || []).join(', ')]];
      extra = [section(t('f.rules'), h('table', { class: 'compact' },
        h('thead', null, h('tr', null, ['host', 'path', 'backend'].map(k => h('th', null, t('col.' + k))))),
        h('tbody', null, (spec.rules || []).flatMap(r => ((r.http && r.http.paths) || [{}]).map(p => h('tr', null,
          h('td', null, hostLink(r.host, p.path, (spec.tls || []).length > 0)), h('td', null, mono((p.path || '/') + (p.pathType ? ' (' + p.pathType + ')' : ''))),
          h('td', null, ingressBackendText(p.backend))))),
        // What no rule takes goes to the default backend.
        spec.defaultBackend ? h('tr', null, h('td', { colspan: '2', title: t('nm.defaultBackendHelp') }, t('nm.defaultBackend')),
          h('td', null, ingressBackendText(spec.defaultBackend))) : null)))];
      break;
    case 'ConfigMap': {
      const keys = Object.entries(o.data || {}).map(([k, v]) => [k, new Blob([v]).size]).concat(Object.entries(o.binaryData || {}).map(([k, v]) => [k, Math.floor(v.length * 3 / 4)]));
      extra = [section(t('f.data'), keys.length ? h('table', { class: 'compact' },
        h('thead', null, h('tr', null, ['key', 'size'].map(k => h('th', null, t('col.' + k))))),
        h('tbody', null, keys.map(([k, n]) => h('tr', null, h('td', null, mono(k)), h('td', null, bytes(n)))))) : h('span', { class: 'muted' }, t('none')))];
      break;
    }
    case 'Secret':
      specific = [[t('f.type'), o.type], [t('f.keys'), Object.keys(o.data || {}).map(k => h('span', { class: 'label-chip' }, k, h('span', { class: 'muted' }, ' = ••• (' + t('hidden') + ')')))]];
      break;
    case 'PersistentVolumeClaim':
      specific = [
        [t('f.phase'), st.phase], [t('f.storage'), st.capacity && st.capacity.storage],
        [t('col.used'), claimUse(detail.ref.ns, detail.ref.name)],
        [t('f.requestedStorage'), spec.resources && spec.resources.requests && spec.resources.requests.storage],
        [t('col.storageClass'), spec.storageClassName], [t('f.accessModes'), (spec.accessModes || []).join(', ')],
        [t('f.volume'), mono(spec.volumeName || '—')], [t('f.volumeMode'), spec.volumeMode],
      ];
      extra = [section(t('f.conditions'), conditionsTable(st.conditions))];
      break;
    case 'Job':
      specific = [
        [t('f.completions'), (st.succeeded || 0) + '/' + (spec.completions != null ? spec.completions : 1)],
        [t('f.parallelism'), spec.parallelism], [t('f.backoffLimit'), spec.backoffLimit],
        [t('f.failed'), st.failed || 0], [t('f.active'), st.active || 0],
        [t('f.started'), age(st.startTime)], [t('f.completed'), st.completionTime ? age(st.completionTime) : null],
        [t('f.duration'), st.startTime ? duration(st.startTime, st.completionTime) : null],
      ];
      extra = [section(t('f.containers'), containersTable(spec.template && spec.template.spec && spec.template.spec.containers)), section(t('f.conditions'), conditionsTable(st.conditions))];
      break;
    case 'CronJob':
      specific = [
        [t('f.schedule'), mono(spec.schedule)], [t('f.timeZone'), spec.timeZone], [t('f.suspend'), spec.suspend ? t('yes') : t('no')],
        [t('f.concurrency'), spec.concurrencyPolicy], [t('f.lastSchedule'), age(st.lastScheduleTime)], [t('f.lastSuccess'), age(st.lastSuccessfulTime)],
      ];
      break;
    case 'Namespace':
      specific = [[t('f.status'), st.phase]];
      break;
    default:
      extra = [h('p', { class: 'muted' }, t('f.seeYaml'))];
  }
  fill(els.detailBody,
    facts(specific.concat(common)),
    section(t('f.labels'), chips(md.labels)),
    extra,
    driftSection(o),
    section(t('f.annotations'), kvList(md.annotations)));
}

// ---------------------------------------------------------------- detail: drift

const LAST_APPLIED = 'kubectl.kubernetes.io/last-applied-configuration';

// blank is a value the API server leaves out, so a missing one equals it.
function blank(v) {
  if (v == null || v === false || v === 0 || v === '') return true;
  if (Array.isArray(v)) return !v.length;
  return typeof v === 'object' && !Object.keys(v).length;
}

// itemKey is the field that names the items of two lists, if one does in
// both: containers and env by name, mounts by path, ports by number.
function itemKey(a, b) {
  return ['name', 'mountPath', 'containerPort', 'port', 'key'].find(k => [a, b].every(list => {
    const seen = new Set();
    return list.every(x => {
      if (!x || typeof x !== 'object' || x[k] == null || seen.has(x[k])) return false;
      seen.add(x[k]);
      return true;
    });
  }));
}

// sameScalar compares two values, quantities by their amount: kubectl may
// say 0.5 where the API server keeps 500m.
function sameScalar(path, a, b) {
  if (String(a) === String(b)) return true;
  if (!/\.(requests|limits|capacity|hard)\.|\.storage$/.test(path)) return false;
  const x = quantity(a, true);
  return x != null && x === quantity(b, true);
}

// driftOf lists [path, applied, now] for the fields the last kubectl apply
// set and that differ now. Only those fields are compared: the rest belongs
// to the API server and the controllers. An env var added since is listed
// too, as the next apply removes it.
function driftOf(applied, live, path = '', out = []) {
  if (applied === null || (blank(applied) && blank(live))) return out;
  if (Array.isArray(applied)) {
    const key = Array.isArray(live) && itemKey(applied, live);
    if (key) {
      const now = new Map(live.map(x => [x[key], x]));
      for (const a of applied) driftOf(a, now.get(a[key]), path + '[' + a[key] + ']', out);
      if (/\.env$/.test(path)) {
        for (const l of live) if (!applied.some(a => a[key] === l[key])) out.push([path + '[' + l[key] + ']', undefined, l]);
      }
    } else if (Array.isArray(live) && live.length === applied.length) {
      applied.forEach((a, i) => driftOf(a, live[i], path + '[' + i + ']', out));
    } else {
      out.push([path, applied, live]);
    }
  } else if (typeof applied === 'object') {
    if (live && typeof live === 'object' && !Array.isArray(live)) {
      for (const [k, v] of Object.entries(applied)) driftOf(v, live[k], path ? path + '.' + k : k, out);
    } else {
      out.push([path, applied, live]);
    }
  } else if (!sameScalar(path, applied, live)) {
    out.push([path, applied, live]);
  }
  return out;
}

// driftSection shows what changed in an object since it was last applied
// with kubectl (kubectl edit, scale, another tool): the next apply sets it
// back.
function driftSection(o) {
  const text = o.metadata && o.metadata.annotations && o.metadata.annotations[LAST_APPLIED];
  if (!text) return null;
  let applied;
  try {
    applied = JSON.parse(text);
  } catch {
    return null;
  }
  const found = driftOf(applied, o);
  if (!found.length) return section(t('drift'), h('div', { class: 'ok-note flush' }, '✓ ' + t('driftNone')));
  const show = v => {
    if (v === undefined) return h('span', { class: 'muted' }, '—');
    const s = typeof v === 'object' ? JSON.stringify(v) : String(v);
    return h('span', { class: 'mono', title: s.length > 200 ? s : null }, s.length > 200 ? s.slice(0, 200) + '…' : s);
  };
  return section(t('drift') + ' (' + found.length + ')', [
    h('p', { class: 'muted' }, t('driftHint')),
    h('table', { class: 'compact' },
      h('thead', null, h('tr', null, ['field', 'applied', 'now'].map(k => h('th', null, t('col.' + k))))),
      h('tbody', null, found.slice(0, 50).map(([path, a, l]) => h('tr', { class: 'problem' },
        h('td', null, mono(path)), h('td', null, show(a)), h('td', null, show(l)))))),
  ]);
}

// ---------------------------------------------------------------- detail: YAML

function yamlView(text) {
  const pre = h('pre', { class: 'yaml' });
  const frag = document.createDocumentFragment();
  for (const line of text.split('\n')) {
    const m = line.match(/^(\s*(?:- )?)([^\s"'#][^:]*?|"[^"]*"):(\s|$)(.*)$/);
    const row = document.createElement('div');
    if (m) {
      row.append(m[1]);
      const k = document.createElement('span');
      k.className = 'y-key';
      k.textContent = m[2] + ':';
      row.append(k, m[3] + m[4]);
    } else {
      row.textContent = line || ' ';
    }
    frag.append(row);
  }
  pre.append(frag);
  return pre;
}

// editableYAML is what the editor starts from: the object without its
// status, which the API server ignores on an update anyway.
function editableYAML(obj) {
  const copy = JSON.parse(JSON.stringify(obj));
  delete copy.status;
  return toYAML(copy);
}

function renderYAMLTab() {
  if (detail.editing) {
    renderYAMLEditor();
    return;
  }
  const o = detail.obj;
  const text = toYAML(o);
  const kind = detail.kind;
  const file = (kind || 'object').toLowerCase() + '-' + detail.ref.name + '.yaml';
  fill(els.detailBody,
    h('div', { class: 'detail-toolbar' },
      button(t('copy'), () => copyText(text)),
      button(t('download'), () => download(text, file)),
      kind === 'Secret' ? h('span', { class: 'muted' }, t('secretNoEdit')) : actionButton(t('edit'), () => {
        const text = editableYAML(o);
        detail.editing = { text, original: text, previewed: false, preview: null, busy: false, error: null };
        renderDetail();
      }, { role: 'admin', cap: 'edit', where: detail.ref.ns })),
    yamlView(text));
}

// renderYAMLEditor edits the object as YAML. Saving needs a preview of the
// same text first: the API server's dry run shows what would really be
// stored, defaults and all, as a diff.
function renderYAMLEditor() {
  const ed = detail.editing;
  const out = h('div');
  const save = h('button', { type: 'button', class: 'btn primary', onclick: () => send(false) }, t('save'));
  const gate = () => {
    save.disabled = !ed.previewed || ed.busy;
    save.title = ed.previewed ? '' : t('previewFirst');
  };
  const area = h('textarea', {
    class: 'yaml-edit', spellcheck: 'false', autocomplete: 'off', value: ed.text, 'aria-label': 'YAML',
    oninput: e => {
      ed.text = e.target.value;
      ed.previewed = false;
      ed.error = null;
      out.replaceChildren();
      gate();
    },
    onkeydown: e => {
      // Tab indents instead of leaving the editor.
      if (e.key === 'Tab' && !e.shiftKey && !e.ctrlKey && !e.altKey && !e.metaKey) {
        e.preventDefault();
        e.target.setRangeText('  ', e.target.selectionStart, e.target.selectionEnd, 'end');
        e.target.dispatchEvent(new Event('input'));
      }
    },
  });
  const send = async dryRun => {
    const d = detail;
    // What is sent: the text may change while the API server answers.
    const sent = ed.text;
    ed.busy = true;
    ed.error = null;
    gate();
    try {
      const res = await api(objectPath(d.ref, dryRun ? { dryRun: 'true' } : {}), { method: 'PUT', raw: sent, text: true });
      const next = JSON.parse(res);
      if (dryRun) {
        // A preview is of the text it was asked for; one typed since needs
        // its own before it is saved.
        ed.previewed = ed.text === sent;
        ed.preview = ed.previewed ? diffLines(editableYAML(d.obj), editableYAML(next)) : null;
      } else {
        toast(t('saved'));
        d.editing = null;
        d.obj = next;
        d.text = res;
        refresh();
      }
    } catch (e) {
      if (e.status !== 401) ed.error = e.message;
    }
    ed.busy = false;
    if (detail === d) renderDetail();
  };
  fill(out,
    ed.error ? h('div', { class: 'banner error-banner' }, ed.error) : null,
    ed.previewed ? diffView(ed.preview) : null);
  gate();
  fill(els.detailBody,
    h('p', { class: 'muted' }, t('editHint')),
    h('div', { class: 'detail-toolbar' },
      button(t('preview'), () => send(true)), save,
      button(t('cancel'), async () => {
        if (await leaveEditor()) {
          detail.editing = null;
          renderDetail();
        }
      })),
    area, out);
}

// diffView shows a diff with long unchanged stretches folded away.
function diffView(lines) {
  if (lines == null) return h('div', { class: 'banner' }, t('diffTooBig'));
  if (!lines.some(l => l.t !== ' ')) return h('div', { class: 'ok-note' }, t('noChanges'));
  const CONTEXT = 3;
  const keep = lines.map(() => false);
  lines.forEach((l, i) => {
    if (l.t === ' ') return;
    for (let j = Math.max(0, i - CONTEXT); j <= Math.min(lines.length - 1, i + CONTEXT); j++) keep[j] = true;
  });
  const out = h('div', { class: 'diff' });
  let skipped = 0;
  const flush = () => {
    if (skipped) out.append(h('div', { class: 'diff-fold' }, '⋯ ' + t('unchanged', skipped)));
    skipped = 0;
  };
  lines.forEach((l, i) => {
    if (!keep[i]) {
      skipped++;
      return;
    }
    flush();
    out.append(h('div', { class: l.t === '+' ? 'diff-add' : l.t === '-' ? 'diff-del' : 'diff-same' }, (l.t === ' ' ? '  ' : l.t + ' ') + l.s));
  });
  flush();
  return out;
}

// ---------------------------------------------------------------- detail: events, pods, jobs, history

function renderEventsTab() {
  const { ref, kind } = detail;
  fromCache('events', () => api(clusterPath() + '/object-events?' + new URLSearchParams({ kind, namespace: ref.ns, name: ref.name })), events => {
    fill(els.detailBody, events.length ? h('table', { class: 'compact' },
      h('thead', null, h('tr', null, ['lastSeen', 'type', 'reason', 'message', 'count', 'firstSeen', 'source'].map(k => h('th', null, t('col.' + k))))),
      h('tbody', null, events.map(e => h('tr', { class: e.type === 'Warning' ? 'problem' : null },
        h('td', null, age(e.lastSeen)), h('td', null, pill(e.type, e.type === 'Warning' ? 'warn' : 'ok')),
        h('td', null, e.reason), h('td', null, e.message), h('td', null, e.count),
        h('td', null, age(e.firstSeen)), h('td', null, h('span', { class: 'muted' }, e.source || '')))))) : emptyState(t('noItems')));
  });
}

function renderPodsTab() {
  const { ref, kind } = detail;
  const path = clusterPath() + '/pods' + (ref.ns ? '?namespace=' + enc(ref.ns) : '');
  fromCache('pods', () => api(path), pods => {
    const mine = pods.filter(p => (kind === 'Node' ? p.node === ref.name : p.owner === kind + '/' + ref.name));
    fill(els.detailBody, renderTable('pods', mine, { filtered: false }));
  });
}

function renderJobsTab() {
  const { ref } = detail;
  fromCache('jobs', () => api(clusterPath() + '/jobs?namespace=' + enc(ref.ns)), jobs => {
    fill(els.detailBody, renderTable('jobs', jobs.filter(j => j.owner === 'CronJob/' + ref.name), { filtered: false }));
  });
}

function renderChangesTab() {
  const { ref, kind } = detail;
  const q = new URLSearchParams({ cluster: state.cluster, kind, name: ref.name });
  if (ref.ns) q.set('namespace', ref.ns);
  fromCache('changes', () => api('changes?' + q), items => {
    fill(els.detailBody, items.length ? changesTable(items, { object: false }) : emptyState(t('noChanges2')));
  }, 30000);
}

// The history asks the agent each time; it is reloaded on demand only.
// ---- comparing a workload with the ones named the same elsewhere

// The kinds the versions list has, and so whose namesakes it finds.
const COMPARE_KINDS = ['Deployment', 'StatefulSet', 'DaemonSet'];
const COMPARE_MAX = 8;

// probeText is what a probe checks, every how many seconds, after how many
// failures, and after how long a wait at the start.
function probeText(p) {
  if (!p) return '';
  let what = '?';
  if (p.httpGet) what = 'HTTP GET :' + p.httpGet.port + (p.httpGet.path || '/');
  else if (p.tcpSocket) what = 'TCP :' + p.tcpSocket.port;
  else if (p.grpc) what = 'gRPC :' + p.grpc.port;
  else if (p.exec) what = 'exec ' + (p.exec.command || []).join(' ');
  return [what, (p.periodSeconds || 10) + 's', '×' + (p.failureThreshold || 3), p.initialDelaySeconds ? '+' + p.initialDelaySeconds + 's' : ''].filter(Boolean).join(' ');
}

// envText is an environment variable's value, or where it comes from.
function envText(e) {
  if (e.value !== undefined) return e.value === '' ? '""' : e.value;
  const f = e.valueFrom || {};
  if (f.secretKeyRef) return '↪ Secret ' + f.secretKeyRef.name + '/' + f.secretKeyRef.key;
  if (f.configMapKeyRef) return '↪ ConfigMap ' + f.configMapKeyRef.name + '/' + f.configMapKeyRef.key;
  if (f.fieldRef) return '↪ ' + f.fieldRef.fieldPath;
  if (f.resourceFieldRef) return '↪ ' + f.resourceFieldRef.resource;
  return '""';
}

function volumeText(v) {
  if (v.configMap) return 'ConfigMap ' + v.configMap.name;
  if (v.secret) return 'Secret ' + v.secret.secretName;
  if (v.persistentVolumeClaim) return 'PVC ' + v.persistentVolumeClaim.claimName;
  if (v.hostPath) return 'hostPath ' + v.hostPath.path;
  if (v.nfs) return 'NFS ' + v.nfs.server + ':' + v.nfs.path;
  if (v.emptyDir) return 'emptyDir' + (v.emptyDir.medium ? ' ' + v.emptyDir.medium : '');
  return Object.keys(v).filter(k => k !== 'name').join(', ');
}

// workloadSettings is what tells two copies of a workload apart, as setting
// and value, in the order the workload has them: its replicas, where its
// pods may run, and each container's image, command, resources, probes,
// ports, environment and mounts, then its volumes.
function workloadSettings(o) {
  const out = new Map();
  const put = (key, value) => {
    if (value !== undefined && value !== null && value !== '') out.set(key, String(value));
  };
  const spec = o.spec || {};
  const pod = (spec.template || {}).spec || {};
  if (o.kind !== 'DaemonSet') put('replicas', spec.replicas == null ? 1 : spec.replicas);
  put('strategy', (spec.strategy || spec.updateStrategy || {}).type);
  put('serviceAccount', pod.serviceAccountName);
  const sel = pod.nodeSelector || {};
  put('nodeSelector', Object.keys(sel).sort().map(k => k + '=' + sel[k]).join(', '));
  const required = ((pod.affinity || {}).nodeAffinity || {}).requiredDuringSchedulingIgnoredDuringExecution || {};
  put('nodeAffinity', (required.nodeSelectorTerms || []).flatMap(term => (term.matchExpressions || [])
    .map(m => m.key + ' ' + m.operator + ' ' + (m.values || []).join('|'))).join('; '));
  put('tolerations', (pod.tolerations || []).map(x => (x.key || '*') + (x.effect ? ':' + x.effect : '')).join(', '));
  put('topologySpread', (pod.topologySpreadConstraints || []).map(c => c.topologyKey + ' ≤' + c.maxSkew + (c.whenUnsatisfiable === 'ScheduleAnyway' ? ' ~' : '')).join(', '));
  const containers = (pod.initContainers || []).map(c => ['init ' + c.name, c]).concat((pod.containers || []).map(c => [c.name, c]));
  for (const [name, c] of containers) {
    const p = name + ' · ';
    put(p + 'image', c.image);
    put(p + 'command', (c.command || []).join(' '));
    put(p + 'args', (c.args || []).join(' '));
    const res = c.resources || {};
    for (const side of ['requests', 'limits']) for (const r of ['cpu', 'memory']) put(p + side + '.' + r, (res[side] || {})[r]);
    for (const probe of ['startupProbe', 'readinessProbe', 'livenessProbe']) put(p + probe, probeText(c[probe]));
    put(p + 'ports', (c.ports || []).map(x => x.containerPort + (x.protocol && x.protocol !== 'TCP' ? '/' + x.protocol : '')).join(', '));
    put(p + 'envFrom', (c.envFrom || []).map(x => (x.configMapRef ? 'ConfigMap ' + x.configMapRef.name : x.secretRef ? 'Secret ' + x.secretRef.name : '')).join(', '));
    for (const e of c.env || []) put(p + 'env ' + e.name, envText(e));
    put(p + 'volumeMounts', (c.volumeMounts || []).map(m => m.mountPath + (m.subPath ? ' (' + m.subPath + ')' : '') + ' ← ' + m.name).join(', '));
  }
  for (const v of pod.volumes || []) put('volume ' + v.name, volumeText(v));
  return out;
}

// compareRows lines up the settings of workloads: every setting any of
// them has, in the order they have them, with each one's value (undefined
// where it lacks it) and whether they differ. A workload that could not be
// read (null) takes no part.
function compareRows(settings) {
  const keys = [];
  const seen = new Set();
  for (const s of settings) {
    for (const k of s ? s.keys() : []) {
      if (seen.has(k)) continue;
      seen.add(k);
      keys.push(k);
    }
  }
  return keys.map(key => {
    const values = settings.map(s => (s ? s.get(key) : undefined));
    const read = values.filter((_, i) => settings[i]);
    return { key, values, differs: new Set(read.map(v => (v === undefined ? '\u0000' : v))).size > 1 };
  });
}

// markTokens shows a long value word by word, marking the words base lacks:
// what differs in a line of options, such as JAVA_OPTS, stands out.
function markTokens(value, base) {
  if (base === undefined || value === base || value.length < 40 || !/\s/.test(value)) return value;
  const have = new Set(base.split(/\s+/));
  return value.split(/(\s+)/).map(w => (/^\s*$/.test(w) || have.has(w) ? w : h('mark', { class: 'cmp-mark' }, w)));
}

// loadPeers reads the workloads named as this one, of its kind, in the other
// namespaces and clusters the user may see, the same cluster's first.
async function loadPeers(ref, kind) {
  const all = await api('releases');
  const peers = all.filter(r => r.kind === kind && r.name === ref.name && !(r.cluster === state.cluster && r.namespace === ref.ns));
  peers.sort((a, b) => (a.cluster !== state.cluster) - (b.cluster !== state.cluster) || a.cluster.localeCompare(b.cluster) || a.namespace.localeCompare(b.namespace));
  const read = await Promise.all(peers.slice(0, COMPARE_MAX).map(r =>
    api(objectPath({ gvr: ref.gvr, ns: r.namespace, name: r.name }, undefined, r.cluster), { text: true })
      .then(text => ({ cluster: r.cluster, namespace: r.namespace, obj: JSON.parse(text) }),
        e => ({ cluster: r.cluster, namespace: r.namespace, error: e.message }))));
  return { total: peers.length, peers: read };
}

function renderCompareTab() {
  const { ref, kind, obj } = detail;
  fromCache('compare', () => loadPeers(ref, kind), ({ total, peers }) => {
    const hint = h('p', { class: 'muted small-text' }, t('cmpHint', kind, ref.name));
    if (!peers.length) {
      fill(els.detailBody, hint, h('div', { class: 'empty-note' }, t('cmpNone', kind, ref.name)));
      return;
    }
    const oneCluster = peers.every(p => p.cluster === state.cluster);
    const label = (cluster, ns) => (oneCluster ? ns : cluster + ' · ' + ns);
    const cols = [{ label: label(state.cluster, ref.ns), settings: workloadSettings(obj), here: true }]
      .concat(peers.map(p => ({ label: label(p.cluster, p.namespace), settings: p.obj ? workloadSettings(p.obj) : null, error: p.error })));
    const rows = compareRows(cols.map(c => c.settings));
    const only = detail.cmpAll !== true;
    const shown = only ? rows.filter(r => r.differs) : rows;
    const toggle = h('label', { class: 'check-line small-text' }, h('input', {
      type: 'checkbox', checked: only, onchange: e => { detail.cmpAll = !e.target.checked; renderDetail(); },
    }), t('cmpOnlyDiff'));
    const cell = (v, base) => (v === undefined ? h('span', { class: 'muted' }, '—') : h('span', { class: 'mono' }, markTokens(v, base)));
    fill(els.detailBody, hint, h('div', { class: 'cmp-bar' }, toggle,
      total > peers.length ? h('span', { class: 'muted small-text' }, t('cmpFirst', peers.length, total)) : null),
    shown.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'compact cmp-table' },
      h('thead', null, h('tr', null, h('th', null, t('cmpSetting')), cols.map(c => h('th', null, c.label,
        c.here ? h('span', { class: 'muted' }, ' · ' + t('cmpThis')) : null,
        c.error ? h('div', { class: 'status-bad small-text' }, t('cmpUnread', c.error)) : null)))),
      h('tbody', null, shown.map(r => h('tr', { class: r.differs ? 'differs' : null },
        h('td', { class: 'mono cmp-key' }, r.key),
        r.values.map((v, i) => h('td', null, cols[i].settings ? cell(v, i ? r.values[0] : undefined) : null)))))))
      : h('div', { class: 'empty-note' }, t('cmpSame')));
  }, 300000);
}

function renderHistoryTab() {
  const { ref } = detail;
  const base = clusterPath() + '/namespaces/' + enc(ref.ns) + '/deployments/' + enc(ref.name);
  fromCache('history', () => api(base + '/history'), hist => {
    fill(els.detailBody, h('table', { class: 'compact' },
      h('thead', null, h('tr', null, ['revision', 'images', 'changeCause', 'replicas', 'age'].map(k => h('th', null, t('col.' + k))), h('th'))),
      h('tbody', null, hist.revisions.map(r => h('tr', { class: r.revision === hist.current ? 'current-row' : null },
        h('td', null, h('strong', null, '#' + r.revision), ' ', r.revision === hist.current ? h('span', { class: 'badge' }, t('current')) : null),
        h('td', null, imageNames(r.images)),
        h('td', null, r.changeCause || h('span', { class: 'muted' }, '—')),
        h('td', null, r.ready + '/' + r.replicas),
        h('td', null, age(r.createdAt)),
        h('td', { class: 'actions-cell' }, r.revision === hist.current ? null : actionButton(t('rollbackTo'), async () => {
          const ok = await ask({
            title: t('rollbackTitle'), message: t('rollbackConfirm', 'Deployment ' + ref.ns + '/' + ref.name, r.revision),
            confirm: t('rollbackTo'), danger: true,
          });
          if (ok) runAction(base + '/rollback', { body: { revision: r.revision } });
        }, { where: ref.ns })))))));
  }, Infinity);
}

// ---------------------------------------------------------------- detail: metrics

// snapshotNode is the node as the agent reports it, with requests, limits
// and usage summed over its pods.
// claimUse shows how full a claim is, as the agent last reported.
function claimUse(ns, name) {
  if (!detail.cache.claims) fetchInto('claims', () => api(clusterPath() + '/volumeclaims?namespace=' + enc(ns)));
  const list = detail.cache.claims.value;
  const v = list && list.find(x => x.name === name);
  return v ? volumeUse(v) : null;
}

// podDiskOf is a pod's ephemeral storage use as the agent last saw it.
function podDiskOf(ns, name) {
  if (!detail.cache.ownPods) fetchInto('ownPods', () => api(clusterPath() + '/pods?namespace=' + enc(ns)));
  const list = detail.cache.ownPods.value;
  const p = list && list.find(x => x.name === name);
  return p ? podDisk(p) : null;
}

function snapshotNode(name) {
  if (!detail.cache.nodes) fetchInto('nodes', () => api(clusterPath() + '/nodes'));
  const list = detail.cache.nodes.value;
  return list ? list.find(n => n.name === name) : null;
}

function renderMetricsTab() {
  const { ref, kind } = detail;
  const hours = detail.hours;
  const q = new URLSearchParams({ kind: kind === 'Node' ? 'node' : 'pod', namespace: ref.ns, name: ref.name, hours: String(hours) });
  const guides = { cpu: [], memory: [] };
  if (kind === 'Node') {
    const n = snapshotNode(ref.name);
    if (n) {
      guides.cpu.push({ label: upper(t('allocatable')), value: n.allocatable.cpuMilli }, { label: upper(t('requested')), value: n.requests && n.requests.cpuMilli });
      guides.memory.push({ label: upper(t('allocatable')), value: n.allocatable.memoryBytes }, { label: upper(t('requested')), value: n.requests && n.requests.memoryBytes });
    }
  } else {
    const res = podResourcesOf(detail.obj);
    guides.cpu.push({ label: upper(t('request')), value: res.reqCPU }, { label: upper(t('limit')), value: res.limCPU });
    guides.memory.push({ label: upper(t('request')), value: res.reqMem }, { label: upper(t('limit')), value: res.limMem });
  }
  // A point is added once a minute, so the charts reload once a minute.
  fromCache('metrics' + hours, () => api(clusterPath() + '/metrics?' + q), m => {
    fill(els.detailBody,
      h('div', { class: 'detail-toolbar' }, [1, 6].map(n => h('button', {
        type: 'button', class: n === hours ? 'chip active' : 'chip', onclick: () => { detail.hours = n; renderDetail(); },
      }, n === 1 ? t('last1h') : t('last6h')))),
      h('div', { class: 'charts' },
        lineChart({ title: t('cpu'), points: m.points, value: p => p.cpu, format: cpuUnit, guides: guides.cpu, empty: t('noHistory') }),
        lineChart({ title: t('memory'), points: m.points, value: p => p.memory, format: bytes, guides: guides.memory, empty: t('noHistory') })));
  }, METRICS_MS);
}

// podResourcesOf sums the requests and limits of a pod's containers. A limit
// is only a limit when every container has one.
function podResourcesOf(pod) {
  const out = { reqCPU: 0, limCPU: 0, reqMem: 0, limMem: 0 };
  for (const c of (pod.spec && pod.spec.containers) || []) {
    const r = (c.resources && c.resources.requests) || {};
    const l = (c.resources && c.resources.limits) || {};
    out.reqCPU += quantity(r.cpu, true) || 0;
    out.reqMem += quantity(r.memory) || 0;
    out.limCPU = out.limCPU == null || l.cpu == null ? null : out.limCPU + (quantity(l.cpu, true) || 0);
    out.limMem = out.limMem == null || l.memory == null ? null : out.limMem + (quantity(l.memory) || 0);
  }
  return out;
}

// ---------------------------------------------------------------- detail: app metrics

// metricPorts are the ports a pod may expose metrics on: the one its
// prometheus.io/port annotation names first, then ports named like
// metrics, then the others.
function metricPorts(pod) {
  const ann = (pod.metadata && pod.metadata.annotations) || {};
  const ports = ((pod.spec && pod.spec.containers) || []).flatMap(c => (c.ports || []).map(p => ({ port: String(p.containerPort), name: p.name || c.name })));
  const out = [];
  const add = p => {
    if (/^\d+$/.test(p.port) && !out.some(x => x.port === p.port)) out.push(p);
  };
  if (ann['prometheus.io/port']) add({ port: String(ann['prometheus.io/port']), name: 'prometheus.io/port' });
  ports.filter(p => /metric|prom/i.test(p.name)).forEach(add);
  ports.forEach(add);
  return out;
}

// renderScrapeTab reads the metrics a pod exposes, through its agent; for a
// workload, those of one of its running pods, which can be switched. With
// a port known (an annotation or a declared port) the page is read at once;
// otherwise the port is typed in first. The page is read again only on
// request: its numbers change all the time, and redrawing would take away
// the filter as it is typed into.
function renderScrapeTab() {
  const { ref, obj, kind } = detail;
  if (canIn('operator', ref.ns)) storeKnown(() => { if (detail && detail.drawn === 'scrape') renderDetail(); });
  if (!agentAllows('scrape')) {
    fill(els.detailBody, h('div', { class: 'empty-note' }, t('capMissing.scrape')));
    return;
  }
  // A workload is read through one of its running pods, whose own object
  // says which ports it has; the workload's template if that cannot be read.
  let source = obj;
  let pods = null;
  // Opened from a found source: read where it answered.
  const pend = pendingScrape && pendingScrape.ns === ref.ns && pendingScrape.name === ref.name ? pendingScrape : null;
  if (kind !== 'Pod') {
    const waiting = c => {
      fill(els.detailBody, c.error ? errorPanel(c.error) : h('div', { class: 'empty-note' }, t('loading')));
    };
    if (!detail.cache.ownPods) fetchInto('ownPods', () => api(clusterPath() + '/pods?namespace=' + enc(ref.ns)));
    const c = detail.cache.ownPods;
    if (c.value === undefined) return waiting(c);
    pods = c.value.filter(p => p.owner === kind + '/' + ref.name && p.phase === 'Running').map(p => p.name).sort();
    if (!pods.length) {
      fill(els.detailBody, h('div', { class: 'empty-note' }, t('noRunningPod')));
      return;
    }
    // The pod read before may have been replaced since.
    if (detail.scrape && !pods.includes(detail.scrape.pod)) detail.scrape.pod = pods[0];
    const first = detail.scrape ? detail.scrape.pod : pend && pods.includes(pend.pod) ? pend.pod : pods[0];
    const key = 'podObject ' + first;
    if (!detail.cache[key]) fetchInto(key, () => api(objectPath({ gvr: KIND_API.Pod, ns: ref.ns, name: first })));
    const p = detail.cache[key];
    if (p.value === undefined && !p.error) return waiting(p);
    source = p.value || (obj.spec && obj.spec.template) || {};
  }
  const ann = (source.metadata && source.metadata.annotations) || {};
  const ports = metricPorts(source);
  if (!detail.scrape) {
    detail.scrape = pend
      ? { port: pend.port, path: pend.path, q: '', shown: 30, asked: true, pod: pods && !pods.includes(pend.pod) ? pods[0] : pend.pod }
      : {
        port: ports.length ? ports[0].port : '', path: ann['prometheus.io/path'] || '/metrics', q: '', shown: 30,
        asked: ports.length > 0, pod: pods ? pods[0] : ref.name,
      };
    pendingScrape = null;
  }
  const s = detail.scrape;
  const podPick = pods ? h('select', {
    'aria-label': t('pods'),
    onchange: e => {
      s.pod = e.target.value;
      renderDetail();
    },
  }, pods.map(p => h('option', { value: p, selected: p === s.pod }, p))) : null;
  const portIn = h('input', { type: 'text', inputmode: 'numeric', class: 'port-input', value: s.port, list: 'scrape-ports', placeholder: t('port'), 'aria-label': t('port') });
  const pathIn = h('input', { type: 'text', class: 'mono path-input', value: s.path, placeholder: '/metrics', 'aria-label': t('path') });
  const read = () => {
    s.port = portIn.value.trim();
    s.path = pathIn.value.trim() || '/metrics';
    s.asked = true;
    delete detail.cache['scrape ' + s.pod + ' ' + s.port + ' ' + s.path];
    renderDetail();
  };
  const onEnter = e => {
    if (e.key === 'Enter') read();
  };
  portIn.addEventListener('keydown', onEnter);
  pathIn.addEventListener('keydown', onEnter);
  const list = h('div');
  const key = 'scrape ' + s.pod + ' ' + s.port + ' ' + s.path;
  // Only an address that answers is one to collect from.
  const seen = detail.cache[key];
  const answers = seen && seen.value !== undefined && !seen.error;
  const toolbar = h('div', { class: 'detail-toolbar' },
    podPick, portIn, h('datalist', { id: 'scrape-ports' }, ports.map(p => h('option', { value: p.port }, p.name))), pathIn,
    button(t('readMetrics'), read),
    s.asked && answers && state.storeOn && canIn('operator', ref.ns) ? button(t('collectAlways'), () => collectDialog({
      ns: ref.ns, owner: kind === 'Pod' ? podOwner(obj) : kind + '/' + ref.name, pod: s.pod, port: s.port, path: s.path,
    })) : null,
    s.asked ? h('input', {
      type: 'text', class: 'filter', value: s.q, placeholder: t('metricsFilter'), 'aria-label': t('metricsFilter'),
      oninput: e => {
        s.q = e.target.value;
        s.shown = 30;
        drawList();
      },
    }) : null);
  if (!s.asked) {
    fill(els.detailBody, toolbar, h('p', { class: 'muted' }, t('scrapeHint')));
    return;
  }
  if (!detail.cache[key]) {
    const q = new URLSearchParams({ port: s.port, path: s.path });
    fetchInto(key, () => api(clusterPath() + '/namespaces/' + enc(ref.ns) + '/pods/' + enc(s.pod) + '/scrape?' + q));
  }
  const c = detail.cache[key];
  const drawList = () => {
    if (c.error || c.value === undefined) {
      fill(list, c.error ? errorPanel(c.error) : h('div', { class: 'empty-note' }, t('loading')));
      return;
    }
    const page = c.value;
    const words = wordsOf(s.q);
    const fams = page.families.filter(f => matches(words, [f.name, f.help, f.type])).sort((a, b) => cmp(a.name, b.name));
    const owner = kind === 'Pod' ? podOwner(obj) : kind + '/' + ref.name;
    const onWatch = canIn('operator', ref.ns)
      ? f => () => watchDialog({ ns: ref.ns, owner, pod: s.pod, family: f, port: s.port, path: s.path })
      : null;
    fill(list,
      page.truncated ? h('div', { class: 'more-note' }, t('truncatedMetrics')) : null,
      fams.length ? null : h('div', { class: 'empty-note' }, page.families.length ? t('noMatch') : t('noMetricsHere')),
      fams.slice(0, s.shown).map(f => metricFamily(f, onWatch && onWatch(f), state.storeOn ? () => exploreFamily(f, ref.ns, owner, s.pod) : null)),
      fams.length > s.shown ? h('div', { class: 'more-note' }, button(t('moreMetrics', Math.min(100, fams.length - s.shown)), () => {
        s.shown += 100;
        drawList();
      })) : null);
  };
  fill(els.detailBody, toolbar, list);
  drawList();
}

// metricFamily shows one metric of a pod's page: its samples, a few of
// them when there are many, and a way to watch it.
function metricFamily(f, onWatch, onExplore) {
  const rows = f.samples.slice(0, 20);
  return h('div', { class: 'metric-family' },
    h('div', { class: 'metric-head' },
      h('div', { class: 'what' },
        h('span', { class: 'mono metric-name' }, f.name), ' ', h('span', { class: 'metric-type' }, f.type),
        f.samples.length > 1 ? h('span', { class: 'muted small-text' }, ' ' + t('nSeries', f.samples.length)) : null,
        f.help ? h('div', { class: 'muted small-text' }, f.help) : null),
      h('div', { class: 'actions' }, onExplore ? button(t('explore'), onExplore) : null, onWatch ? button(t('watch'), onWatch) : null)),
    rows.length ? h('table', { class: 'metric-samples' }, h('tbody', null, rows.map(s => h('tr', null,
      h('td', null, h('div', { class: 'chips' },
        s.name !== f.name ? h('span', { class: 'mono muted small-text' }, s.name.startsWith(f.name) ? s.name.slice(f.name.length) : s.name) : null,
        Object.keys(s.labels || {}).sort().map(k => h('span', { class: 'label-chip' }, k + '=' + s.labels[k])))),
      h('td', { class: 'num mono' }, sampleValue(s)))))) : null,
    f.samples.length > rows.length ? h('div', { class: 'muted small-text' }, t('moreSeries', f.samples.length - rows.length)) : null);
}

function sampleValue(s) {
  const v = s.value;
  if (typeof v !== 'number') return String(v);
  const text = Number.isInteger(v) ? String(v) : String(+v.toPrecision(7));
  return /_bytes(_total)?$/.test(s.name) && v >= 1024 ? text + ' (' + bytes(v) + ')' : text;
}

// ---------------------------------------------------------------- detail: logs

function containersOf(pod) {
  return ((pod.spec && pod.spec.containers) || []).map(c => c.name);
}
// logContainers are the containers with logs: init containers first, as
// they run first; a failing init container is a common reason a pod hangs.
function logContainers(pod) {
  const spec = pod.spec || {};
  return [...(spec.initContainers || []).map(c => ({ name: c.name, init: true })), ...(spec.containers || []).map(c => ({ name: c.name, init: false }))];
}
function statusOf(pod, container) {
  const st = pod.status || {};
  return [...(st.initContainerStatuses || []), ...(st.containerStatuses || [])].find(c => c.name === container);
}
function restartsOf(pod, container) {
  const s = statusOf(pod, container);
  return s ? s.restartCount || 0 : 0;
}
// firstTrouble picks the container to show first: one that keeps
// restarting or is not ready, else the first regular container.
function firstTrouble(pod) {
  const st = pod.status || {};
  const all = [...(st.initContainerStatuses || []), ...(st.containerStatuses || [])];
  const bad = all.find(c => c.state && c.state.waiting && c.state.waiting.reason && c.state.waiting.reason !== 'PodInitializing') ||
    (st.containerStatuses || []).find(c => !c.ready);
  return bad ? bad.name : containersOf(pod)[0] || '';
}

function renderLogsTab() {
  const pod = detail.obj;
  const all = logContainers(pod);
  if (!detail.logs) {
    detail.logs = {
      container: firstTrouble(pod), previous: false, tail: 500, follow: false, timestamps: true, wrap: true,
      search: '', only: false, text: null, error: null, busy: false, seq: 0, current: 0,
    };
    fetchLogs();
  }
  const L = detail.logs;
  const view = h('div', { class: 'logview' + (L.wrap ? ' wrap' : ''), tabindex: '0' });
  els.logView = view;
  els.logCount = h('span', { class: 'muted log-count' });
  const restarts = L.container === '*' ? 0 : restartsOf(pod, L.container);
  const opt = (label, value, on) => h('label', { class: 'check' },
    h('input', { type: 'checkbox', checked: value, onchange: e => on(e.target.checked) }), label);
  const pick = h('select', {
    'aria-label': t('container'),
    onchange: e => {
      L.container = e.target.value;
      L.previous = L.previous && L.container !== '*';
      L.text = null;
      fetchLogs();
      renderDetail();
    },
  },
  all.map(c => h('option', { value: c.name, selected: c.name === L.container }, c.name + (c.init ? ' (init)' : ''))),
  all.length > 1 ? h('option', { value: '*', selected: L.container === '*' }, t('allContainers')) : null);
  const search = h('input', {
    type: 'text', class: 'filter', value: L.search, placeholder: t('searchLogs'), 'aria-label': t('searchLogs'),
    oninput: e => {
      L.search = e.target.value;
      L.current = 0;
      drawLogs({ jump: true });
    },
    onkeydown: e => {
      if (e.key === 'Enter') {
        e.preventDefault();
        stepMatch(e.shiftKey ? -1 : 1);
      }
    },
  });
  const file = detail.ref.name + (L.container && L.container !== '*' ? '-' + L.container : '') + (L.previous ? '-previous' : '') + '.log';
  fill(els.detailBody,
    h('div', { class: 'detail-toolbar' },
      pick,
      L.container === '*' ? null : opt(t('previous'), L.previous, v => { L.previous = v; L.text = null; fetchLogs(); renderDetail(); }),
      h('select', { 'aria-label': t('lastN', '…'), onchange: e => { L.tail = Number(e.target.value); fetchLogs(); } },
        [100, 500, 2000, 5000].map(n => h('option', { value: String(n), selected: n === L.tail }, t('lastN', n)))),
      opt(t('follow'), L.follow, v => { L.follow = v; startFollow(); if (v) fetchLogs(); }),
      opt(t('timestamps'), L.timestamps, v => { L.timestamps = v; drawLogs(); }),
      opt(t('wrap'), L.wrap, v => { L.wrap = v; view.classList.toggle('wrap', v); }),
      h('span', { class: 'toolbar-end' },
        state.me && state.me.logs ? h('a', { class: 'btn', title: t('lg.storedHint'),
          href: routeHash({ view: 'logsearch', rest: [], x: encodeX({ text: '', range: '24h', from: '', to: '', levels: [],
            filters: { source: [state.cluster], namespace: [detail.ref.ns], pod: [detail.ref.name] } }) }) }, t('lg.stored')) : null,
        h('button', { type: 'button', class: 'icon-btn', title: t('refresh'), onclick: fetchLogs }, '↻'),
        button(t('copy'), () => copyText(L.text || '')),
        button(t('download'), () => download(L.text || '', file)))),
    h('div', { class: 'detail-toolbar' }, search,
      h('button', { type: 'button', class: 'icon-btn small', title: 'Shift+Enter', onclick: () => stepMatch(-1) }, '↑'),
      h('button', { type: 'button', class: 'icon-btn small', title: 'Enter', onclick: () => stepMatch(1) }, '↓'),
      els.logCount, opt(t('onlyMatches'), L.only, v => { L.only = v; drawLogs({ jump: true }); })),
    restarts && !L.previous ? h('div', { class: 'banner' }, '↺ ', t('restartedHint', restarts), ' ',
      button(t('showPrevious'), () => { L.previous = true; L.text = null; fetchLogs(); renderDetail(); }, 'small')) : null,
    view);
  drawLogs({ first: true });
  startFollow();
}

function logPath(container, previous, tail) {
  const q = new URLSearchParams({ tail: String(tail) });
  if (container) q.set('container', container);
  if (previous) q.set('previous', 'true');
  return clusterPath() + '/namespaces/' + enc(detail.ref.ns) + '/pods/' + enc(detail.ref.name) + '/logs?' + q;
}

// A line starts with the timestamp the agent asks Kubernetes for: in UTC,
// or with its node's own offset (+03:00).
const STAMP = /^(\d{4}-\d\d-\d\dT[0-9:.]+(?:Z|[+-]\d\d:\d\d)) /;
const LEVEL_ERROR = /\b(ERROR|ERR|FATAL|PANIC|CRIT|CRITICAL|panic|Exception|Traceback)\b|level=(error|fatal)|"level":"(error|fatal)"/;
const LEVEL_WARN = /\b(WARN|WARNING)\b|level=warn|"level":"warn/;

async function fetchLogs() {
  const L = detail.logs;
  if (!L) return;
  const d = detail;
  const my = ++L.seq;
  L.busy = true;
  try {
    let text;
    if (L.container === '*') {
      // Every container's lines, merged in time order and labelled.
      const names = logContainers(d.obj).map(c => c.name);
      const parts = await Promise.all(names.map(n => api(logPath(n, false, L.tail), { text: true }).then(s => ({ n, s }), error => ({ n, s: '', error }))));
      // One that has not started yet has none to show; none at all is trouble.
      if (parts.length && parts.every(p => p.error)) throw parts[0].error;
      const lines = [];
      for (const { n, s } of parts) {
        for (const line of s.split('\n')) {
          if (line) lines.push({ at: Date.parse((line.match(STAMP) || [])[1]) || 0, text: line.replace(STAMP, (m, ts) => ts + ' [' + n + '] ') });
        }
      }
      lines.sort((a, b) => a.at - b.at);
      text = lines.map(l => l.text).join('\n');
    } else {
      text = await api(logPath(L.container, L.previous, L.tail), { text: true });
    }
    if (detail !== d || L.seq !== my) return;
    const failed = L.error;
    L.error = null;
    if (text === L.text && !failed) return;
    L.text = text;
  } catch (e) {
    if (detail !== d || L.seq !== my) return;
    // What was read stays: the last lines of a pod that is gone are the ones
    // that tell why.
    L.error = e.message;
  } finally {
    if (L.seq === my) L.busy = false;
  }
  drawLogs();
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// drawLogs renders the lines, levels coloured and search matches marked. It
// stays at the bottom while the reader is there, and otherwise keeps still:
// only a new search (jump) moves to its first match.
function drawLogs({ first = false, jump = false } = {}) {
  const L = detail.logs;
  const view = els.logView;
  if (!L || !view || !view.isConnected) return;
  const atBottom = first || view.scrollHeight - view.scrollTop - view.clientHeight < 40;
  const top = view.scrollTop;
  view.replaceChildren();
  if (els.logCount) els.logCount.textContent = '';
  const trouble = L.error ? h('div', { class: 'log-error' }, t('failed') + ': ' + L.error + (L.text ? ' · ' + t('oldLines') : '')) : null;
  if (trouble && !L.text) {
    view.append(trouble);
    return;
  }
  if (L.text == null) {
    view.append(h('div', { class: 'log-note' }, t('loading')));
    return;
  }
  const lines = L.text.split('\n');
  if (lines.length && lines[lines.length - 1] === '') lines.pop();
  if (!lines.length) {
    view.append(h('div', { class: 'log-note' }, t('noLogs')));
    return;
  }
  const re = L.search ? new RegExp(escapeRegExp(L.search), 'gi') : null;
  const frag = document.createDocumentFragment();
  for (const raw of lines) {
    const line = L.timestamps ? raw : raw.replace(STAMP, '');
    re && (re.lastIndex = 0);
    const hit = re ? re.test(line) : false;
    if (L.only && re && !hit) continue;
    const row = document.createElement('div');
    row.className = LEVEL_ERROR.test(line) ? 'log-line lv-error' : LEVEL_WARN.test(line) ? 'log-line lv-warn' : 'log-line';
    if (hit) {
      let last = 0;
      re.lastIndex = 0;
      for (let m = re.exec(line); m; m = re.exec(line)) {
        row.append(line.slice(last, m.index));
        const mark = document.createElement('mark');
        mark.textContent = m[0];
        row.append(mark);
        last = m.index + m[0].length;
      }
      row.append(line.slice(last));
    } else {
      row.textContent = line || ' ';
    }
    frag.append(row);
  }
  if (trouble) frag.append(trouble);
  view.append(frag);
  if (re) {
    const n = view.querySelectorAll('mark').length;
    if (!n) els.logCount.textContent = t('noMatches');
    else markCurrent(jump || first);
    if (jump || first) return;
  }
  view.scrollTop = atBottom ? view.scrollHeight : top;
}

// markCurrent highlights the current match, scrolling to it when asked.
function markCurrent(scroll) {
  const marks = els.logView.querySelectorAll('mark');
  if (!marks.length) return;
  const L = detail.logs;
  L.current = ((L.current % marks.length) + marks.length) % marks.length;
  marks.forEach((m, i) => m.classList.toggle('current', i === L.current));
  if (scroll) marks[L.current].scrollIntoView({ block: 'center' });
  if (els.logCount) els.logCount.textContent = (L.current + 1) + ' / ' + marks.length;
}

function stepMatch(delta) {
  if (!detail.logs || !detail.logs.search) return;
  detail.logs.current += delta;
  markCurrent(true);
}

function startFollow() {
  clearInterval(detail.followTimer);
  if (detail.logs && detail.logs.follow) {
    const d = detail;
    d.followTimer = setInterval(() => {
      if (detail === d && !d.goneAt && !document.hidden && !d.logs.busy && currentTab() === 'logs') fetchLogs();
    }, FOLLOW_MS);
  }
}
function stopFollow() {
  clearInterval(detail.followTimer);
}

// ---------------------------------------------------------------- detail: console

// Commands run one at a time through the agent, without a terminal. A small
// wrapper keeps the working directory between them: the command runs in it,
// and the directory it ends in comes back after a \x1f marker.
function consoleScript(command) {
  return 'cd "$1" 2>/dev/null || cd /\n' + command + '\n__kg=$?\nprintf \'\\n\\037%s\' "$(pwd)"\nexit $__kg';
}

function renderConsoleTab() {
  const pod = detail.obj;
  const names = containersOf(pod);
  if (!detail.console) detail.console = { container: names[0] || '', cwd: '/', history: [], at: -1, lines: [], busy: false };
  const C = detail.console;
  const out = h('div', { class: 'console-out', tabindex: '0' });
  const input = h('input', { type: 'text', class: 'console-input', spellcheck: 'false', autocomplete: 'off', 'aria-label': t('run') });
  const prompt = h('span', { class: 'console-prompt' }, C.container + ':' + C.cwd + ' $');
  const draw = () => {
    out.replaceChildren(...C.lines.map(l => h('div', { class: 'cl-' + l.kind }, l.text)));
    out.scrollTop = out.scrollHeight;
    prompt.textContent = C.container + ':' + C.cwd + ' $';
  };
  C.draw = draw;
  const run = async () => {
    const command = input.value.trim();
    if (!command || C.busy) return;
    if (command === 'clear') {
      C.lines = [];
      input.value = '';
      draw();
      return;
    }
    C.history.push(command);
    C.at = C.history.length;
    C.lines.push({ kind: 'cmd', text: C.container + ':' + C.cwd + ' $ ' + command });
    input.value = '';
    C.busy = true;
    draw();
    try {
      const res = await api(clusterPath() + '/namespaces/' + enc(detail.ref.ns) + '/pods/' + enc(detail.ref.name) + '/exec', {
        method: 'POST', body: { container: C.container, command: ['sh', '-c', consoleScript(command), 'kartal', C.cwd] },
      });
      let stdout = res.stdout || '';
      const at = stdout.lastIndexOf('\n\x1f');
      if (at >= 0) {
        C.cwd = stdout.slice(at + 2).trim() || C.cwd;
        stdout = stdout.slice(0, at);
      }
      if (stdout) C.lines.push({ kind: 'out', text: stdout.replace(/\n$/, '') });
      if (res.stderr) C.lines.push({ kind: 'err', text: res.stderr.replace(/\n$/, '') });
      if (res.exitCode) C.lines.push({ kind: 'info', text: t('exitCode', res.exitCode) });
      if (res.truncated) C.lines.push({ kind: 'info', text: t('truncated') });
    } catch (e) {
      if (e.status !== 401) C.lines.push({ kind: 'err', text: /executable file not found|no such file or directory/.test(e.message) ? t('noShell') + ' (' + e.message + ')' : e.message });
    }
    C.busy = false;
    // The tab may have been left and opened again meanwhile.
    C.draw();
    input.focus();
  };
  input.addEventListener('keydown', e => {
    if (e.key === 'Enter') {
      e.preventDefault();
      run();
    } else if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      e.preventDefault();
      C.at = Math.max(0, Math.min(C.history.length, C.at + (e.key === 'ArrowUp' ? -1 : 1)));
      input.value = C.history[C.at] || '';
    } else if (e.key === 'l' && e.ctrlKey) {
      e.preventDefault();
      C.lines = [];
      draw();
    }
  });
  const allowed = agentAllows('exec');
  fill(els.detailBody,
    h('div', { class: 'detail-toolbar' },
      names.length > 1 ? h('select', { onchange: e => { C.container = e.target.value; C.cwd = '/'; draw(); } }, names.map(n => h('option', { value: n, selected: n === C.container }, n))) : null,
      button(t('clear'), () => { C.lines = []; draw(); })),
    h('p', { class: 'muted' }, allowed ? t('consoleHint') : t('capMissing.exec')),
    out,
    allowed ? h('div', { class: 'console-line' }, prompt, input) : null);
  draw();
  if (allowed) input.focus();
}

// ---------------------------------------------------------------- command palette

function paletteItems() {
  const out = [];
  const add = (kind, label, run) => out.push({ kind, label, run, search: fold(kind + ' ' + label) });
  for (const ns of favs.ns) {
    add('★ ' + t('pods'), ns, () => go({ view: 'pods', ns }));
    add('★ ' + t('events'), ns, () => go({ view: 'events', ns }));
  }
  for (const key of favs.obj) {
    const { kind, ns, name } = splitKey(key);
    const gvr = KIND_API[kind];
    add('★ ' + kind, (ns ? ns + '/' : '') + name, () => (gvr ? openDetail({ gvr, ns, name }) : go({ view: KIND_VIEW[kind] || 'resources', ns, q: name })));
  }
  for (const id of VIEWS) {
    if (viewAllowed(id)) add(t('view'), t(id), () => go({ view: id }));
  }
  for (const n of state.namespaces || []) {
    if (favs.ns.includes(n.name)) continue;
    add(t('pods'), n.name, () => go({ view: 'pods', ns: n.name }));
    add(t('events'), n.name, () => go({ view: 'events', ns: n.name }));
    add(t('namespace'), n.name, () => selectNamespace(n.name));
  }
  for (const c of state.clusters || []) add(t('cluster'), c.name, () => go({ cluster: c.name, view: state.view, ns: '' }));
  const items = state.data && state.data.items;
  if (TABLES[state.view] && items) {
    for (const it of items.slice(0, 3000)) {
      const name = it.name || it.secret;
      if (!name) continue;
      const label = (it.namespace ? it.namespace + '/' : '') + name;
      if (state.view === 'pods') {
        add(t('logs'), label, () => openDetail({ gvr: KIND_API.Pod, ns: it.namespace, name: it.name }, 'logs'));
        add(t('details'), label, () => openDetail({ gvr: KIND_API.Pod, ns: it.namespace, name: it.name }));
      } else {
        const kind = it.kind || { services: 'Service', ingresses: 'Ingress', configmaps: 'ConfigMap', secrets: 'Secret', certificates: 'Secret', volumeclaims: 'PersistentVolumeClaim', jobs: 'Job', cronjobs: 'CronJob', nodes: 'Node' }[state.view];
        const gvr = KIND_API[kind];
        add(t(state.view), label, () => (gvr ? openDetail({ gvr, ns: it.namespace || '', name }) : go({ q: name })));
      }
    }
  }
  add(t('action'), t('toggleTheme'), toggleTheme);
  add(t('action'), t('toggleDensity'), toggleDensity);
  add(t('action'), t('language'), toggleLang);
  return out;
}

function openPalette() {
  if (!els.shell || document.querySelector('.palette')) return;
  const items = paletteItems();
  let shown = [];
  let selected = 0;
  const input = h('input', { type: 'text', placeholder: t('paletteHint'), 'aria-label': t('search') });
  const list = h('ul', { role: 'listbox' });
  const run = it => { close(); it.run(); };
  const highlight = () => {
    Array.from(list.children).forEach((li, i) => li.classList.toggle('selected', i === selected));
    const li = list.children[selected];
    if (li) li.scrollIntoView({ block: 'nearest' });
  };
  const update = () => {
    const words = wordsOf(input.value);
    shown = items.filter(it => words.every(w => it.search.includes(w))).slice(0, 60);
    selected = 0;
    fill(list, shown.length ? shown.map((it, i) => h('li', {
      role: 'option', onclick: () => run(it),
      onmousemove: () => { if (selected !== i) { selected = i; highlight(); } },
    }, h('span', { class: 'kind' }, it.kind), h('span', { class: 'label' }, it.label))) : h('li', { class: 'muted' }, t('noMatch')));
    highlight();
  };
  input.addEventListener('input', update);
  input.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      selected = Math.max(0, Math.min(shown.length - 1, selected + (e.key === 'ArrowDown' ? 1 : -1)));
      highlight();
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (shown[selected]) run(shown[selected]);
    }
  });
  const close = modal(h('div', { class: 'palette', role: 'dialog', 'aria-label': t('search') }, input, list, h('div', { class: 'hint' }, t('paletteKeys'))));
  update();
  input.focus();
}

// ---------------------------------------------------------------- sign-in, theme, language

// loginMethods is what the server offers besides tokens: a user name and
// password (its own users' or a directory's), asked for on every sign-in
// page, as an admin may have added the first user meanwhile.
let loginMethods = null;

async function showLogin(message) {
  closeDialogs();
  // Several requests can fail at once; keep the form (and its message) that
  // is already up.
  if (!els.shell && !message && root.querySelector('.login')) return;
  stopRefresh();
  resetDetail();
  els.shell = null;
  els.top = els.side = els.head = els.banner = els.content = els.detail = els.filter = els.updated = null;
  els.nsPicker = els.nsMenuList = els.pinned = els.nav = els.spaceLabel = els.navSearch = els.sideFacets = els.chooser = null;
  state.nsMenuOpen = false;
  state.me = null;
  // The next one to sign in may see other clusters; what the lookups found
  // is public and stays.
  vers.page = null;
  vers.asked = 0;
  try {
    const res = await fetch('api/v1/login', { headers: { Accept: 'application/json' }, cache: 'no-cache' });
    loginMethods = res.ok ? await res.json() : { password: false };
  } catch {
    loginMethods = { password: false };
  }
  await tabsAnswered();
  // Signed in meanwhile, as another tab is.
  if (els.shell || els.chooser) return;
  renderLogin(message, loginMethods.password ? 'password' : 'token');
}

// renderLogin asks for a user name and password, or for a token.
function renderLogin(message, mode) {
  const withPassword = mode === 'password';
  const user = h('input', { type: 'text', required: true, autocomplete: 'username', spellcheck: 'false', 'aria-label': t('userName') });
  const secret = h('input', { type: 'password', required: true, autocomplete: 'current-password', 'aria-label': withPassword ? t('password') : t('token') });
  const remember = h('input', { type: 'checkbox' });
  const error = h('div', { class: 'error', role: 'alert' }, message || '');
  const submit = h('button', { type: 'submit', class: 'btn primary' }, t('signIn'));
  const form = h('form', {
    onsubmit: async e => {
      e.preventDefault();
      submit.disabled = true;
      error.textContent = '';
      try {
        if (withPassword) {
          const res = await fetch('api/v1/login', {
            method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify({ username: user.value, password: secret.value }),
          });
          const answer = await res.json().catch(() => ({}));
          if (!res.ok) throw new ApiError(res.status, answer.error || res.status + ' ' + res.statusText);
          setToken(answer.token, remember.checked);
        } else {
          setToken(secret.value.trim(), remember.checked);
          await api('clusters');
        }
        // Tabs whose session ended go on with this one.
        tellTabs({ signIn: getToken() });
        startApp();
      } catch (err) {
        // A rejected token already brought back a fresh sign-in form.
        if (withPassword || err.status !== 401) {
          error.textContent = err.message;
          submit.disabled = false;
          secret.value = '';
          secret.focus();
        }
      }
    },
  },
  h('h1', null, h('img', { src: '_ui/eagle.svg', alt: '' }), 'Kartal Gözü'),
  withPassword
    ? h('label', { class: 'field' }, t('userName'), user)
    // A password manager keeps the token under this name.
    : h('input', { type: 'text', name: 'username', autocomplete: 'username', value: 'Kartal Gözü', hidden: true, 'aria-hidden': 'true', tabindex: '-1' }),
  h('label', { class: 'field' }, withPassword ? t('password') : t('token'), secret),
  // The computer account's password only when a directory checks it.
  !withPassword ? h('div', { class: 'muted' }, t('tokenHelp'))
    : loginMethods && loginMethods.directory ? h('div', { class: 'muted' }, t('passwordHelp')) : null,
  h('label', null, remember, t('remember')),
  error, submit,
  loginMethods && loginMethods.password ? h('button', {
    type: 'button', class: 'link-button small-text', onclick: () => renderLogin('', withPassword ? 'token' : 'password'),
  }, withPassword ? t('useToken') : t('usePassword')) : null);
  fill(root, h('div', { class: 'login' }, form));
  (withPassword ? user : secret).focus();
}

async function logout() {
  if (!(await leaveEditor())) return;
  // A password sign-in has a session on the server; end it there too.
  const token = getToken();
  if (token.startsWith('kgs_')) {
    fetch('api/v1/logout', { method: 'POST', headers: { Authorization: 'Bearer ' + token } }).catch(() => {});
  }
  setToken('', false);
  wantsSignIn = false;
  tellTabs({ signedOut: token });
  showLogin('');
}

// The theme is the one picked, or else the system's, followed as it changes.
const lightSystem = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;
function themeChoice() {
  const v = readStore('localStorage', 'kartal.theme');
  return v === 'dark' || v === 'light' ? v : 'auto';
}
function applyTheme() {
  const c = themeChoice();
  document.documentElement.dataset.theme = c !== 'auto' ? c : systemTheme();
}
function theme() {
  return document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
}
function systemTheme() {
  return lightSystem && lightSystem.matches ? 'light' : 'dark';
}
// The button turns light into dark and dark into light, every press; the
// theme it comes back to that is the system's follows the system again.
function nextTheme() {
  const other = theme() === 'dark' ? 'light' : 'dark';
  return other === systemTheme() ? 'auto' : other;
}
// themeName says a choice in words: "dark", or "dark, as the system".
function themeName(choice) {
  return choice === 'auto' ? t('theme.' + systemTheme()) + ', ' + t('theme.auto') : t('theme.' + choice);
}
function toggleTheme() {
  const next = nextTheme();
  writeStore('localStorage', 'kartal.theme', next === 'auto' ? null : next);
  applyTheme();
  renderTop();
}
// The system's theme changed: followed if it is the choice, and the
// button's next step, which depends on it, said anew.
function followSystem() {
  applyTheme();
  renderTop();
}
if (lightSystem && lightSystem.addEventListener) lightSystem.addEventListener('change', followSystem);
else if (lightSystem && lightSystem.addListener) lightSystem.addListener(followSystem);
// Rows are comfortable, or compact for long lists; the page keeps the choice.
function density() {
  return readStore('localStorage', 'kartal.density') === 'compact' ? 'compact' : 'comfortable';
}
function applyDensity() {
  document.documentElement.dataset.density = density();
}
function toggleDensity() {
  writeStore('localStorage', 'kartal.density', density() === 'compact' ? null : 'compact');
  applyDensity();
  renderTop();
}
async function toggleLang() {
  // Switching redraws everything, the YAML being edited too.
  if (!(await leaveEditor())) return;
  lang = lang === 'tr' ? 'en' : 'tr';
  writeStore('localStorage', 'kartal.lang', lang);
  document.documentElement.lang = lang;
  if (els.shell) startApp();
}

// ---------------------------------------------------------------- start

function isTyping(el) {
  return el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable);
}

document.addEventListener('keydown', e => {
  if (!els.shell) return;
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    openPalette();
  } else if (e.key === 'Escape') {
    // Escape first leaves a field in the panel, then closes the panel.
    if (state.nsMenuOpen) closeNsMenu();
    else if (state.obj && isTyping(e.target) && els.detail.contains(e.target)) e.target.blur();
    else if (state.obj) closeDetail();
    else els.shell.classList.remove('side-open');
  } else if (e.key === '/' && !isTyping(e.target) && els.filter) {
    e.preventDefault();
    els.filter.focus();
  }
});
// A click anywhere outside the namespace picker closes its list.
document.addEventListener('mousedown', e => {
  if (state.nsMenuOpen && els.nsPicker && !els.nsPicker.contains(e.target)) closeNsMenu();
});
window.addEventListener('hashchange', async e => {
  if (!els.shell && !els.chooser) return;
  // A link, or the browser's Back, away from unsaved YAML edits asks first,
  // with the page as it was.
  const r = els.shell && unsavedEdit() ? parseRoute() : null;
  if (r && (r.home || r.obj !== state.obj || r.cluster !== state.cluster)) {
    const to = location.hash;
    history.replaceState(null, '', e.oldURL);
    if (dialogs.length || !(await leaveEditor())) return;
    if (location.hash !== to) location.hash = to;
    else onRoute();
    return;
  }
  onRoute();
});
// Leaving the page with unsaved YAML edits asks first.
window.addEventListener('beforeunload', e => {
  if (unsavedEdit()) e.preventDefault();
});
window.addEventListener('storage', e => {
  // The theme or the rows changed in another tab of the page (no key: all
  // that was kept was cleared).
  if (e.key == null || e.key === 'kartal.theme' || e.key === 'kartal.density') {
    applyTheme();
    applyDensity();
    renderTop();
  }
  if (els.shell && e.key === favKey()) {
    favs = readFavs();
    refreshSide(true);
    renderContent();
  }
});
document.addEventListener('visibilitychange', () => {
  if (els.shell && !document.hidden) refresh({ auto: true });
});
// Draw what a refresh brought in while text was selected, once it is not.
document.addEventListener('selectionchange', drawHeld);

applyTheme();
applyDensity();
document.documentElement.lang = lang;
if (!getToken()) askTabs();
startApp();
