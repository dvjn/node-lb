# Access logs and CrowdSec

The proxy logs every request it serves. It can also act as a CrowdSec
bouncer: it asks a CrowdSec local API (LAPI) which client addresses are
banned, and refuses their requests on the groups you choose. The bouncer is
the [caddy-crowdsec-bouncer](https://github.com/hslatman/caddy-crowdsec-bouncer)
Caddy module, built into the proxy. It is off unless you configure it.

## Access logs

Each proxy pod writes one JSON line per request to its standard output, in
Caddy's access log format. The proxy's own logs go to standard error.

    {"level":"info","ts":1797009241.75,"logger":"http.log.access.public:443","msg":"handled request","request":{"remote_ip":"198.51.100.7","client_ip":"198.51.100.7","proto":"HTTP/2.0","method":"GET","host":"app.example.com","uri":"/","headers":{"User-Agent":["curl/8.17.0"]}},"status":200,...}

- `logger` is `http.log.access.<group>:<port>`: the node-lb group and the
  listener port that served the request.
- `request.client_ip` is the client's address. The group Services use
  `externalTrafficPolicy: Local`, so it is the address the client connected
  from.
- `request.headers` and `resp_headers` hold only `User-Agent`, `Content-Type`,
  `Content-Length` and `Www-Authenticate`. No other header is logged, because
  any of them can hold a secret.
- In `request.uri`, everything from the first `?`, `%3F` or `#` is logged as
  `?REDACTED`, because any parameter can hold a secret. Secrets in the path,
  such as share links, are logged as they are. See [what the logs do not show
  CrowdSec](#what-the-logs-do-not-show-crowdsec).
- The same rules apply to the requests in the proxy's own logs, always.

Read them with:

    kubectl -n node-lb-system logs -l app.kubernetes.io/name=node-lb-proxy

### Choose what is logged

Two annotations change this on a GatewayClass, a Gateway or an HTTPRoute; the
one [closest to the app](configuration.md#traffic-settings) counts:

    apiVersion: gateway.networking.k8s.io/v1
    kind: HTTPRoute
    metadata:
      name: search
      annotations:
        node-lb.dvjn.dev/access-log-query: "true"
        node-lb.dvjn.dev/access-log-headers: User-Agent,Www-Authenticate,X-Request-Id

- `access-log-query: "true"` logs the address as sent, with every secret in it.
- `access-log-headers` lists the only request and response headers to log. An
  empty value logs none. `Cookie`, `Set-Cookie`, `Authorization` and
  `Proxy-Authorization` are logged as `REDACTED` even then.

CrowdSec needs `User-Agent`, and `Www-Authenticate` to see failed logins, so keep
both on groups it protects.

Requests with such a setting have `.custom1`, `.custom2` and so on after the
port in `logger`. Requests for a hostname no listener serves, and requests
CrowdSec refuses, are always logged with the built-in setting.

## Turn on the bouncer

1. Create a bouncer key on the LAPI and store it in a Secret next to the
   proxy:

       cscli bouncers add node-lb-proxy
       kubectl -n node-lb-system create secret generic node-lb-crowdsec \
         --from-literal=api-key=<the key>

   The CrowdSec container image can instead register a key you choose at
   startup, from an environment variable `BOUNCER_KEY_<name>` on the LAPI.

2. Give the proxy the key and the groups to protect. Add to the
   `node-lb-proxy` DaemonSet's `gateway` container:

       args:
         - -crowdsec-lapi-url=http://crowdsec-service.crowdsec:8080
         - -crowdsec-groups=public
       env:
         - name: CROWDSEC_API_KEY
           valueFrom:
             secretKeyRef:
               name: node-lb-crowdsec
               key: api-key

   With Flux or Kustomize, apply this as a patch on `deploy/node-lb.yaml`.

Flags:

- `-crowdsec-lapi-url`: the LAPI URL. Without it the bouncer is off and the
  other flags are refused.
- `-crowdsec-groups`: comma-separated node-lb groups to protect. Required.
  Every route of these groups is checked; other groups are served as
  before. A group with no Gateway yet is protected once one appears; until
  then each proxy pod logs a warning naming it, which also catches a
  misspelt group.
- `-crowdsec-appsec-url`: optional URL of a CrowdSec AppSec component. When
  set, the proxy also sends each request on a protected group to AppSec, and
  refuses it when AppSec blocks it. AppSec sees at most the first 1 MiB of a
  request body; the backend still gets the whole body.
- `-crowdsec-api-key-file`: read the key from this file instead of the
  `CROWDSEC_API_KEY` environment variable, for example from a mounted
  Secret.

The proxy reads the key once, at startup. After rotating it, restart the
proxy pods. One trailing newline (or CRLF) is dropped; the proxy exits at
startup when the key is missing, empty or has other leading or trailing
whitespace, or when the flags are inconsistent. It logs the LAPI and AppSec
URLs, the groups and where the key comes from; it never logs the key.

A wrong key does not stop the proxy: the LAPI refuses its pulls, the proxy
logs an error for each, and it refuses no request.

A refused request gets an empty `403` response, and is still access-logged.

## When CrowdSec is unreachable

The bouncer fails open: CrowdSec being down never stops the proxy from
serving.

- The proxy keeps a copy of the LAPI's decisions in memory and refreshes it
  every 60 seconds. A new ban takes up to a minute to apply.
- If the LAPI stops answering, the proxy keeps enforcing the decisions it
  last fetched, and keeps serving everyone else. Those bans do not lapse
  during the outage, even past their own duration: the proxy only drops a
  decision when the LAPI reports it deleted or expired. The proxy keeps
  pulling every 60 seconds and picks up changes on the first pull after the
  LAPI is back.
- When the proxy starts, or reloads its Caddy config (after any change to a
  Gateway, route, certificate or backend endpoint, such as a backend pod
  rollout), it forgets its decisions and fetches all of them again, the
  community blocklist included. Until that fetch succeeds, no request is
  refused. If the LAPI is down, the proxy retries with a growing, randomised
  delay of up to 2 minutes, so enforcement resumes up to 2 minutes after the
  LAPI is back.
- If the AppSec component cannot be reached or fails, requests are served.
  AppSec checks wait at most 2 seconds.

Each config load logs `"msg":"started"` and the bouncer's startup lines at
info level, and LAPI or AppSec failures at error level, under the logger
`crowdsec`.

## On the CrowdSec side

- Install the `crowdsecurity/caddy` collection on the CrowdSec agent. Its
  `crowdsecurity/caddy-logs` parser reads the access log lines.
- Have the agent read the proxy pods' logs with program `caddy`. With the
  CrowdSec Helm chart:

      agent:
        acquisition:
          - namespace: node-lb-system
            podName: node-lb-proxy-*
            program: caddy

  The agent reads both output streams. The proxy's own log lines are JSON
  without a `request` field, which the parser skips; Caddy error lines do
  carry `request` and are parsed as well.
- For AppSec, enable the agent's AppSec component (listening on port 7422 by
  default) and point `-crowdsec-appsec-url` at its Service. It uses the same
  bouncer key.
- Ban decisions apply to the address in `request.client_ip`. Allow-list your
  own networks in CrowdSec as usual.

### What the logs do not show CrowdSec

Scenarios that look for attacks in the query string find nothing in these
logs. With the collections `crowdsecurity/base-http-scenarios` and
`crowdsecurity/http-cve`:

- These no longer trigger at all: `http-sqli-probing`, `http-xss-probing`,
  `CVE-2019-18935`, `CVE-2022-37042`, `CVE-2022-41082`, `CVE-2022-44877`,
  `CVE-2022-46169`, `CVE-2024-38475`, `f5-big-ip-cve-2020-5902`,
  `fortinet-cve-2018-13379`, `netgear_rce`,
  `pulse-secure-sslvpn-cve-2019-11510`, `vmware-cve-2022-22954` and
  `vmware-vcenter-vmsa-2021-0027`.
- These still see the path, but not the query: `http-path-traversal-probing`,
  `http-cve-probing`, `http-technology-probing`, `CVE-2022-26134`,
  `CVE-2022-42889`, `spring4shell_cve-2022-22965`,
  `thinkphp-cve-2018-20062` and `apache_log4j2_cve-2021-44228`, which also
  misses the `Referer` header.
- Scenarios that count statuses, paths, user agents or failed logins work as
  before.

AppSec covers these attacks where its rules do. On every protected group it
inspects the live request, query and body included, and refuses a request that
matches a rule. CrowdSec's virtual patching rules cover many of the CVEs above;
SQL injection and cross-site scripting need rules of their own. While AppSec is
unreachable, requests are served unchecked.
