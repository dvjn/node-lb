# Gateway API

Node LB serves Gateway API HTTP and HTTPS routes through its `proxy` component.
The proxy runs as the `node-lb-proxy` DaemonSet. Every pod embeds Caddy and
serves traffic. Node LB exposes the pods on your group addresses through one
LoadBalancer Service per address group.

The Node LB controller is the control plane: it creates the group Services and
writes every Gateway API status. The proxy pods only read from the cluster.

## Install

Install the Gateway API standard CRDs, v1.6.3:

    kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.3/standard-install.yaml

`deploy/node-lb.yaml` includes the proxy. Deploy it, or, if Node LB already
runs, wait: the controller and the proxy pods check for the CRDs every 30
seconds and restart once to turn layer 7 on.

    kubectl apply -f deploy/node-lb.yaml
    kubectl -n node-lb-system rollout status daemonset/node-lb-proxy

Until the CRDs are installed, the controller runs layer 4 alone and the proxy
pods run, report ready and serve nothing.

With the CRDs, the controller creates the GatewayClass `node-lb`, whose
controller name is `node-lb.dvjn.dev/gateway`, if no GatewayClass of that name
exists. It never changes an existing GatewayClass. If Node LB runs with
`-loadbalancer-class`, the group Services get the same class.

To keep layer 7 off in a cluster that has the CRDs, run the controller with
`-gateway-api false`. The proxy pods then serve nothing.

The proxy pods run on the pod network, as a non-root user, with no added
capabilities. Schedule them on the nodes that hold group addresses: a node
advertises its addresses for the proxy only while a ready proxy pod runs on it.

## Create a Gateway

    apiVersion: gateway.networking.k8s.io/v1
    kind: Gateway
    metadata:
      name: public
      namespace: infra
    spec:
      gatewayClassName: node-lb
      infrastructure:
        labels:
          node-lb.dvjn.dev/group: default
      listeners:
        - name: http
          protocol: HTTP
          port: 80
        - name: https
          protocol: HTTPS
          port: 443
          hostname: app.example.com
          tls:
            certificateRefs:
              - name: app-example-com-tls

The `node-lb.dvjn.dev/group` label under `spec.infrastructure.labels` picks the
address group. Without it, the Gateway uses the `default` group.

### Gateways that share a group

Gateways in the same group share one address set. Their listeners are treated
as one set:

- Listeners on one port must use the same protocol.
- Listeners of different Gateways on one port must have hostnames that no
  request can match both: an empty hostname matches every request, and a
  wildcard covers all names under it. `a.example` and `b.example` can share a
  port; `*.example` and `a.example` cannot.
- When two listeners collide, the older Gateway keeps the listener (creation
  time, then namespace and name). The newer Gateway's listener reports
  `Conflicted=True` with reason `HostnameConflict` or `ProtocolConflict`, and
  is not served. An older listener holds its hostname even while it is not
  served, for example while it waits for its certificate, so a hostname does
  not move between Gateways during a certificate renewal.
- Inside one Gateway, the usual Gateway API rules apply: listeners may overlap,
  and the most specific hostname wins.
- A Gateway with no served listener reports `Programmed=False` and gets no
  addresses.
- A route is served only by the listeners of the Gateways it names, even when
  another Gateway in the group listens on the same port.

Gateways in different groups never share a Caddy server. A request for one
Gateway's hostname sent to another group's address is never served by that
Gateway's routes.

## HTTPS certificates

An HTTPS listener uses the first of its `certificateRefs` that names a Secret
of type `kubernetes.io/tls` in the Gateway's namespace. With cert-manager,
create a Certificate whose `secretName` the listener references:

    apiVersion: cert-manager.io/v1
    kind: Certificate
    metadata:
      name: app-example-com
      namespace: infra
    spec:
      secretName: app-example-com-tls
      dnsNames: [app.example.com]
      issuerRef:
        kind: ClusterIssuer
        name: letsencrypt

Renewed certificates are served as soon as the Secret changes. The proxy
never obtains certificates itself.

A listener whose certificate cannot be loaded is not served. Its status shows
`ResolvedRefs=False` and `Programmed=False`.

A client whose SNI matches none of an HTTPS server's certificates gets one of
that server's own certificates, and its verification fails. It never gets a
certificate of a Gateway in another group.

## Routes

    apiVersion: gateway.networking.k8s.io/v1
    kind: HTTPRoute
    metadata:
      name: app
      namespace: infra
    spec:
      parentRefs:
        - name: public
          sectionName: https
      hostnames: [app.example.com]
      rules:
        - matches:
            - path:
                type: PathPrefix
                value: /
          backendRefs:
            - name: app
              port: 80

Redirect HTTP to HTTPS with a route on the HTTP listener:

    apiVersion: gateway.networking.k8s.io/v1
    kind: HTTPRoute
    metadata:
      name: app-redirect
      namespace: infra
    spec:
      parentRefs:
        - name: public
          sectionName: http
      hostnames: [app.example.com]
      rules:
        - filters:
            - type: RequestRedirect
              requestRedirect:
                scheme: https
                statusCode: 301

Supported:

- `hostnames`, intersected with the listener hostname. Wildcards cover one or
  more labels.
- Path matches of type `Exact` and `PathPrefix`. Paths are case-sensitive.
- The `RequestRedirect` filter, with `path.type: ReplaceFullPath` only, scheme
  `http` or `https`, and status code 301, 302, 303, 307 or 308. The default
  is 302.
- `backendRefs` to Services in the route's namespace, with weights.

A route that uses anything else is refused with `Accepted=False` and reason
`UnsupportedValue`, rather than served more broadly than written. That covers
header, query and method matches, regular expression paths, other filters,
`ReplacePrefixMatch`, other redirect schemes or status codes, backendRef
filters, timeouts, retries and session persistence.

### Backends

The proxy sends each request to a ready endpoint from the Service's
EndpointSlices, not to the ClusterIP, so requests on one client connection are
spread across pods. Each backendRef gets weight/(sum of weights) of the
requests, whatever its pod count.
Default weights are 1, so two backendRefs with 3 and 1 pods get half the
requests each.

An endpoint that fails a connection is skipped for 10 seconds, and the request
is retried on another endpoint up to two times. HTTP error responses from the
application are passed to the client. A route's only endpoint is never skipped.

Backends that are missing, in another namespace or not a Service are left out,
and the route reports `ResolvedRefs=False`. A rule with no ready endpoint left
answers 500.

## Access logs and CrowdSec

The proxy pods log every request as JSON to standard output, and can refuse
clients that CrowdSec bans on chosen groups. See
[Access logs and CrowdSec](crowdsec.md).

## Status

- GatewayClass: `Accepted=True`. A `parametersRef` is refused with
  `InvalidParameters`.
- Gateway:
  - `Accepted=True`, with reason `ListenersNotValid` when some listeners are not
    served. `spec.addresses` and `spec.infrastructure.parametersRef` are refused.
    A Gateway that sets `spec.tls` is refused with `Accepted=False`, reason
    `ListenersNotValid`, and is not served.
  - A listener that sets `tls.options` is refused with `Accepted=False` and
    reason `UnsupportedValue`.
  - `Programmed=True` once Node LB has assigned addresses to the group's
    Service. Until then `Programmed=False` with reason `AddressNotAssigned`.
    A Gateway none of whose listeners is served reports `Programmed=False`
    with reason `Invalid`.
  - `status.addresses` lists the group Service's load-balancer addresses.
  - Each listener reports `attachedRoutes` and its `Accepted`, `Programmed`,
    `ResolvedRefs` and `Conflicted` conditions.
- HTTPRoute: one `status.parents` entry per parentRef that names a Gateway of
  this class, with `Accepted` and `ResolvedRefs`. Entries of other controllers
  are kept.

A route with `Accepted=True` on a parent is served by that Gateway. When an
object's [settings](configuration.md#traffic-settings) hold a value that cannot
be used, the message of its `Accepted` condition says which.

## external-dns

Run external-dns with `--source=gateway-httproute`. It publishes each accepted
route's hostnames on its Gateway's `status.addresses`.

## The group Service

For each group with at least one served Gateway, the controller creates a
Service named `proxy-<group>-<hash>` in `node-lb-system`:

    kubectl -n node-lb-system get services -l app.kubernetes.io/managed-by=node-lb-proxy

- It is a LoadBalancer Service with `externalTrafficPolicy: Local` and no
  NodePorts. Its selector matches the proxy pods.
- Its ports are the listener ports of the group's Gateways. Each target port is
  an internal port from 10000 to 19999 where Caddy listens for that group and
  port.
- It carries the `node-lb.dvjn.dev/group` label and lists its Gateways in the
  `node-lb.dvjn.dev/gateways` annotation. Other infrastructure labels and
  annotations of the Gateways are not copied.
- It is deleted when its group has no served Gateway left.
- Its `app.kubernetes.io/managed-by: node-lb-proxy` label names the component
  it serves. The label is kept from 0.2.0, so upgrades adopt the Services.

Do not edit it: the controller rewrites the fields it owns.

## Limits

- HTTPRoute only. TLSRoute, TCPRoute, UDPRoute and GRPCRoute are not
  supported.
- No ReferenceGrant: certificateRefs and backendRefs must be in the namespace of
  the Gateway or route. Other namespaces are refused with `RefNotPermitted`.
- The controller and the proxy can read every Secret in the cluster, because
  RBAC cannot filter by Secret type. They cache only `kubernetes.io/tls`
  Secrets.
- Gateway-level TLS settings (`spec.tls`, such as client certificate
  validation) and listener `tls.options` are not supported. Such Gateways and
  listeners are refused rather than served with weaker TLS.
- ListenerSets are not supported. `spec.allowedListeners` has no effect,
  because no ListenerSet can attach.
- Caddy serves HTTP/1.1 on HTTP listeners and HTTP/1.1 and HTTP/2 on HTTPS
  listeners. HTTP/3 is off.

## Upgrading from 0.2.0

Apply the new manifest:

    kubectl apply -f deploy/node-lb.yaml

It replaces `deploy/proxy.yaml`. The proxy's ServiceAccount, ClusterRole,
ClusterRoleBinding and DaemonSet keep their names, so applying the new file
updates them in place. Delete nothing by hand:

- The controller keeps the existing GatewayClass `node-lb` and adopts the group
  Services in place, so their addresses do not change.
- The 0.2.0 proxy pods keep serving until the DaemonSet replaces them.
- Once no 0.2.0 proxy pod is left, the controller deletes the 0.2.0 proxy's
  Lease `proxy.node-lb.dvjn.dev` and its Role and RoleBinding `node-lb-proxy`.

With Flux or another tool that prunes, point it at `deploy/node-lb.yaml` alone.
The tool then deletes the GatewayClass `node-lb` and the Role and RoleBinding
`node-lb-proxy`, because the new file does not hold them. Expect a short
layer 7 interruption until the controller recreates the class; it recovers on
its own. The group Services and their addresses normally stay. To
avoid the interruption, annotate those three objects with
`kustomize.toolkit.fluxcd.io/prune: disabled` before the upgrade; the
controller still removes the Role and RoleBinding when they are no longer
needed.

## Client address

Backends get the client's address in `X-Forwarded-For` and `X-Real-IP`, and the
scheme and host it used in `X-Forwarded-Proto` and `X-Forwarded-Host`. The proxy
replaces whatever the client sent in these headers, and drops its `Forwarded`,
`X-Forwarded-Port`, `True-Client-IP` and `CF-Connecting-IP`. Proxies of your own
in front of Node LB can be [trusted](#trusted-proxies) instead.

## Default response headers

    apiVersion: gateway.networking.k8s.io/v1
    kind: GatewayClass
    metadata:
      name: node-lb
      annotations:
        node-lb.dvjn.dev/default-response-headers: |
          Strict-Transport-Security: max-age=31536000
          X-Content-Type-Options: nosniff

Each header is added to responses of HTTPS listeners, including a backend's own
errors, when the response does not have it. A header the backend sends always
wins. `304 Not Modified` responses are left alone, because their headers would
replace those the client has stored. Errors Node LB creates itself when it
cannot reach a backend, requests CrowdSec refuses, and hostnames no listener
serves, get none.

`Connection`, `Content-Encoding`, `Content-Length`, `Set-Cookie`, `Trailer`,
`Transfer-Encoding` and `Upgrade` belong to each response. A list with one of
them is ignored as a whole.

A Gateway with this annotation uses its own list instead of its class's; an empty
one adds no headers. See [Traffic settings](configuration.md#traffic-settings).

Use this only for headers that are right for every application. `X-Frame-Options`
and `Content-Security-Policy` are not: they break applications that are embedded
or load from elsewhere, and a backend that leaves them out may do so on purpose.

## Proxy-wide settings

These are flags of the proxy, set on the `node-lb-proxy` DaemonSet. They apply
to every Gateway in every group.

### Trusted proxies

    -trusted-proxies=192.0.2.10,2001:db8::/64

Requests from these addresses keep the headers above. `X-Real-IP`, CrowdSec and
the access log then use the last address in `X-Forwarded-For` that is not a
trusted proxy. Trust only proxies that replace or extend `X-Forwarded-For`
themselves, and that drop the other headers.

### Long connections

A change to a route, certificate or backend reloads the proxy's config.
Responses in progress finish. WebSockets and other upgraded connections stay
open for `-stream-close-delay`, 5 minutes by default, and are then closed;
clients reconnect. At `0` they are closed at once.

Each reload keeps its old config in memory as long as such a connection uses it.
With CrowdSec and 20,000 decisions that is about 6 MiB per reload, so raise the
delay only where configs change rarely. Restarting a proxy pod closes them all.
