# Configuration

## On a Node

Add addresses with a `node-lb.dvjn.dev/group.<name>` annotation:

    apiVersion: v1
    kind: Node
    metadata:
      name: node-a
      annotations:
        node-lb.dvjn.dev/group.default: 203.0.113.141,2001:db8::1

The value is a comma-separated list of IPv4 or IPv6 addresses. Traffic for each
address must reach the annotated node. The address does not need to appear in
`Node.status.addresses`.

### Translated addresses

When a 1:1 NAT sits in front of the node, clients use one address and packets
arrive at the node addressed to another. This is common for cloud public IPs
and for router port forwards. Write such an entry as `<advertised>@<local>`:

    metadata:
      annotations:
        node-lb.dvjn.dev/group.public: 203.0.113.141@10.0.0.23

Node LB publishes the advertised address in the Service status and matches
traffic on the local address. Both addresses must be from the same IP family.
On one node, each local address maps to one advertised address, and each
advertised address to one local address.

The forwarder logs a warning when a bound local address is not on any of the
node's interfaces, because traffic for it can never match.

A Node may have multiple groups:

    metadata:
      annotations:
        node-lb.dvjn.dev/group.default: 203.0.113.141
        node-lb.dvjn.dev/group.private: 10.0.0.20

If the same address appears on multiple Nodes, the Node with the
lexicographically first name owns it.

### Node eligibility

Node LB advertises a Node's addresses only while the Node is Ready, is not
cordoned, is not being deleted, and its forwarder reports. Otherwise it
withdraws them from Service status and removes their rules, so clients and DNS
that follow the status move to the remaining Nodes. Cordon a Node before
maintenance to drain its traffic first.

Each forwarder reports through a heartbeat: the Lease `forwarder-<node>` in
`node-lb-system`, owned by its Node. It renews the Lease after every nftables
sync that succeeds, and every 10 seconds while its last sync succeeded. When
the controller has not seen the Lease change for 30 seconds, because the
forwarder stopped or cannot program nftables, it withdraws the Node's
addresses, and it advertises them again once it sees the Lease renewed. The
withdrawn Node keeps its rules until its forwarder runs again. The controller
times this on its own clock, so node clocks do not matter, and after it starts
it gives every Lease the full 30 seconds to renew.

A Node whose forwarder Lease the controller has never seen, such as on a fresh
install or an upgrade from 0.2.0, keeps its addresses for 2 minutes after the
controller starts, time for the forwarder to be pulled and to sync. After
that, a Node with group addresses but no forwarder, for example one the
forwarder's `nodeSelector` leaves out, is withdrawn.

Remove a group with:

    kubectl annotate node node-a node-lb.dvjn.dev/group.default-

## On a Service

Create a normal LoadBalancer Service. A Service uses the `default` address group
unless it selects another group with the `node-lb.dvjn.dev/group` label:

    apiVersion: v1
    kind: Service
    metadata:
      name: web
      labels:
        node-lb.dvjn.dev/group: private
    spec:
      type: LoadBalancer
      selector:
        app: web
      ports:
        - port: 80
          targetPort: 8080

Set `spec.externalTrafficPolicy` when needed:

    spec:
      type: LoadBalancer
      externalTrafficPolicy: Local

- `Local` sends traffic only to ready endpoints on the receiving Node and
  preserves the client address.
- `Cluster` may send traffic to ready endpoints on any Node. This is the default.

Node LB assigns an address only when every Service port has a ready backend from
the same IP family.

Node LB sets `ipMode: Proxy` on every address it publishes, so kube-proxy does
not also program the address on every Node. Traffic to the address is handled
only by the forwarder on the Node that owns it.

### Optional LoadBalancer class

By default, Node LB manages classless LoadBalancer Services. If another
controller also manages them, set the same class on the Node LB controller and
forwarder in `deploy/node-lb.yaml`:

    args: ["-loadbalancer-class", "node-lb.dvjn.dev/loadbalancer"]

Then select that class on the Service:

    spec:
      type: LoadBalancer
      loadBalancerClass: node-lb.dvjn.dev/loadbalancer

`spec.loadBalancerClass` is immutable.

## Traffic settings

How the proxy runs and what it trusts is set with [flags](#flags), for every
Gateway at once: trusted proxies, WebSocket delay and CrowdSec. No Gateway or
route can change those.

How traffic is served is set with annotations, from the top down. The
GatewayClass sets the default, a Gateway can change it for its listeners, and an
HTTPRoute for its own requests:

| Annotation | GatewayClass | Gateway | HTTPRoute | Without it |
| --- | --- | --- | --- | --- |
| [`node-lb.dvjn.dev/access-log-query`](crowdsec.md#choose-what-is-logged) | yes | yes | yes | `"false"` |
| [`node-lb.dvjn.dev/access-log-headers`](crowdsec.md#choose-what-is-logged) | yes | yes | yes | `User-Agent,Content-Type,Content-Length,Www-Authenticate` |
| [`node-lb.dvjn.dev/default-response-headers`](gateway.md#default-response-headers) | yes | yes | no | none |

- Each annotation replaces the value from above. Lists are not merged.
- Changes apply without a restart.
- A value that cannot be used is ignored, so the one from above stays. The
  object's `Accepted` condition stays `True` and names it in its message.
- Where Gateways share a port, each one's settings apply to its own hostnames.

`spec.parametersRef` is not supported; it is where these settings would move if
they outgrow annotations.

## Flags

The controller takes:

- `-loadbalancer-class`: the class described above. The group Services of the
  Gateway API get it too.
- `-gateway-api`: `auto` (the default) runs the Gateway API part once its CRDs
  are installed; `false` never runs it.
- `-controller-name`: the GatewayClass `spec.controllerName` to manage,
  `node-lb.dvjn.dev/gateway` by default. Set the same value on the proxy.

The forwarder takes `-loadbalancer-class`. The proxy takes:

- `-controller-name`, as on the controller.
- `-data-dir`: the directory for Caddy's storage.
- `-crowdsec-lapi-url`, `-crowdsec-groups`, `-crowdsec-appsec-url` and
  `-crowdsec-api-key-file`: the CrowdSec bouncer, off by default. See
  [Access logs and CrowdSec](crowdsec.md).
- `-trusted-proxies` and `-stream-close-delay`: for every Gateway the proxy
  serves. See [Proxy-wide
  settings](gateway.md#proxy-wide-settings).

The proxy's `-loadbalancer-class` is ignored and will be removed; set the class
on the controller.
