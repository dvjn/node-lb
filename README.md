# Node LB

Load balancing for Kubernetes on the IP addresses your nodes already have:
layer 4 for any Service, layer 7 for HTTP and HTTPS through the Gateway API.

- **Layer 4: LoadBalancer Services.** Assign addresses to nodes, create a
  LoadBalancer Service, and use it on its normal port. Addresses can be private,
  public (on the node or behind a cloud's 1:1 NAT), or on overlay networks like
  a tailnet. Each node forwards its addresses in the kernel with nftables, keeps
  client IPs with `externalTrafficPolicy: Local`, and stops advertising its
  addresses while it is not Ready, is cordoned, or its forwarder stops
  reporting.
- **Layer 7: Gateway API.** The `proxy` component runs Caddy on your address
  groups and serves Gateways and HTTPRoutes: TLS from cert-manager Secrets,
  host and path routing, redirects, and per-request balancing across pods.
  Gateways in one address group share its addresses, and External DNS
  publishes their routes from Gateway status.

One controller is the control plane for both layers. The per-node forwarder and
proxy are the data plane. They read from the cluster; the forwarders also write
their heartbeat Leases, and may write only Leases, in node-lb's namespace.

## Get started

Follow the [quick start](docs/quick-start.md) for LoadBalancer Services, then
the [Gateway API guide](docs/gateway.md) for HTTP and HTTPS routing.

## Documentation

- [Configuration](docs/configuration.md)
- [Gateway API](docs/gateway.md)
- [Access logs and CrowdSec](docs/crowdsec.md)
- [Operations](docs/operations.md)

## Development

    mise run check
    mise run e2e

## License

[MIT](LICENSE)
