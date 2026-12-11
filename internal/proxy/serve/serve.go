// Package serve loads the proxy's Caddy config on every pod.
package serve

import (
	"context"
	"fmt"

	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"

	"github.com/dvjn/node-lb/internal/proxy"
	"github.com/dvjn/node-lb/internal/proxy/caddyconfig"
	"github.com/dvjn/node-lb/internal/proxy/gatewayapi"
	"github.com/dvjn/node-lb/internal/proxy/gatewayapi/cluster"
)

type Loader interface {
	Load(config []byte) error
}

// Reconciler runs on every pod and loads the config the local Caddy serves.
// It only reads from the cluster.
type Reconciler struct {
	Client  client.Reader
	Loader  Loader
	Options gatewayapi.Options
	Proxy   proxy.Options
	Caddy   caddyconfig.Options

	// unserved holds the protected groups last reported as unserved.
	unserved map[string]bool
}

func (r *Reconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	snapshot, err := cluster.Read(ctx, r.Client)
	if err != nil {
		return ctrl.Result{}, err
	}
	plan := gatewayapi.Resolve(snapshot, r.Options).Plan()
	ports := proxy.ServedPorts(plan, snapshot.Services, r.Proxy)
	config, err := caddyconfig.Render(plan, ports, r.Caddy)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("rendering Caddy config: %w", err)
	}
	if err := r.Loader.Load(config); err != nil {
		return ctrl.Result{}, fmt.Errorf("loading Caddy config: %w", err)
	}
	r.reportUnserved(ctx, caddyconfig.UnservedProtectedGroups(plan, ports, r.Caddy.CrowdSec))
	return ctrl.Result{}, nil
}

// reportUnserved logs a protected group once each time it stops being
// served, so a misspelt -crowdsec-groups entry shows.
func (r *Reconciler) reportUnserved(ctx context.Context, groups []string) {
	now := map[string]bool{}
	for _, group := range groups {
		now[group] = true
		if !r.unserved[group] {
			ctrl.LoggerFrom(ctx).Info("warning: a CrowdSec-protected group serves no listener; check -crowdsec-groups", "group", group)
		}
	}
	r.unserved = now
}

func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return cluster.Watch(ctrl.NewControllerManagedBy(mgr).
		Named("proxy-serve").
		WithOptions(controller.Options{NeedLeaderElection: ptr.To(false)}), "proxy-serve").
		Complete(r)
}
