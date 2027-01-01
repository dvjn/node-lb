// Command proxy serves Gateway API routes through an embedded Caddy. It only
// reads from the cluster; the controller owns the group Services and status.
package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/dvjn/node-lb/internal/proxy"
	"github.com/dvjn/node-lb/internal/proxy/caddy"
	"github.com/dvjn/node-lb/internal/proxy/gatewayapi"
	"github.com/dvjn/node-lb/internal/proxy/gatewayapi/cluster"
	"github.com/dvjn/node-lb/internal/proxy/serve"
)

func main() {
	controllerName := flag.String("controller-name", string(gatewayapi.DefaultControllerName), "serve GatewayClasses whose spec.controllerName matches this value; set the same value on the controller")
	loadBalancerClass := flag.String("loadbalancer-class", "", "deprecated and ignored: the controller's -loadbalancer-class sets the group Services' class")
	dataDir := flag.String("data-dir", "/var/lib/node-lb-proxy", "directory for Caddy's storage")
	var bouncer crowdSecFlags
	flag.StringVar(&bouncer.lapiURL, "crowdsec-lapi-url", "", "CrowdSec local API URL; set it with -crowdsec-groups to bounce those groups' requests")
	flag.StringVar(&bouncer.appSecURL, "crowdsec-appsec-url", "", "CrowdSec AppSec component URL; when set, protected groups also check every request with AppSec")
	flag.StringVar(&bouncer.groups, "crowdsec-groups", "", "comma-separated node-lb groups whose requests CrowdSec bounces")
	flag.StringVar(&bouncer.apiKeyFile, "crowdsec-api-key-file", "", "file holding the CrowdSec bouncer API key; without it the key is read from $"+crowdSecAPIKeyEnv)
	var edge edgeFlags
	flag.StringVar(&edge.trustedProxies, "trusted-proxies", "", "comma-separated addresses or CIDRs whose X-Forwarded-* headers are believed")
	flag.Func("default-response-header", "a 'Name: value' header added to HTTPS responses that lack it; repeat it for more headers", edge.addHeader)
	flag.StringVar(&edge.passthroughNames, "tls-passthrough-names", "", "regular expression of TLS server names to pass through to -tls-passthrough-upstream when the client offers no HTTP protocol")
	flag.StringVar(&edge.passthroughUpstream, "tls-passthrough-upstream", "", "host:port that gets the connections -tls-passthrough-names matches")
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseDevMode(false)))
	logger := ctrl.Log.WithName("setup")
	if *loadBalancerClass != "" {
		logger.Info("-loadbalancer-class is deprecated and ignored; set it on the controller, which owns the group Services",
			"loadBalancerClass", *loadBalancerClass)
	}

	namespace := os.Getenv("POD_NAMESPACE")
	if namespace == "" {
		// Never guess where the group Services live.
		logger.Error(errors.New("POD_NAMESPACE environment variable is not set"), "unable to start proxy")
		os.Exit(1)
	}

	crowdSec, crowdSecKey, err := bouncer.options(os.Getenv, os.ReadFile)
	if err != nil {
		logger.Error(err, "invalid CrowdSec configuration")
		os.Exit(1)
	}
	if crowdSec != nil {
		if err := os.Setenv(crowdSecLoadedKeyEnv, crowdSecKey); err != nil {
			logger.Error(err, "unable to hand the CrowdSec API key to Caddy")
			os.Exit(1)
		}
		logger.Info("CrowdSec bouncer enabled", "lapiURL", crowdSec.APIURL, "appSecURL", crowdSec.AppSecURL,
			"groups", crowdSec.Groups, "apiKey", bouncer.keySource())
	}

	caddyOptions, err := edge.options()
	if err != nil {
		logger.Error(err, "invalid flags")
		os.Exit(1)
	}
	caddyOptions.DataDir, caddyOptions.CrowdSec = *dataDir, crowdSec

	restConfig := ctrl.GetConfigOrDie()
	discoveryClient, err := discovery.NewDiscoveryClientForConfig(restConfig)
	if err != nil {
		logger.Error(err, "unable to create discovery client")
		os.Exit(1)
	}
	installed := func() (bool, error) { return cluster.Installed(discoveryClient) }
	layer7, err := installed()
	if err != nil {
		logger.Error(err, "unable to check for the Gateway API CRDs")
		os.Exit(1)
	}

	options, err := managerOptions(layer7)
	if err != nil {
		logger.Error(err, "unable to build manager options")
		os.Exit(1)
	}
	manager, err := ctrl.NewManager(restConfig, options)
	if err != nil {
		logger.Error(err, "unable to create manager")
		os.Exit(1)
	}
	if err := manager.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		logger.Error(err, "unable to set up health check")
		os.Exit(1)
	}

	ctx, restart := context.WithCancel(ctrl.SetupSignalHandler())
	defer restart()
	if !layer7 {
		idle(ctx, manager, installed, restart)
		return
	}

	caddyRuntime := &caddy.Runtime{}
	server := &serve.Reconciler{
		Client:  manager.GetClient(),
		Loader:  caddyRuntime,
		Options: gatewayapi.Options{ControllerName: gatewayv1.GatewayController(*controllerName)},
		Proxy:   proxy.Options{Namespace: namespace},
		Caddy:   caddyOptions,
	}
	if err := server.SetupWithManager(manager); err != nil {
		logger.Error(err, "unable to set up serve reconciler")
		os.Exit(1)
	}
	if err := manager.AddReadyzCheck("caddy", caddyRuntime.Ready); err != nil {
		logger.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	logger.Info("starting proxy", "controllerName", *controllerName, "namespace", namespace)
	if err := manager.Start(ctx); err != nil {
		logger.Error(err, "proxy exited with error")
		os.Exit(1)
	}
	time.Sleep(proxy.DrainDelay)
	if err := caddyRuntime.Stop(); err != nil {
		logger.Error(err, "stopping Caddy")
	}
}

// idle serves nothing until the Gateway API CRDs are installed, then returns
// so the pod restarts with them. It reports ready meanwhile: without the CRDs
// no group Service selects the pod.
func idle(ctx context.Context, manager ctrl.Manager, installed func() (bool, error), restart func()) {
	logger := ctrl.Log.WithName("setup")
	if err := manager.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		logger.Error(err, "unable to set up ready check")
		os.Exit(1)
	}
	if err := manager.Add(&cluster.Watcher{Installed: installed, Interval: cluster.RecheckInterval, OnInstalled: func() {
		logger.Info("the Gateway API CRDs are installed; restarting to serve")
		restart()
	}}); err != nil {
		logger.Error(err, "unable to set up the Gateway API watcher")
		os.Exit(1)
	}
	logger.Info("the Gateway API CRDs are not installed; serving nothing until they are", "group", gatewayv1.GroupVersion.String())
	if err := manager.Start(ctx); err != nil {
		logger.Error(err, "proxy exited with error")
		os.Exit(1)
	}
}

// managerOptions never elects a leader: every pod serves alike and none
// writes.
func managerOptions(layer7 bool) (ctrl.Options, error) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return ctrl.Options{}, err
	}
	cacheOptions := cache.Options{DefaultTransform: cache.TransformStripManagedFields()}
	if layer7 {
		if err := cluster.AddToScheme(scheme); err != nil {
			return ctrl.Options{}, err
		}
		cacheOptions.ByObject = map[client.Object]cache.ByObject{&corev1.Secret{}: cluster.SecretCache()}
	}
	return ctrl.Options{
		Scheme:                 scheme,
		Cache:                  cacheOptions,
		LeaderElection:         false,
		HealthProbeBindAddress: ":8081",
		Metrics:                metricsserver.Options{BindAddress: ":8080"},
	}, nil
}
