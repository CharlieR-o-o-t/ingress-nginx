/*
Copyright 2026 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

// Golden tests for the controller -> NGINX seam.
//
// Every fixture under testdata/golden/<name> is loaded into a fake clientset,
// synced through the real store (informers, annotation parsers, secret sync)
// and then pushed through the real syncIngress -> OnUpdate -> configureDynamically
// path. Everything that leaves the controller towards NGINX is recorded and
// compared with the golden files of the fixture:
//
//   nginx.conf                  the rendered configuration (written to cfgPath)
//   lua-cfg.json                /etc/nginx/lua/cfg.json (the Lua "general" settings)
//   post-configuration-*.json   bodies POSTed to the Lua endpoint on 127.0.0.1:10246
//   stream-configuration.json   payload sent to the Lua stream socket on 127.0.0.1:10247
//   calls.txt                   nginx -t / nginx -s reload calls and the requests, in order
//   files.txt                   every file the controller wrote (path, mode, size, sha256)
//
// Regenerate with:
//
//   go test ./internal/ingress/controller/ -run TestGoldenDataPlane -update
//
// testdata/golden/README.md documents every normalisation applied before the
// comparison.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/eapache/channels"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/flowcontrol"

	"k8s.io/ingress-nginx/internal/ingress/annotations/auth"
	ngx_config "k8s.io/ingress-nginx/internal/ingress/controller/config"
	"k8s.io/ingress-nginx/internal/ingress/controller/ingressclass"
	"k8s.io/ingress-nginx/internal/ingress/controller/store"
	ngx_template "k8s.io/ingress-nginx/internal/ingress/controller/template"
	"k8s.io/ingress-nginx/internal/ingress/metric"
	"k8s.io/ingress-nginx/internal/k8s"
	"k8s.io/ingress-nginx/internal/net/ssl"
	"k8s.io/ingress-nginx/internal/nginx"
	"k8s.io/ingress-nginx/internal/task"
	"k8s.io/ingress-nginx/pkg/apis/ingress"
	"k8s.io/ingress-nginx/pkg/tcpproxy"
	"k8s.io/ingress-nginx/pkg/util/file"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files under testdata/golden")

const (
	goldenDir          = "testdata/golden"
	goldenControllerNS = "ingress-nginx"
	goldenConfigMap    = "ingress-nginx-controller"
	rootPlaceholder    = "@ROOT@"
)

// goldenFixture describes one fixture directory and the controller flags it needs.
type goldenFixture struct {
	name string
	// controller flags
	defaultSSLCertificate string
	defaultService        string
	tcpConfigMap          string
	udpConfigMap          string
	// number of Ingresses the store must hold before the sync runs
	ingresses int
	// syncs after the first one, in order
	steps []goldenStep
}

// goldenStep is a sync that follows the first one of a fixture: it starts from
// the configuration the first sync left running (runningConfig, files, NGINX).
type goldenStep struct {
	name string
	// update names a file in the fixture directory whose objects replace the
	// existing ones before the sync. Empty: a resync without any change.
	update string
}

var goldenFixtures = []goldenFixture{
	{name: "plain-http", ingresses: 1, steps: []goldenStep{
		{name: "endpoints", update: "step-endpoints.yaml"},
		{name: "resync"},
	}},
	{name: "tls-secret", ingresses: 1},
	{name: "default-certificate", ingresses: 1, defaultSSLCertificate: "ingress-nginx/default-cert"},
	{name: "auth-basic", ingresses: 1},
	{name: "auth-tls", ingresses: 1},
	{name: "canary-header", ingresses: 2},
	{name: "canary-weight", ingresses: 2},
	{name: "rewrite-regex", ingresses: 1},
	{name: "snippets", ingresses: 1},
	{name: "custom-headers", ingresses: 1},
	{name: "default-backend", ingresses: 2, defaultService: "ingress-nginx/default-http-backend"},
	{name: "tcp-udp", ingresses: 0, tcpConfigMap: "ingress-nginx/tcp-services", udpConfigMap: "ingress-nginx/udp-services", steps: []goldenStep{
		{name: "stream-endpoints", update: "step-stream-endpoints.yaml"},
		{name: "resync"},
	}},
}

func TestGoldenDataPlane(t *testing.T) {
	templatePath, err := filepath.Abs(filepath.Join("..", "..", "..", "rootfs", "etc", "nginx", "template", "nginx.tmpl"))
	if err != nil {
		t.Fatal(err)
	}

	// The modes in files.txt are what the controller asks for, filtered by the
	// umask: pin the usual one (the CA file is written 0644, 0600 under 077).
	oldUmask := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(oldUmask) })

	// The Lua endpoints listen on free ports instead of 10246/10247: other
	// packages tested in parallel bind or probe the real ones (pkg/flags fails
	// when 10246 is taken). normalise maps them back to the defaults. The
	// listeners stay open for the whole test, so no other process can take the
	// ports between two fixtures.
	dp := newRecordingDataPlane(t)
	setLuaPorts(t, dp.statusPort, dp.streamPort)

	// Subtests run sequentially: they share the recorder and package globals.
	for i := range goldenFixtures {
		fx := &goldenFixtures[i]
		t.Run(fx.name, func(t *testing.T) {
			got := runGoldenFixture(t, fx, templatePath, dp)
			compareGolden(t, filepath.Join(goldenDir, fx.name, "golden"), got)
		})
	}
}

// runGoldenFixture syncs one fixture and returns the normalised artefacts by file name.
func runGoldenFixture(t *testing.T, fx *goldenFixture, templatePath string, dp *recordingDataPlane) map[string][]byte {
	dp.reset()
	root := t.TempDir()
	for _, d := range []string{
		"/etc/nginx/lua",
		"/etc/ingress-controller/ssl",
		"/etc/ingress-controller/auth",
		"/etc/ingress-controller/telemetry",
		"/tmp/nginx",
	} {
		if err := os.MkdirAll(root+d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Redirect every path the controller writes to into the test root.
	// The production path is kept below the root, so stripping the root gives it back.
	setGlobal(t, &cfgPath, root+cfgPath)
	setGlobal(t, &luaCfgPath, root+luaCfgPath)
	setGlobal(t, &file.DefaultSSLDirectory, root+file.DefaultSSLDirectory)
	setGlobal(t, &auth.AuthDirectory, root+auth.AuthDirectory)
	t.Setenv("TMPDIR", root+"/tmp") // testTemplate writes to $TMPDIR/nginx
	oldPod := k8s.IngressPodDetails
	k8s.IngressPodDetails = &k8s.PodInfo{
		TypeMeta:   metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{Name: "ingress-nginx-controller-0", Namespace: goldenControllerNS},
	}
	t.Cleanup(func() { k8s.IngressPodDetails = oldPod })

	// Two phases, so the controller ConfigMap is always parsed before any
	// Ingress: everything except the Ingresses is preloaded, the Ingresses are
	// created once the store has applied the ConfigMap. Preloading the
	// Ingresses as well lets the ConfigMap and Ingress handlers run together:
	// an Ingress can then be parsed against the default configuration (the
	// ConfigMap handler re-syncs only the Ingresses already listed), and the
	// race detector reports store.syncIngress against store.setConfig.
	objects := loadGoldenObjects(t, fx.name, root)
	var preload, ingresses []k8sruntime.Object
	for _, obj := range objects {
		if _, ok := obj.(*networkingv1.Ingress); ok {
			ingresses = append(ingresses, obj)
			continue
		}
		preload = append(preload, obj)
	}
	client := fake.NewSimpleClientset(preload...)

	updateCh := channels.NewRingChannel(1024)
	icConfig := &ingressclass.Configuration{
		Controller:      ingressclass.DefaultControllerName,
		AnnotationValue: ingressclass.DefaultAnnotationValue,
	}
	storer := store.New(
		"",
		labels.Everything(),
		goldenControllerNS+"/"+goldenConfigMap,
		fx.tcpConfigMap,
		fx.udpConfigMap,
		fx.defaultSSLCertificate,
		0,
		client,
		updateCh,
		false,
		true,
		icConfig,
		false,
	)

	stopCh := make(chan struct{})
	t.Cleanup(func() { close(stopCh) })
	storer.Run(stopCh)
	if hasObject(objects, "ConfigMap", goldenControllerNS, goldenConfigMap) {
		// store.New already read the ConfigMap; its informer handler applies it
		// again and then sends this event.
		waitForStoreEvent(t, updateCh, func(e store.Event) bool {
			cm, ok := e.Obj.(*corev1.ConfigMap)
			return ok && e.Type == store.ConfigurationEvent && cm.Namespace == goldenControllerNS && cm.Name == goldenConfigMap
		})
	}
	createGoldenIngresses(t, client, ingresses)
	waitForStore(t, storer, updateCh, storeExpectations(fx, objects))

	tpl, err := ngx_template.NewTemplate(templatePath)
	if err != nil {
		t.Fatal(err)
	}

	// Built by hand, not by NewNGINXController (which reads the host resolver,
	// generates a fake certificate and starts NGINX): the values follow the
	// flag defaults. The README lists this under "Not covered".
	cmd := newRecordingNginxCommand(t, dp)
	n := &NGINXController{
		cfg: &Configuration{
			Client:                    client,
			Namespace:                 goldenControllerNS,
			ConfigMapName:             goldenControllerNS + "/" + goldenConfigMap,
			DefaultService:            fx.defaultService,
			TCPConfigMapName:          fx.tcpConfigMap,
			UDPConfigMapName:          fx.udpConfigMap,
			DefaultSSLCertificate:     fx.defaultSSLCertificate,
			FakeCertificate:           goldenFakeCertificate(t),
			IngressClassConfiguration: icConfig,
			ListenPorts: &ngx_config.ListenPorts{
				HTTP:     80,
				HTTPS:    443,
				Health:   10254,
				Default:  8181,
				SSLProxy: 442,
			},
			MonitorMaxBatchSize:   10000,
			InternalLoggerAddress: "127.0.0.1:11514",
			DeepInspector:         true,
		},
		store:           storer,
		syncRateLimiter: flowcontrol.NewFakeAlwaysRateLimiter(),
		syncQueue:       task.NewTaskQueue(func(interface{}) error { return nil }),
		recorder:        record.NewFakeRecorder(1024),
		runningConfig:   new(ingress.Configuration),
		t:               tpl,
		resolver:        []net.IP{net.ParseIP("10.96.0.10")},
		isIPV6Enabled:   false,
		stopLock:        &sync.Mutex{},
		Proxy:           &tcpproxy.TCPProxy{},
		metricCollector: metric.DummyCollector{},
		command:         cmd,
	}

	// The controller posts to nginx.StatusPort and nginx.StreamPort, which
	// setLuaPorts pointed at the ports the recorder listens on.
	runSync := func() {
		t.Helper()
		if err := n.syncIngress(nil); err != nil {
			t.Fatalf("syncIngress: %v", err)
		}
		if err := dp.flushStream(); err != nil {
			t.Fatal(err)
		}
	}

	runSync()
	out := collectGoldenArtefacts(t, root, dp)

	// Later syncs start from what the first one left running. What they send
	// is recorded: an endpoints-only change must reach Lua without nginx -t
	// and reload, a resync without changes must send nothing. nginx.conf,
	// lua-cfg.json and files.txt are recorded for a step only when the step
	// changed them, so a sync that rewrites a file shows up as a new golden.
	state := collectState(t, root)
	for i, step := range fx.steps {
		dp.reset()
		if step.update != "" {
			applyGoldenUpdate(t, client, updateCh, root, filepath.Join(fx.name, step.update))
		}
		runSync()
		prefix := fmt.Sprintf("step%d-%s-", i+2, step.name)
		for name, content := range collectCalls(t, root, dp) {
			out[prefix+name] = content
		}
		next := collectState(t, root)
		for name, content := range next {
			if !bytes.Equal(content, state[name]) {
				out[prefix+name] = content
			}
		}
		state = next
	}

	return out
}

// createGoldenIngresses creates the Ingresses through the client, in fixture
// order. The fake clientset does not replay objects created before a watch
// starts, so it waits for the Ingress informer's watch first.
func createGoldenIngresses(t *testing.T, client *fake.Clientset, ingresses []k8sruntime.Object) {
	t.Helper()
	if len(ingresses) == 0 {
		return
	}
	deadline := time.Now().Add(30 * time.Second)
	for !hasWatch(client, "ingresses") {
		if time.Now().After(deadline) {
			t.Fatal("the store did not start watching Ingresses")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, obj := range ingresses {
		ing, ok := obj.(*networkingv1.Ingress)
		if !ok {
			t.Fatalf("%T is not an Ingress", obj)
		}
		if _, err := client.NetworkingV1().Ingresses(ing.Namespace).Create(context.TODO(), ing, metav1.CreateOptions{}); err != nil {
			t.Fatalf("creating Ingress %s/%s: %v", ing.Namespace, ing.Name, err)
		}
	}
}

func hasWatch(client *fake.Clientset, resource string) bool {
	for _, a := range client.Actions() {
		if a.GetVerb() == "watch" && a.GetResource().Resource == resource {
			return true
		}
	}
	return false
}

// applyGoldenUpdate replaces existing objects with the ones in the file name and waits
// until the store has seen each of them.
func applyGoldenUpdate(t *testing.T, client *fake.Clientset, updateCh *channels.RingChannel, root, name string) {
	t.Helper()
	for _, obj := range decodeGoldenFile(t, name, root) {
		switch o := obj.(type) {
		case *discoveryv1.EndpointSlice:
			if _, err := client.DiscoveryV1().EndpointSlices(o.Namespace).Update(context.TODO(), o, metav1.UpdateOptions{}); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			waitForStoreEvent(t, updateCh, func(e store.Event) bool {
				eps, ok := e.Obj.(*discoveryv1.EndpointSlice)
				return ok && e.Type == store.UpdateEvent && eps.Namespace == o.Namespace && eps.Name == o.Name
			})
		default:
			t.Fatalf("%s: updating a %T is not implemented", name, obj)
		}
	}
}

// waitForStoreEvent waits for the store event that match accepts. The store
// sends it after its listers hold the new object.
func waitForStoreEvent(t *testing.T, updateCh *channels.RingChannel, match func(store.Event) bool) {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for {
		select {
		case v := <-updateCh.Out():
			if e, ok := v.(store.Event); ok && match(e) {
				return
			}
		case <-timeout:
			t.Fatal("the store did not see the update")
		}
	}
}

// Production values of nginx.StatusPort and nginx.StreamPort, and the free
// ports the test uses instead (see setLuaPorts and normalise).
const (
	defaultStatusPort = 10246
	defaultStreamPort = 10247
)

var luaPortsBack *strings.Replacer

// setLuaPorts points nginx.StatusPort and nginx.StreamPort at the ports of the
// recorder for the duration of the test.
func setLuaPorts(t *testing.T, status, stream int) {
	t.Helper()
	if nginx.StatusPort != defaultStatusPort || nginx.StreamPort != defaultStreamPort {
		t.Fatalf("nginx.StatusPort/StreamPort are %d/%d, want the defaults %d/%d",
			nginx.StatusPort, nginx.StreamPort, defaultStatusPort, defaultStreamPort)
	}
	nginx.StatusPort, nginx.StreamPort = status, stream
	luaPortsBack = strings.NewReplacer(
		fmt.Sprintf("127.0.0.1:%d", status), fmt.Sprintf("127.0.0.1:%d", defaultStatusPort),
		fmt.Sprintf("127.0.0.1:%d", stream), fmt.Sprintf("127.0.0.1:%d", defaultStreamPort),
		fmt.Sprintf(`"status_port":"%d"`, status), fmt.Sprintf(`"status_port":"%d"`, defaultStatusPort),
	)
	t.Cleanup(func() {
		nginx.StatusPort, nginx.StreamPort = defaultStatusPort, defaultStreamPort
		luaPortsBack = nil
	})
}

// setGlobal overrides a package variable for the duration of the test.
func setGlobal(t *testing.T, ptr *string, value string) {
	t.Helper()
	old := *ptr
	*ptr = value
	t.Cleanup(func() { *ptr = old })
}

// goldenFakeCertificate mirrors ssl.GetFakeSSLCert with a static key pair:
// the real one generates a new key on every start.
func goldenFakeCertificate(t *testing.T) *ingress.SSLCert {
	t.Helper()
	crt := readGoldenFile(t, "certs/fake.crt")
	key := readGoldenFile(t, "certs/fake.key")
	sslCert, err := ssl.CreateSSLCert(crt, key, ssl.FakeSSLCertificateUID)
	if err != nil {
		t.Fatal(err)
	}
	path, err := ssl.StoreSSLCertOnDisk("default-fake-certificate", sslCert)
	if err != nil {
		t.Fatal(err)
	}
	sslCert.PemFileName = path
	sslCert.PemSHA = file.SHA1(path)
	return sslCert
}

func readGoldenFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(goldenDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var b64Placeholder = regexp.MustCompile(`@B64:([A-Za-z0-9._-]+)@`)

// loadGoldenObjects decodes common.yaml and the fixture input.yaml.
// Placeholders: @ROOT@ is the test root, @B64:<file>@ the base64 of certs/<file>.
// stringData of Secrets is folded into data, as the API server does.
func loadGoldenObjects(t *testing.T, fixture, root string) []k8sruntime.Object {
	t.Helper()

	type key struct{ kind, ns, name string }
	var order []key
	byKey := map[key]k8sruntime.Object{}

	for _, name := range []string{"common.yaml", filepath.Join(fixture, "input.yaml")} {
		for _, obj := range decodeGoldenFile(t, name, root) {
			meta, err := metaAccessor(obj)
			if err != nil {
				t.Fatal(err)
			}
			k := key{obj.GetObjectKind().GroupVersionKind().Kind, meta.GetNamespace(), meta.GetName()}
			prev, exists := byKey[k]
			if !exists {
				order = append(order, k)
				byKey[k] = obj
				continue
			}
			// The controller ConfigMap is merged, everything else is replaced.
			if cm, ok := obj.(*corev1.ConfigMap); ok && k.ns == goldenControllerNS && k.name == goldenConfigMap {
				base, ok := prev.(*corev1.ConfigMap)
				if !ok {
					t.Fatalf("%v is not a ConfigMap", k)
				}
				for dk, dv := range cm.Data {
					base.Data[dk] = dv
				}
				continue
			}
			byKey[k] = obj
		}
	}

	objects := make([]k8sruntime.Object, 0, len(order))
	for _, k := range order {
		objects = append(objects, byKey[k])
	}
	return objects
}

// decodeGoldenFile decodes the objects of one file under testdata/golden.
func decodeGoldenFile(t *testing.T, name, root string) []k8sruntime.Object {
	t.Helper()
	raw := string(readGoldenFile(t, name))
	raw = strings.ReplaceAll(raw, rootPlaceholder, root)
	raw = b64Placeholder.ReplaceAllStringFunc(raw, func(m string) string {
		return base64.StdEncoding.EncodeToString(readGoldenFile(t, filepath.Join("certs", b64Placeholder.FindStringSubmatch(m)[1])))
	})

	var objects []k8sruntime.Object
	reader := utilyaml.NewYAMLReader(bufio.NewReader(strings.NewReader(raw)))
	for {
		doc, err := reader.Read()
		if err == io.EOF {
			return objects
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(bytes.TrimSpace(doc)) == 0 {
			continue
		}
		obj, gvk, err := scheme.Codecs.UniversalDeserializer().Decode(doc, nil, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		obj.GetObjectKind().SetGroupVersionKind(*gvk)
		if s, ok := obj.(*corev1.Secret); ok && len(s.StringData) > 0 {
			if s.Data == nil {
				s.Data = map[string][]byte{}
			}
			for k, v := range s.StringData {
				s.Data[k] = []byte(v)
			}
			s.StringData = nil
		}
		objects = append(objects, obj)
	}
}

func metaAccessor(obj k8sruntime.Object) (metav1.Object, error) {
	m, ok := obj.(metav1.Object)
	if !ok {
		return nil, fmt.Errorf("%T has no object meta", obj)
	}
	return m, nil
}

// storeExpectation is something the store must show before the first sync, with
// a description for the failure message.
type storeExpectation struct {
	what string
	ok   func(store.Storer) bool
}

// storeExpectations lists what the informer handlers of the store must have
// done with the fixture objects. They run asynchronously after the caches
// report synced, so the listers alone do not prove it.
func storeExpectations(fx *goldenFixture, objects []k8sruntime.Object) []storeExpectation {
	exp := []storeExpectation{{
		what: fmt.Sprintf("%d Ingresses", fx.ingresses),
		ok:   func(s store.Storer) bool { return len(s.ListIngresses()) == fx.ingresses },
	}}
	for _, name := range []string{fx.tcpConfigMap, fx.udpConfigMap} {
		if name == "" {
			continue
		}
		exp = append(exp, storeExpectation{
			what: "ConfigMap " + name,
			ok: func(s store.Storer) bool {
				_, err := s.GetConfigMap(name)
				return err == nil
			},
		})
	}
	if fx.defaultSSLCertificate != "" {
		exp = append(exp, localSSLCert(fx.defaultSSLCertificate))
	}
	for _, obj := range objects {
		switch o := obj.(type) {
		case *corev1.ConfigMap:
			// The controller ConfigMap is parsed by the event handler: wait for
			// a pinned value whose default differs (runtime.NumCPU).
			if o.Namespace == goldenControllerNS && o.Name == goldenConfigMap {
				want := o.Data["worker-processes"]
				exp = append(exp, storeExpectation{
					what: "worker-processes " + want + " from the controller ConfigMap",
					ok:   func(s store.Storer) bool { return s.GetBackendConfiguration().WorkerProcesses == want },
				})
			}
		case *networkingv1.Ingress:
			// TLS Secrets of an Ingress are synced to disk after the Ingress is listed.
			for _, tls := range o.Spec.TLS {
				if tls.SecretName != "" && hasObject(objects, "Secret", o.Namespace, tls.SecretName) {
					exp = append(exp, localSSLCert(o.Namespace+"/"+tls.SecretName))
				}
			}
		}
	}
	return exp
}

func localSSLCert(key string) storeExpectation {
	return storeExpectation{
		what: "certificate " + key,
		ok: func(s store.Storer) bool {
			_, err := s.GetLocalSSLCert(key)
			return err == nil
		},
	}
}

func hasObject(objects []k8sruntime.Object, kind, ns, name string) bool {
	for _, obj := range objects {
		m, err := metaAccessor(obj)
		if err == nil && obj.GetObjectKind().GroupVersionKind().Kind == kind && m.GetNamespace() == ns && m.GetName() == name {
			return true
		}
	}
	return false
}

// waitForStore drains the store events until every expectation holds and then
// no event arrived for a while. The expectations are the guard; the quiet
// period only covers handlers no expectation names (CA and auth Secrets
// referenced by annotations).
func waitForStore(t *testing.T, s store.Storer, updateCh *channels.RingChannel, exp []storeExpectation) {
	t.Helper()
	const quiet = 500 * time.Millisecond
	deadline := time.Now().Add(30 * time.Second)
	var missing []string
	for time.Now().Before(deadline) {
		select {
		case <-updateCh.Out():
			continue
		case <-time.After(quiet):
		}
		missing = missing[:0]
		for _, e := range exp {
			if !e.ok(s) {
				missing = append(missing, e.what)
			}
		}
		if len(missing) == 0 {
			return
		}
	}
	t.Fatalf("store did not settle, missing: %s", strings.Join(missing, ", "))
}

// recordingNginxCommand wraps the real NginxCommand with Binary pointed at a
// stub script, so the argv in calls.txt is the one NginxCommand builds:
// ExecCommand's from the returned exec.Cmd, Test's as logged by the stub.
type recordingNginxCommand struct {
	dp      *recordingDataPlane
	real    NginxCommand
	argvLog string
}

// nginxArgv0 replaces the stub path as argv[0] in calls.txt.
const nginxArgv0 = "nginx"

// nginxStub stands in for the nginx binary: it writes its arguments, one per
// line, next to itself and succeeds.
const nginxStub = `#!/bin/sh
printf '%s\n' "$@" > "$0.argv"
exit 0
`

func newRecordingNginxCommand(t *testing.T, dp *recordingDataPlane) *recordingNginxCommand {
	t.Helper()
	// Outside the test root: files.txt lists only what the controller writes.
	stub := filepath.Join(t.TempDir(), nginxArgv0)
	//nolint:gosec // the stub has to be executable
	if err := os.WriteFile(stub, []byte(nginxStub), 0o755); err != nil {
		t.Fatal(err)
	}
	return &recordingNginxCommand{dp: dp, real: NginxCommand{Binary: stub}, argvLog: stub + ".argv"}
}

func (c *recordingNginxCommand) ExecCommand(args ...string) *exec.Cmd {
	cmd := c.real.ExecCommand(args...)
	c.dp.addCall("exec " + strings.Join(append([]string{nginxArgv0}, cmd.Args[1:]...), " "))
	return cmd
}

func (c *recordingNginxCommand) Test(cfg string) ([]byte, error) {
	content, err := os.ReadFile(cfg)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(c.argvLog)
	out, err := c.real.Test(cfg)
	if err != nil {
		return out, err
	}
	argv, err := os.ReadFile(c.argvLog)
	if err != nil {
		return nil, fmt.Errorf("the nginx stub did not log its arguments: %w", err)
	}
	c.dp.mu.Lock()
	c.dp.tested = append(c.dp.tested, content)
	n := len(c.dp.tested)
	c.dp.mu.Unlock()
	args := strings.Fields(string(argv))
	c.dp.addCall(fmt.Sprintf("test %s (tested content #%d)", strings.Join(append([]string{nginxArgv0}, args...), " "), n))
	return out, nil
}

type postedBody struct {
	path string
	body []byte
}

// recordingDataPlane stands in for the Lua endpoints of NGINX: the HTTP
// configuration endpoint (nginx.StatusPort) and the stream socket (nginx.StreamPort).
// One recorder serves the whole test; reset clears it between fixtures and steps.
type recordingDataPlane struct {
	statusPort int
	streamPort int

	mu      sync.Mutex
	calls   []string
	posts   []postedBody
	streams [][]byte
	tested  [][]byte

	flushMu    sync.Mutex
	streamDone chan struct{}
}

const streamSentinel = "golden-test-sentinel"

// newRecordingDataPlane listens on two free ports of 127.0.0.1 until the end of
// the test. t must be the top-level test: the handlers report errors to it.
func newRecordingDataPlane(t *testing.T) *recordingDataPlane {
	t.Helper()
	dp := &recordingDataPlane{streamDone: make(chan struct{}, 1)}

	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening for the Lua configuration endpoint: %v", err)
	}
	dp.statusPort = listenerPort(t, httpListener)
	server := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			// A stream connection the controller opened before this request is
			// already in the accept queue: record it first to keep the real order.
			if err := dp.flushStream(); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			dp.mu.Lock()
			dp.posts = append(dp.posts, postedBody{path: r.URL.Path, body: body})
			dp.calls = append(dp.calls, fmt.Sprintf("%s http://127.0.0.1:<status-port>%s content-type=%s", r.Method, r.URL.Path, r.Header.Get("Content-Type")))
			dp.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		}),
	}
	go func() {
		if err := server.Serve(httpListener); err != nil && err != http.ErrServerClosed {
			t.Errorf("Lua configuration recorder: %v", err)
		}
	}()

	streamListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening for the Lua stream socket: %v", err)
	}
	dp.streamPort = listenerPort(t, streamListener)
	// Connections are handled one by one, in accept order (see flushStream).
	go func() {
		for {
			conn, err := streamListener.Accept()
			if err != nil {
				return
			}
			payload, err := io.ReadAll(conn)
			conn.Close()
			if err != nil {
				t.Errorf("reading the stream configuration: %v", err)
				continue
			}
			if strings.TrimSpace(string(payload)) == streamSentinel {
				dp.streamDone <- struct{}{}
				continue
			}
			// The payload is recorded byte for byte: the JSON document goes to
			// stream-configuration.json, the bytes after it (the terminator Lua
			// reads up to) are written into calls.txt.
			_, trailer, err := splitStreamPayload(payload)
			if err != nil {
				t.Errorf("stream configuration %q: %v", payload, err)
				continue
			}
			dp.mu.Lock()
			dp.streams = append(dp.streams, payload)
			dp.calls = append(dp.calls, fmt.Sprintf("SEND tcp://127.0.0.1:<stream-port> (stream configuration, JSON followed by %q)", trailer))
			dp.mu.Unlock()
		}
	}()

	t.Cleanup(func() {
		server.Close()
		streamListener.Close()
	})
	return dp
}

func listenerPort(t *testing.T, l net.Listener) int {
	t.Helper()
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected address %v", l.Addr())
	}
	return addr.Port
}

// reset forgets what was recorded so far (before the next step of a fixture).
func (dp *recordingDataPlane) reset() {
	dp.mu.Lock()
	defer dp.mu.Unlock()
	dp.calls, dp.posts, dp.streams, dp.tested = nil, nil, nil, nil
}

func (dp *recordingDataPlane) addCall(c string) {
	dp.mu.Lock()
	defer dp.mu.Unlock()
	dp.calls = append(dp.calls, c)
}

// flushStream waits until every stream connection opened so far was recorded.
// The recorder handles connections in accept order, so once the sentinel sent
// here is seen, every earlier payload has been recorded.
func (dp *recordingDataPlane) flushStream() error {
	dp.flushMu.Lock()
	defer dp.flushMu.Unlock()
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%v", dp.streamPort))
	if err != nil {
		return err
	}
	if _, err := conn.Write([]byte(streamSentinel + "\r\n")); err != nil {
		conn.Close()
		return err
	}
	conn.Close()
	select {
	case <-dp.streamDone:
		return nil
	case <-time.After(10 * time.Second):
		return fmt.Errorf("stream recorder did not drain")
	}
}

// splitStreamPayload splits what the controller sent to the stream socket into
// the JSON document and the bytes that follow it. Nothing is trimmed: leading
// bytes before the document are an error, trailing ones are returned as is.
func splitStreamPayload(payload []byte) (doc, trailer []byte, err error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	var v json.RawMessage
	if err := dec.Decode(&v); err != nil {
		return nil, nil, err
	}
	end := int(dec.InputOffset())
	if !bytes.Equal(payload[:end], v) {
		return nil, nil, fmt.Errorf("unexpected bytes before the JSON document")
	}
	return payload[:end], payload[end:], nil
}

var (
	checksumLine  = regexp.MustCompile(`(?m)^# Configuration checksum: \d+$`)
	backlogParam  = regexp.MustCompile(`backlog=\d+`)
	tempCfgSuffix = regexp.MustCompile(`/tmp/nginx/nginx-cfg\d+`)
)

// normalise removes the parts that change between runs or hosts. Every rule is
// documented in testdata/golden/README.md.
func normalise(root string, b []byte) []byte {
	s := strings.ReplaceAll(string(b), root, "")
	if luaPortsBack != nil {
		s = luaPortsBack.Replace(s)
	}
	s = tempCfgSuffix.ReplaceAllString(s, "/tmp/nginx/nginx-cfg<random>")
	s = checksumLine.ReplaceAllString(s, "# Configuration checksum: <checksum>")
	s = backlogParam.ReplaceAllString(s, "backlog=<somaxconn>")
	return []byte(s)
}

func collectGoldenArtefacts(t *testing.T, root string, dp *recordingDataPlane) map[string][]byte {
	t.Helper()
	out := collectState(t, root)
	for name, content := range collectCalls(t, root, dp) {
		out[name] = content
	}
	if !bytes.Contains(out["calls.txt"], []byte("/configuration/general ")) {
		out["calls.txt"] = append(out["calls.txt"], "# POST /configuration/general: not sent by the controller (Lua reads lua-cfg.json)\n"...)
	}
	return out
}

// collectState returns what the controller left on disk: nginx.conf,
// lua-cfg.json and files.txt.
func collectState(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}

	nginxConf, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("nginx.conf was not written: %v", err)
	}
	out["nginx.conf"] = normalise(root, nginxConf)

	luaCfg, err := os.ReadFile(luaCfgPath)
	if err != nil {
		t.Fatalf("lua cfg.json was not written: %v", err)
	}
	out["lua-cfg.json"] = prettyJSON(t, normalise(root, luaCfg))

	// Every file the controller left on disk. Content is normalised first so
	// paths under the test root do not change the hash.
	var files []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		content, err := os.ReadFile(path) //nolint:gosec // test-owned temporary directory
		if err != nil {
			return err
		}
		content = normalise(root, content)
		files = append(files, fmt.Sprintf("%s %s size=%d sha256=%x",
			strings.TrimPrefix(path, root), info.Mode().Perm(), len(content), sha256.Sum256(content)))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	out["files.txt"] = []byte(strings.Join(files, "\n") + "\n")

	return out
}

// collectCalls returns calls.txt and the bodies sent to Lua since the last reset.
func collectCalls(t *testing.T, root string, dp *recordingDataPlane) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}

	nginxConf, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("nginx.conf was not written: %v", err)
	}

	dp.mu.Lock()
	defer dp.mu.Unlock()

	// nginx -t must have validated exactly what was then written and reloaded.
	for i, tested := range dp.tested {
		if !bytes.Equal(tested, nginxConf) {
			t.Errorf("content tested with nginx -t (#%d) differs from the written nginx.conf", i+1)
		}
	}

	seen := map[string]int{}
	for _, p := range dp.posts {
		name := "post" + strings.ReplaceAll(p.path, "/", "-") + ".json"
		seen[name]++
		if seen[name] > 1 {
			name = fmt.Sprintf("%s.%d.json", strings.TrimSuffix(name, ".json"), seen[name])
		}
		out[name] = prettyJSON(t, normalise(root, p.body))
	}
	for i, s := range dp.streams {
		name := "stream-configuration.json"
		if i > 0 {
			name = fmt.Sprintf("stream-configuration.%d.json", i+1)
		}
		doc, _, err := splitStreamPayload(s)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = prettyJSON(t, normalise(root, doc))
	}

	var calls bytes.Buffer
	for _, c := range dp.calls {
		fmt.Fprintln(&calls, string(normalise(root, []byte(c))))
	}
	if len(dp.calls) == 0 {
		fmt.Fprintln(&calls, "# nothing sent to NGINX")
	}
	out["calls.txt"] = calls.Bytes()

	return out
}

func prettyJSON(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Indent(&buf, b, "", "  "); err != nil {
		t.Fatalf("invalid JSON %q: %v", b, err)
	}
	buf.WriteByte('\n')
	return buf.Bytes()
}

func compareGolden(t *testing.T, dir string, got map[string][]byte) {
	t.Helper()

	if *updateGolden {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, content := range got {
			//nolint:gosec // golden files are committed, they are not secret
			if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading goldens (run with -update to create them): %v", err)
	}
	want := map[string]bool{}
	for _, e := range entries {
		want[e.Name()] = true
		content, ok := got[e.Name()]
		if !ok {
			t.Errorf("%s: golden exists but nothing was produced", e.Name())
			continue
		}
		expected, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(expected, content) {
			t.Errorf("%s differs from %s:\n%s", e.Name(), dir, firstDiff(expected, content))
		}
	}
	for name := range got {
		if !want[name] {
			t.Errorf("%s: produced but has no golden file in %s", name, dir)
		}
	}
}

// firstDiff shows the first differing line with some context.
func firstDiff(want, got []byte) string {
	wl := strings.Split(string(want), "\n")
	gl := strings.Split(string(got), "\n")
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			return fmt.Sprintf("line %d:\n  want: %q\n  got:  %q", i+1, w, g)
		}
	}
	return "(no line difference; trailing bytes differ)"
}
