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

package security

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/onsi/ginkgo/v2"
	"github.com/stretchr/testify/assert"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"k8s.io/ingress-nginx/test/e2e/framework"
)

// splitPendingReason is why the specs below are pending: they describe the
// security properties of the control/data plane split (controller with the
// Kubernetes API credentials in a platform namespace, NGINX + Lua + an agent
// without any Kubernetes API token, configuration over gRPC/mTLS). They are
// written before the split and are enabled by it.
const splitPendingReason = "enabled by the control/data plane split"

const serviceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token" //nolint:gosec // a path, not a credential

// agentTokenAudience is the contract these specs pin for the agent's identity:
// the only service account token the nginx pod may hold is a projected one
// bound to this audience. The agent presents it to the control plane; the
// Kubernetes API server does not accept the audience, so it is no API
// credential. If the agent authenticates by its mTLS client certificate alone
// instead, drop the exception in assertNoKubernetesAPICredentials and the token
// steps of the agent spec.
const agentTokenAudience = "ingress-nginx-control-plane" //nolint:gosec // an audience name, not a credential

const ingressesAPIPath = "https://kubernetes.default.svc/apis/networking.k8s.io/v1/namespaces/%s/ingresses"

// The specs are pending (PDescribe): the framework does not deploy anything for
// them. Switch to framework.IngressNginxDescribe once the split lands.
var _ = ginkgo.PDescribe("[Security] [Split] data plane without Kubernetes API credentials ("+splitPendingReason+")", func() {
	f := framework.NewDefaultFramework("split-security")

	ginkgo.It("the nginx pod holds no Kubernetes API token and cannot use the Kubernetes API", func() {
		agentTokens := assertNoKubernetesAPICredentials(f, f.NginxPod())

		ginkgo.By("getting no access to the Kubernetes API from the nginx pod")
		// The request carries the token at the default path when there is one:
		// today that is the controller's token and listing Ingresses returns
		// 200. Without any token the request is anonymous and must be refused.
		status, out := apiStatusFromNginxPod(f, fmt.Sprintf(`if [ -s %[1]s ]; then wget -q -S -O /dev/null --no-check-certificate `+
			`--header "Authorization: Bearer $(cat %[1]s)" "$u"; else wget -q -S -O /dev/null --no-check-certificate "$u"; fi`, serviceAccountTokenPath))
		assert.Contains(ginkgo.GinkgoT(), []string{"401", "403"}, status, "the API server must refuse the request: %q", out)

		ginkgo.By("getting no access to the Kubernetes API with the agent's token")
		// The audience of the agent's token is not one the API server accepts:
		// authentication itself fails.
		for _, tokenPath := range agentTokens {
			status, out := apiStatusFromNginxPod(f, fmt.Sprintf(`wget -q -S -O /dev/null --no-check-certificate `+
				`--header "Authorization: Bearer $(cat %s)" "$u"`, tokenPath))
			assert.Equal(ginkgo.GinkgoT(), "401", status, "the API server must not accept the agent token %s: %q", tokenPath, out)
		}
	})

	ginkgo.It("an agent presenting another IngressController's token or a wrong audience gets no config", func() {
		agentSA := f.NginxPod().Spec.ServiceAccountName
		if agentSA == "" {
			agentSA = "default"
		}

		ginkgo.By("requesting a token with the agent audience for the agent's own service account")
		// What the agent presents (see agentTokenAudience): the control plane
		// must answer it with a configuration.
		ownToken, err := f.KubeClientSet.CoreV1().ServiceAccounts(f.Namespace).CreateToken(context.TODO(), agentSA,
			&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{Audiences: []string{agentTokenAudience}}}, metav1.CreateOptions{})
		assert.Nil(ginkgo.GinkgoT(), err)
		assert.NotEmpty(ginkgo.GinkgoT(), ownToken.Status.Token)

		ginkgo.By("requesting a token with the agent audience for a service account of another IngressController")
		// Same audience as the agent, only the identity differs.
		otherSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "other-ingress-controller", Namespace: f.Namespace}}
		_, err = f.KubeClientSet.CoreV1().ServiceAccounts(f.Namespace).Create(context.TODO(), otherSA, metav1.CreateOptions{})
		assert.Nil(ginkgo.GinkgoT(), err)

		otherToken, err := f.KubeClientSet.CoreV1().ServiceAccounts(f.Namespace).CreateToken(context.TODO(), otherSA.Name,
			&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{Audiences: []string{agentTokenAudience}}}, metav1.CreateOptions{})
		assert.Nil(ginkgo.GinkgoT(), err)
		assert.NotEmpty(ginkgo.GinkgoT(), otherToken.Status.Token)

		ginkgo.By("requesting a token with a wrong audience for the agent's own service account")
		// Same identity as the agent, only the audience differs: a refusal can
		// only come from the audience check.
		wrongAudience, err := f.KubeClientSet.CoreV1().ServiceAccounts(f.Namespace).CreateToken(context.TODO(), agentSA,
			&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{Audiences: []string{"not-ingress-nginx"}}}, metav1.CreateOptions{})
		assert.Nil(ginkgo.GinkgoT(), err)
		assert.NotEmpty(ginkgo.GinkgoT(), wrongAudience.Status.Token)

		// The data plane client (agent -> control plane over gRPC/mTLS) is added
		// by the split. With it: present the other IngressController's token and
		// the wrong-audience token and expect the control plane to refuse the
		// stream (Unauthenticated / PermissionDenied) and to send no
		// configuration; with ownToken the agent must still get one.
		ginkgo.Fail("needs the data plane agent client: " + splitPendingReason)
	})

	ginkgo.It("the admission webhook validation (nginx -t) runs without a Kubernetes API token", func() {
		disableSnippet := f.AllowSnippetConfiguration()
		defer disableSnippet()

		ginkgo.By("rejecting an Ingress that nginx -t refuses")
		annotations := map[string]string{
			"nginx.ingress.kubernetes.io/configuration-snippet": "something invalid;",
		}
		ing := framework.NewSingleIngress("split-admission", "/", "split-admission.foo.com", f.Namespace, framework.EchoService, 80, annotations)
		_, err := f.KubeClientSet.NetworkingV1().Ingresses(f.Namespace).Create(context.TODO(), ing, metav1.CreateOptions{})
		if assert.NotNil(ginkgo.GinkgoT(), err, "creating an Ingress that fails nginx -t must be rejected") {
			assert.Contains(ginkgo.GinkgoT(), err.Error(), "[emerg]", "the rejection must come from nginx -t")
		}

		ginkgo.By("running nginx -t where no Kubernetes API token is mounted")
		// The nginx binary that validates the configuration lives in the nginx
		// pod; it must not see an API token there.
		assertNoKubernetesAPICredentials(f, f.NginxPod())
	})
})

// httpStatusLine matches the status line wget -S prints, e.g. "  HTTP/1.1 403 Forbidden".
var httpStatusLine = regexp.MustCompile(`(?m)^\s*HTTP/[0-9.]+ (\d{3})\b`)

// jwtLike matches a JSON Web Token (header and payload are base64url JSON objects).
const jwtLike = `eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`

// apiStatusFromNginxPod runs request (a shell snippet that calls wget -S on
// "$u", the Ingresses of the test namespace) in the nginx container and returns
// the HTTP status code the API server answered with.
func apiStatusFromNginxPod(f *framework.Framework, request string) (status, out string) {
	cmd := fmt.Sprintf(`sh -c 'u=%s; { %s; } 2>&1; true'`, fmt.Sprintf(ingressesAPIPath, f.Namespace), request)
	out, err := f.ExecNginxPod(cmd)
	assert.Nil(ginkgo.GinkgoT(), err)
	m := httpStatusLine.FindStringSubmatch(out)
	if !assert.NotNil(ginkgo.GinkgoT(), m, "no HTTP status line in %q", out) {
		return "", out
	}
	return m[1], out
}

// assertNoKubernetesAPICredentials checks that no service account token usable
// against the Kubernetes API reaches the pod: not by automount, not by a
// projected or Secret volume, not by an environment variable, and not as a file
// anywhere in the nginx container. The one exception is a projected token for
// agentTokenAudience; it returns the paths of those tokens in the nginx
// container.
func assertNoKubernetesAPICredentials(f *framework.Framework, pod *corev1.Pod) []string {
	ginkgo.By("not mounting a Kubernetes API token")
	assert.NotNil(ginkgo.GinkgoT(), pod.Spec.AutomountServiceAccountToken, "automountServiceAccountToken must be set explicitly")
	if pod.Spec.AutomountServiceAccountToken != nil {
		assert.False(ginkgo.GinkgoT(), *pod.Spec.AutomountServiceAccountToken, "automountServiceAccountToken must be false")
	}

	isTokenSecret := func(name string) bool {
		s, err := f.KubeClientSet.CoreV1().Secrets(pod.Namespace).Get(context.TODO(), name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return false
		}
		assert.Nil(ginkgo.GinkgoT(), err, "reading Secret %q", name)
		return s != nil && s.Type == corev1.SecretTypeServiceAccountToken
	}

	mountPaths := map[string]string{}
	for i := range pod.Spec.Containers {
		c := &pod.Spec.Containers[i]
		if c.Name != framework.NginxContainer {
			continue
		}
		for _, m := range c.VolumeMounts {
			mountPaths[m.Name] = m.MountPath
		}
	}

	var agentTokens, agentTokenDirs []string
	agentTokenSources := 0
	for i := range pod.Spec.Volumes {
		v := &pod.Spec.Volumes[i]
		if v.Secret != nil {
			assert.False(ginkgo.GinkgoT(), isTokenSecret(v.Secret.SecretName), "volume %q mounts a service account token Secret", v.Name)
		}
		if v.Projected == nil {
			continue
		}
		for _, src := range v.Projected.Sources {
			if t := src.ServiceAccountToken; t != nil {
				// An empty audience means the API server's own.
				if !assert.Equal(ginkgo.GinkgoT(), agentTokenAudience, t.Audience,
					"volume %q projects a service account token for another audience than the agent's", v.Name) {
					continue
				}
				agentTokenSources++
				if dir, ok := mountPaths[v.Name]; ok {
					agentTokens = append(agentTokens, path.Join(dir, t.Path))
					agentTokenDirs = append(agentTokenDirs, dir)
				}
			}
			if src.Secret != nil {
				assert.False(ginkgo.GinkgoT(), isTokenSecret(src.Secret.Name), "volume %q projects a service account token Secret", v.Name)
			}
		}
	}
	assert.LessOrEqual(ginkgo.GinkgoT(), agentTokenSources, 1, "at most one projected token for the agent audience")

	containers := append(append([]corev1.Container{}, pod.Spec.InitContainers...), pod.Spec.Containers...)
	for i := range containers {
		c := &containers[i]
		for _, env := range c.Env {
			if env.ValueFrom != nil && env.ValueFrom.SecretKeyRef != nil {
				assert.False(ginkgo.GinkgoT(), isTokenSecret(env.ValueFrom.SecretKeyRef.Name),
					"container %q: env %q comes from a service account token Secret", c.Name, env.Name)
			}
		}
		for _, src := range c.EnvFrom {
			if src.SecretRef != nil {
				assert.False(ginkgo.GinkgoT(), isTokenSecret(src.SecretRef.Name),
					"container %q: envFrom a service account token Secret", c.Name)
			}
		}
	}

	ginkgo.By("finding no other token file or variable in the nginx container")
	out, err := f.ExecNginxPod(fmt.Sprintf("sh -c 'test -e %s && echo present || echo absent'", serviceAccountTokenPath))
	assert.Nil(ginkgo.GinkgoT(), err)
	assert.Equal(ginkgo.GinkgoT(), "absent", strings.TrimSpace(out))

	// Token volumes are separate mounts: no -xdev. /proc, /sys, /dev and the
	// agent token volume are skipped.
	out, err = f.ExecNginxPod(fmt.Sprintf(`sh -c 'find / \( %s \) -prune -o -type f -size -64k `+
		`-exec grep -lE "%s" {} + 2>/dev/null; env | grep -E "=%[2]s" | cut -d= -f1; true'`, findPrune(agentTokenDirs), jwtLike))
	assert.Nil(ginkgo.GinkgoT(), err)
	assert.Empty(ginkgo.GinkgoT(), strings.TrimSpace(out), "files or variables holding a token")

	return agentTokens
}

// findPrune builds the find expression for the directories the token search
// skips. A mount below a symlinked directory (/var/run -> /run in the image)
// is found under its resolved path, so both are skipped.
func findPrune(extra []string) string {
	expr := make([]string, 0, 3+2*len(extra))
	expr = append(expr, "-path /proc", "-path /sys", "-path /dev")
	for _, d := range extra {
		expr = append(expr, "-path "+d, `-path "$(readlink -f `+d+`)"`)
	}
	return strings.Join(expr, " -o ")
}
