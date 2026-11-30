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

// The specs are pending (PDescribe): the framework does not deploy anything for
// them. Switch to framework.IngressNginxDescribe once the split lands.
var _ = ginkgo.PDescribe("[Security] [Split] data plane without Kubernetes API credentials ("+splitPendingReason+")", func() {
	f := framework.NewDefaultFramework("split-security")

	ginkgo.It("the nginx pod has no service account token and cannot use the Kubernetes API", func() {
		assertNoServiceAccountToken(f, f.NginxPod())

		ginkgo.By("getting no access to the Kubernetes API from the nginx pod")
		// The request carries the token at the default path when there is one:
		// today that is the controller's token and listing Ingresses returns
		// 200. Without any token the request is anonymous and must be refused.
		cmd := fmt.Sprintf(`sh -c 'u=https://kubernetes.default.svc/apis/networking.k8s.io/v1/namespaces/%[2]s/ingresses; `+
			`if [ -s %[1]s ]; then wget -q -S -O /dev/null --no-check-certificate --header "Authorization: Bearer $(cat %[1]s)" "$u"; `+
			`else wget -q -S -O /dev/null --no-check-certificate "$u"; fi 2>&1; true'`,
			serviceAccountTokenPath, f.Namespace)
		out, err := f.ExecNginxPod(cmd)
		assert.Nil(ginkgo.GinkgoT(), err)
		status := httpStatusLine.FindStringSubmatch(out)
		if assert.NotNil(ginkgo.GinkgoT(), status, "no HTTP status line in %q", out) {
			assert.Contains(ginkgo.GinkgoT(), []string{"401", "403"}, status[1], "the API server must refuse the request: %q", out)
		}
	})

	ginkgo.It("an agent presenting another IngressController's token or a wrong audience gets no config", func() {
		agentSA := f.NginxPod().Spec.ServiceAccountName
		if agentSA == "" {
			agentSA = "default"
		}

		ginkgo.By("requesting a token for a service account of another IngressController")
		otherSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "other-ingress-controller", Namespace: f.Namespace}}
		_, err := f.KubeClientSet.CoreV1().ServiceAccounts(f.Namespace).Create(context.TODO(), otherSA, metav1.CreateOptions{})
		assert.Nil(ginkgo.GinkgoT(), err)

		otherToken, err := f.KubeClientSet.CoreV1().ServiceAccounts(f.Namespace).CreateToken(context.TODO(), otherSA.Name,
			&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{}}, metav1.CreateOptions{})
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
		// by the split. With it: present each token and expect the control plane
		// to refuse the stream (Unauthenticated / PermissionDenied) and to send no
		// configuration; the agent with its own token must still get one.
		ginkgo.Fail("needs the data plane agent client: " + splitPendingReason)
	})

	ginkgo.It("the admission webhook validation (nginx -t) runs without a Kubernetes token", func() {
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

		ginkgo.By("running nginx -t where no service account token is mounted")
		// The nginx binary that validates the configuration lives in the nginx
		// pod; it must not see a token there.
		assertNoServiceAccountToken(f, f.NginxPod())
	})
})

// httpStatusLine matches the status line wget -S prints, e.g. "  HTTP/1.1 403 Forbidden".
var httpStatusLine = regexp.MustCompile(`(?m)^\s*HTTP/[0-9.]+ (\d{3})\b`)

// jwtLike matches a JSON Web Token (header and payload are base64url JSON objects).
const jwtLike = `eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`

// assertNoServiceAccountToken checks that no service account token reaches the
// pod: not by automount, not by a projected or Secret volume, not by an
// environment variable, and not as a file anywhere in the container.
func assertNoServiceAccountToken(f *framework.Framework, pod *corev1.Pod) {
	ginkgo.By("not mounting a service account token")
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

	for i := range pod.Spec.Volumes {
		v := &pod.Spec.Volumes[i]
		if v.Secret != nil {
			assert.False(ginkgo.GinkgoT(), isTokenSecret(v.Secret.SecretName), "volume %q mounts a service account token Secret", v.Name)
		}
		if v.Projected == nil {
			continue
		}
		for _, src := range v.Projected.Sources {
			assert.Nil(ginkgo.GinkgoT(), src.ServiceAccountToken, "volume %q projects a service account token", v.Name)
			if src.Secret != nil {
				assert.False(ginkgo.GinkgoT(), isTokenSecret(src.Secret.Name), "volume %q projects a service account token Secret", v.Name)
			}
		}
	}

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

	ginkgo.By("finding no token file or variable in the nginx container")
	out, err := f.ExecNginxPod(fmt.Sprintf("sh -c 'test -e %s && echo present || echo absent'", serviceAccountTokenPath))
	assert.Nil(ginkgo.GinkgoT(), err)
	assert.Equal(ginkgo.GinkgoT(), "absent", strings.TrimSpace(out))

	// Token volumes are separate mounts: no -xdev. /proc, /sys and /dev are skipped.
	out, err = f.ExecNginxPod(fmt.Sprintf(`sh -c 'find / \( -path /proc -o -path /sys -o -path /dev \) -prune -o -type f -size -64k `+
		`-exec grep -lE "%[1]s" {} + 2>/dev/null; env | grep -E "=%[1]s" | cut -d= -f1; true'`, jwtLike))
	assert.Nil(ginkgo.GinkgoT(), err)
	assert.Empty(ginkgo.GinkgoT(), strings.TrimSpace(out), "files or variables holding a token")
}
