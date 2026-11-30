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
	"strings"

	"github.com/onsi/ginkgo/v2"
	"github.com/stretchr/testify/assert"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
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

	ginkgo.It("the nginx pod has no service account token and its API calls are rejected", func() {
		pod := f.NginxPod()

		ginkgo.By("not mounting a service account token")
		assert.NotNil(ginkgo.GinkgoT(), pod.Spec.AutomountServiceAccountToken, "automountServiceAccountToken must be set explicitly")
		assert.False(ginkgo.GinkgoT(), *pod.Spec.AutomountServiceAccountToken, "automountServiceAccountToken must be false")
		for i := range pod.Spec.Volumes {
			assert.False(ginkgo.GinkgoT(), isServiceAccountTokenVolume(&pod.Spec.Volumes[i]),
				"volume %q projects a service account token", pod.Spec.Volumes[i].Name)
		}

		out, err := f.ExecNginxPod(fmt.Sprintf("sh -c 'test -e %s && echo present || echo absent'", serviceAccountTokenPath))
		assert.Nil(ginkgo.GinkgoT(), err)
		assert.Equal(ginkgo.GinkgoT(), "absent", strings.TrimSpace(out))

		ginkgo.By("getting no access to the Kubernetes API from the nginx pod")
		// Anonymous requests must not read anything the controller can read.
		cmd := fmt.Sprintf("sh -c 'wget -q -S -O- --no-check-certificate https://kubernetes.default.svc/api/v1/namespaces/%s/secrets 2>&1 || true'", f.Namespace)
		out, err = f.ExecNginxPod(cmd)
		assert.Nil(ginkgo.GinkgoT(), err)
		assert.NotContains(ginkgo.GinkgoT(), out, "200 OK", "the nginx pod must not be able to list Secrets")
		assert.Regexp(ginkgo.GinkgoT(), `40[13]`, out, "the API server must reject the request")
	})

	ginkgo.It("an agent presenting another IngressController's token or a wrong audience gets no config", func() {
		ginkgo.By("requesting a token for a service account of another IngressController")
		otherSA := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "other-ingress-controller", Namespace: f.Namespace}}
		_, err := f.KubeClientSet.CoreV1().ServiceAccounts(f.Namespace).Create(context.TODO(), otherSA, metav1.CreateOptions{})
		assert.Nil(ginkgo.GinkgoT(), err)

		otherToken, err := f.KubeClientSet.CoreV1().ServiceAccounts(f.Namespace).CreateToken(context.TODO(), otherSA.Name,
			&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{}}, metav1.CreateOptions{})
		assert.Nil(ginkgo.GinkgoT(), err)
		assert.NotEmpty(ginkgo.GinkgoT(), otherToken.Status.Token)

		ginkgo.By("requesting a token with a wrong audience")
		wrongAudience, err := f.KubeClientSet.CoreV1().ServiceAccounts(f.Namespace).CreateToken(context.TODO(), otherSA.Name,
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
		out, err := f.ExecNginxPod(fmt.Sprintf("sh -c 'test -e %s && echo present || echo absent'", serviceAccountTokenPath))
		assert.Nil(ginkgo.GinkgoT(), err)
		assert.Equal(ginkgo.GinkgoT(), "absent", strings.TrimSpace(out))
	})
})

func isServiceAccountTokenVolume(v *corev1.Volume) bool {
	if v.Projected == nil {
		return false
	}
	for _, s := range v.Projected.Sources {
		if s.ServiceAccountToken != nil {
			return true
		}
	}
	return false
}
