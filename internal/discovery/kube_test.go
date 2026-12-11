package discovery

import (
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// TestPodCIDRs reads spec.podCIDRs, falls back to the singular field an older
// API server may set alone, and fails for a node that does not exist.
func TestPodCIDRs(t *testing.T) {
	k := &Kubernetes{client: fake.NewClientset(
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "dual"},
			Spec: corev1.NodeSpec{PodCIDR: "10.244.0.0/24", PodCIDRs: []string{"10.244.0.0/24", "fd00::/64"}}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "old"}, Spec: corev1.NodeSpec{PodCIDR: "10.244.1.0/24"}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "none"}},
	)}
	for node, want := range map[string][]string{
		"dual": {"10.244.0.0/24", "fd00::/64"},
		"old":  {"10.244.1.0/24"},
		"none": nil,
	} {
		got, err := k.PodCIDRs(node)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("PodCIDRs(%q) = %v, %v; want %v", node, got, err, want)
		}
	}
	if _, err := k.PodCIDRs("gone"); err == nil {
		t.Error("expected an error for a node that does not exist")
	}
}
