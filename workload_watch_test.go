package main

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
)

// workloadClient serves one list per watch, and the test closes the watches.
type workloadClient struct {
	watches chan watch.Interface
	configs chan []v1beta1.WorkloadConfigurationScanSummary
	vulns   chan []v1beta1.VulnerabilityManifestSummary
}

func (c *workloadClient) GetVulnerabilityManifestSummaries(context.Context) (*v1beta1.VulnerabilityManifestSummaryList, error) {
	return &v1beta1.VulnerabilityManifestSummaryList{Items: <-c.vulns}, nil
}

func (c *workloadClient) WatchVulnerabilityManifestSummaries() (watch.Interface, error) {
	return <-c.watches, nil
}

func (c *workloadClient) GetWorkloadConfigurationScanSummaries(context.Context) (*v1beta1.WorkloadConfigurationScanSummaryList, error) {
	return &v1beta1.WorkloadConfigurationScanSummaryList{Items: <-c.configs}, nil
}

func (c *workloadClient) WatchWorkloadConfigurationScanSummaries() (watch.Interface, error) {
	return <-c.watches, nil
}

func workloadMeta(name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Namespace: "shop", Name: name, Labels: map[string]string{
		"kubescape.io/workload-namespace":      "shop",
		"kubescape.io/workload-name":           name,
		"kubescape.io/workload-kind":           "Deployment",
		"kubescape.io/workload-container-name": "app",
	}}
}

func waitForSample(t *testing.T, sample string, want bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for exposedSample(t, sample) != want {
		if time.Now().After(deadline) {
			t.Errorf("sample %s: exposed=%t, want %t", sample, !want, want)
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The workload metrics are registered at package init, only with ENABLE_WORKLOAD_METRICS=true.
func runWithWorkloadMetrics(t *testing.T) bool {
	t.Helper()
	if os.Getenv("ENABLE_WORKLOAD_METRICS") == "true" {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), "ENABLE_WORKLOAD_METRICS=true")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return false
}

func TestWorkloadVulnMetricsAfterWatchReconnect(t *testing.T) {
	if !runWithWorkloadMetrics(t) {
		return
	}
	client := &workloadClient{watches: make(chan watch.Interface, 2), vulns: make(chan []v1beta1.VulnerabilityManifestSummary, 2)}
	first, second := watch.NewFake(), watch.NewFake()
	client.watches <- first
	client.watches <- second
	client.vulns <- []v1beta1.VulnerabilityManifestSummary{{ObjectMeta: workloadMeta("removed")}, {ObjectMeta: workloadMeta("kept")}}
	sample := func(name string) string {
		return `kubescape_vulnerabilities_total_workload_critical{namespace="shop",workload="` + name + `",workload_container_name="app",workload_kind="deployment"}`
	}

	go watchWorkloadVulnScanSummaries(client)
	waitForSample(t, sample("removed"), true)

	// "removed" goes away and "added" appears while no watch is open
	client.vulns <- []v1beta1.VulnerabilityManifestSummary{{ObjectMeta: workloadMeta("kept")}, {ObjectMeta: workloadMeta("added")}}
	first.Stop()
	waitForSample(t, sample("added"), true)
	waitForSample(t, sample("removed"), false)
	waitForSample(t, sample("kept"), true)
}

func TestWorkloadConfigMetricsAfterWatchReconnect(t *testing.T) {
	if !runWithWorkloadMetrics(t) {
		return
	}
	client := &workloadClient{watches: make(chan watch.Interface, 2), configs: make(chan []v1beta1.WorkloadConfigurationScanSummary, 2)}
	first, second := watch.NewFake(), watch.NewFake()
	client.watches <- first
	client.watches <- second
	client.configs <- []v1beta1.WorkloadConfigurationScanSummary{{ObjectMeta: workloadMeta("removed")}, {ObjectMeta: workloadMeta("kept")}}
	sample := func(name string) string {
		return `kubescape_controls_total_workload_critical{namespace="shop",workload="` + name + `",workload_kind="deployment"}`
	}

	go watchWorkloadConfigScanSummaries(client)
	waitForSample(t, sample("removed"), true)

	client.configs <- []v1beta1.WorkloadConfigurationScanSummary{{ObjectMeta: workloadMeta("kept")}, {ObjectMeta: workloadMeta("added")}}
	first.Stop()
	waitForSample(t, sample("added"), true)
	waitForSample(t, sample("removed"), false)
	waitForSample(t, sample("kept"), true)
}
