package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
)

// workloadClient serves one list per watch, and the test closes the watches.
type workloadClient struct {
	watches chan watch.Interface
	configs chan []v1beta1.WorkloadConfigurationScanSummary
	vulns   chan []v1beta1.VulnerabilityManifestSummary
	denied  atomic.Bool // no watch can be opened
}

func (c *workloadClient) openWatch() (watch.Interface, error) {
	if c.denied.Load() {
		return nil, errors.New("watch is forbidden")
	}
	return <-c.watches, nil
}

func (c *workloadClient) GetVulnerabilityManifestSummaries(context.Context) (*v1beta1.VulnerabilityManifestSummaryList, error) {
	return &v1beta1.VulnerabilityManifestSummaryList{Items: <-c.vulns}, nil
}

func (c *workloadClient) WatchVulnerabilityManifestSummaries() (watch.Interface, error) {
	return c.openWatch()
}

func (c *workloadClient) GetWorkloadConfigurationScanSummaries(context.Context) (*v1beta1.WorkloadConfigurationScanSummaryList, error) {
	return &v1beta1.WorkloadConfigurationScanSummaryList{Items: <-c.configs}, nil
}

func (c *workloadClient) WatchWorkloadConfigurationScanSummaries() (watch.Interface, error) {
	return c.openWatch()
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

// testSummary is a summary of either type. Its name says nothing about its workload.
type testSummary struct {
	name, workload, container string
	critical                  int64
}

func (s testSummary) meta() metav1.ObjectMeta {
	meta := workloadMeta(s.workload)
	meta.Name = s.name
	meta.Labels["kubescape.io/workload-container-name"] = s.container
	return meta
}

func (s testSummary) vuln() v1beta1.VulnerabilityManifestSummary {
	return v1beta1.VulnerabilityManifestSummary{ObjectMeta: s.meta(), Spec: v1beta1.VulnerabilityManifestSummarySpec{
		Severities: v1beta1.SeveritySummary{Critical: v1beta1.VulnerabilityCounters{All: s.critical}}}}
}

func (s testSummary) config() v1beta1.WorkloadConfigurationScanSummary {
	return v1beta1.WorkloadConfigurationScanSummary{ObjectMeta: s.meta(), Spec: v1beta1.WorkloadConfigurationScanSummarySpec{
		Severities: v1beta1.WorkloadConfigurationScanSeveritiesSummary{Critical: s.critical}}}
}

type summaryType struct {
	name   string
	watch  func(*workloadClient)
	list   func(*workloadClient, ...testSummary)
	object func(testSummary) runtime.Object
	sample func(testSummary) string
}

var summaryTypes = []summaryType{{
	name:  "vuln",
	watch: func(c *workloadClient) { watchWorkloadVulnScanSummaries(c) },
	list: func(c *workloadClient, summaries ...testSummary) {
		var items []v1beta1.VulnerabilityManifestSummary
		for _, s := range summaries {
			items = append(items, s.vuln())
		}
		c.vulns <- items
	},
	object: func(s testSummary) runtime.Object { item := s.vuln(); return &item },
	sample: func(s testSummary) string {
		return fmt.Sprintf(`kubescape_vulnerabilities_total_workload_critical{namespace="shop",workload="%s",workload_container_name="%s",workload_kind="deployment"} %d`, s.workload, s.container, s.critical)
	},
}, {
	name:  "config",
	watch: func(c *workloadClient) { watchWorkloadConfigScanSummaries(c) },
	list: func(c *workloadClient, summaries ...testSummary) {
		var items []v1beta1.WorkloadConfigurationScanSummary
		for _, s := range summaries {
			items = append(items, s.config())
		}
		c.configs <- items
	},
	object: func(s testSummary) runtime.Object { item := s.config(); return &item },
	sample: func(s testSummary) string {
		return fmt.Sprintf(`kubescape_controls_total_workload_critical{namespace="shop",workload="%s",workload_kind="deployment"} %d`, s.workload, s.critical)
	},
}}

func forEachSummaryType(t *testing.T, test func(*testing.T, summaryType, *workloadClient)) {
	if !runWithWorkloadMetrics(t) {
		return
	}
	for _, summaries := range summaryTypes {
		t.Run(summaries.name, func(t *testing.T) {
			test(t, summaries, &workloadClient{
				watches: make(chan watch.Interface, 2),
				configs: make(chan []v1beta1.WorkloadConfigurationScanSummary, 2),
				vulns:   make(chan []v1beta1.VulnerabilityManifestSummary, 2),
			})
		})
	}
}

func TestWorkloadMetricsAfterReplacementUnderTheSameName(t *testing.T) {
	forEachSummaryType(t, func(t *testing.T, summaries summaryType, client *workloadClient) {
		first := watch.NewFake()
		client.watches <- first
		client.watches <- watch.NewFake()
		replaced := testSummary{"a", "replaced", "app", 1}
		container := testSummary{"b", "containers", "app", 2}
		shared := testSummary{"c", "shared", "app", 3}
		summaries.list(client, replaced, container, shared)
		go summaries.watch(client)
		waitForSample(t, summaries.sample(replaced), true)

		// while no watch is open "a" and "b" come back with other labels, and "d" takes over the labels of "c"
		replacement := testSummary{"a", "replacement", "app", 4}
		otherContainer := testSummary{"b", "containers", "sidecar", 5}
		newOwner := testSummary{"d", "shared", "app", 6}
		summaries.list(client, replacement, otherContainer, newOwner)
		first.Stop()
		waitForSample(t, summaries.sample(replacement), true)
		waitForSample(t, summaries.sample(otherContainer), true)
		waitForSample(t, summaries.sample(newOwner), true)
		waitForSample(t, summaries.sample(replaced), false)
		waitForSample(t, summaries.sample(container), false)
	})
}

func TestWorkloadMetricsWhenTheWatchCannotBeOpened(t *testing.T) {
	forEachSummaryType(t, func(t *testing.T, summaries summaryType, client *workloadClient) {
		client.denied.Store(true)
		before := testSummary{"a", "before-watch", "app", 1}
		summaries.list(client, before)
		go summaries.watch(client)
		waitForSample(t, summaries.sample(before), true)

		// once a watch opens, the list is read again and events arrive
		watcher := watch.NewFake()
		client.watches <- watcher
		client.denied.Store(false)
		after := testSummary{"b", "after-watch", "app", 2}
		go func() {
			for {
				summaries.list(client, after)
			}
		}()
		waitForSample(t, summaries.sample(after), true)
		waitForSample(t, summaries.sample(before), false)
		event := testSummary{"c", "event", "app", 3}
		go watcher.Add(summaries.object(event))
		waitForSample(t, summaries.sample(event), true)
	})
}

func TestWorkloadMetricsWithEventsBufferedBeforeTheList(t *testing.T) {
	forEachSummaryType(t, func(t *testing.T, summaries summaryType, client *workloadClient) {
		first, second := watch.NewFake(), watch.NewFakeWithChanSize(10, true)
		client.watches <- first
		moved := testSummary{"a", "moved-from", "app", 1}
		oldOwner := testSummary{"b", "handed-over", "app", 2}
		summaries.list(client, moved, oldOwner)
		go summaries.watch(client)
		waitForSample(t, summaries.sample(moved), true)

		// the new watch must be open before the list is read: the list is still blocked here
		first.Stop()
		client.watches <- second
		for deadline := time.Now().Add(10 * time.Second); len(client.watches) > 0; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the list was read before the watch was open")
			}
		}

		// events from before the list, which already holds their result, and one from after it
		stale := testSummary{"a", "stale", "app", 3}
		movedTo := testSummary{"a", "moved-to", "app", 4}
		newOwner := testSummary{"c", "handed-over", "app", 5}
		late := testSummary{"d", "late", "app", 6}
		second.Modify(summaries.object(stale))
		second.Modify(summaries.object(movedTo))
		second.Add(summaries.object(newOwner))
		second.Delete(summaries.object(oldOwner))
		second.Add(summaries.object(late))
		summaries.list(client, movedTo, newOwner)

		waitForSample(t, summaries.sample(late), true)
		waitForSample(t, summaries.sample(movedTo), true)
		waitForSample(t, summaries.sample(newOwner), true)
		waitForSample(t, summaries.sample(moved), false)
		waitForSample(t, summaries.sample(stale), false)
	})
}
