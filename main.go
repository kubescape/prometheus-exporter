package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/prometheus-exporter/api"
	"github.com/kubescape/prometheus-exporter/metrics"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
)

var errWatchClosed = errors.New("watch channel closed")

func main() {

	storageClient := api.NewStorageClient()

	// Start Prometheus HTTP server
	go func() {
		http.Handle("/metrics", promhttp.Handler())
		logger.L().Info("prometheus metrics server started", helpers.Int("port", 8080), helpers.String("path", "/metrics"))
		logger.L().Fatal(http.ListenAndServe(":8080", nil).Error())
	}()

	if os.Getenv("ENABLE_WORKLOAD_METRICS") == "true" {
		go watchWorkloadConfigScanSummaries(storageClient)
		go watchWorkloadVulnScanSummaries(storageClient)
	}

	interval := os.Getenv("PROMETHEUS_REFRESH_INTERVAL")
	refreshInterval, err := time.ParseDuration(interval)
	if err != nil {
		logger.L().Warning("failed to get refresh interval, using default 120s", helpers.Error(err))
		refreshInterval = 10 * time.Second
	}

	// monitor the severities in objects (no watch available)
	for {
		handleConfigScanSummaries(storageClient)
		handleVulnScanSummaries(storageClient)

		time.Sleep(refreshInterval)
	}

}

func watchWorkloadVulnScanSummaries(storageClient api.WorkloadStorageClient) {
	known := newWorkloadObjects(metrics.VulnWorkloadLabels, metrics.DeleteVulnWorkloadMetric, func(items []v1beta1.VulnerabilityManifestSummary) {
		metrics.ProcessVulnWorkloadMetrics(&v1beta1.VulnerabilityManifestSummaryList{Items: items})
	})
	if err := backoff.RetryNotify(func() error {
		watcher, watchErr := storageClient.WatchVulnerabilityManifestSummaries()
		if watchErr != nil {
			watchErr = fmt.Errorf("creating watcher: %w", watchErr)
		} else {
			defer watcher.Stop()
		}
		// A new watch does not replay what changed while the last one was closed,
		// so read the full list each time. The watch is open first to leave no gap.
		// Without a watch the list still gives the metrics, until the next try.
		if err := errors.Join(watchErr, handleWorkloadVulnScanSummaries(storageClient, known)); err != nil {
			return err
		}
		for {
			event, chanActive := <-watcher.ResultChan()
			if !chanActive {
				return errWatchClosed
			}
			if event.Type == watch.Error {
				return fmt.Errorf("watch error: %s", event.Object)
			}
			item, ok := event.Object.(*v1beta1.VulnerabilityManifestSummary)
			if !ok {
				logger.L().Warning("received unknown object", helpers.Interface("object", event.Object))
				continue
			}
			logger.L().Debug("received event", helpers.Interface("event", event), helpers.String("name", item.Name))
			if event.Type == watch.Added || event.Type == watch.Modified {
				known.set(item)
			}

			if event.Type == watch.Deleted {
				known.delete(item)
			}
		}
	}, InfiniteBackOff(), func(err error, duration time.Duration) {
		if !errors.Is(err, errWatchClosed) {
			logger.L().Warning("error watching workload vulnerability scan summaries", helpers.Error(err), helpers.String("retry-after", duration.String()))
		} else {
			logger.L().Debug("error watching workload vulnerability scan summaries", helpers.Error(err), helpers.String("retry-after", duration.String()))
		}
	}); err != nil {
		logger.L().Fatal("failed watching workload vulnerability scan summaries", helpers.Error(err))
	}
}

func watchWorkloadConfigScanSummaries(storageClient api.WorkloadStorageClient) {
	known := newWorkloadObjects(metrics.ConfigscanWorkloadLabels, metrics.DeleteConfigscanWorkloadMetric, func(items []v1beta1.WorkloadConfigurationScanSummary) {
		metrics.ProcessConfigscanWorkloadMetrics(&v1beta1.WorkloadConfigurationScanSummaryList{Items: items})
	})
	if err := backoff.RetryNotify(func() error {
		watcher, watchErr := storageClient.WatchWorkloadConfigurationScanSummaries()
		if watchErr != nil {
			watchErr = fmt.Errorf("creating watcher: %w", watchErr)
		} else {
			defer watcher.Stop()
		}
		// A new watch does not replay what changed while the last one was closed,
		// so read the full list each time. The watch is open first to leave no gap.
		// Without a watch the list still gives the metrics, until the next try.
		if err := errors.Join(watchErr, handleWorkloadConfigScanSummaries(storageClient, known)); err != nil {
			return err
		}
		for {
			event, chanActive := <-watcher.ResultChan()
			if !chanActive {
				return errWatchClosed
			}
			if event.Type == watch.Error {
				return fmt.Errorf("watch error: %s", event.Object)
			}
			item, ok := event.Object.(*v1beta1.WorkloadConfigurationScanSummary)
			if !ok {
				logger.L().Warning("received unknown object", helpers.Interface("object", event.Object))
				continue
			}
			logger.L().Debug("received event", helpers.Interface("event", event), helpers.String("name", item.Name))
			if event.Type == watch.Added || event.Type == watch.Modified {
				known.set(item)
			}

			if event.Type == watch.Deleted {
				known.delete(item)
			}
		}
	}, InfiniteBackOff(), func(err error, duration time.Duration) {
		if !errors.Is(err, errWatchClosed) {
			logger.L().Warning("error watching workload configuration scan summaries", helpers.Error(err), helpers.String("retry-after", duration.String()))
		} else {
			logger.L().Debug("error watching workload configuration scan summaries", helpers.Error(err), helpers.String("retry-after", duration.String()))
		}
	}); err != nil {
		logger.L().Fatal("failed watching workload configuration scan summaries", helpers.Error(err))
	}
}

func handleWorkloadConfigScanSummaries(storageClient api.WorkloadStorageClient, known *workloadObjects[v1beta1.WorkloadConfigurationScanSummary, *v1beta1.WorkloadConfigurationScanSummary, [3]string]) error {
	summaries, err := storageClient.GetWorkloadConfigurationScanSummaries(context.Background())
	if err != nil {
		return fmt.Errorf("listing workload configuration scan summaries: %w", err)
	}
	known.replace(summaries.Items)
	return nil
}

func handleConfigScanSummaries(storageClient api.StorageClient) {
	configScanSummaries, err := storageClient.GetConfigScanSummaries(context.Background())
	if err != nil {
		logger.L().Warning("failed getting configuration scan summaries", helpers.Error(err))
		return
	}

	metrics.ProcessConfigscanClusterMetrics(configScanSummaries)
	metrics.ProcessConfigscanNamespaceMetrics(configScanSummaries)
}

func handleWorkloadVulnScanSummaries(storageClient api.WorkloadStorageClient, known *workloadObjects[v1beta1.VulnerabilityManifestSummary, *v1beta1.VulnerabilityManifestSummary, [4]string]) error {
	summaries, err := storageClient.GetVulnerabilityManifestSummaries(context.Background())
	if err != nil {
		return fmt.Errorf("listing vulnerability manifest summaries: %w", err)
	}
	known.replace(summaries.Items)
	return nil
}

func handleVulnScanSummaries(storageClient api.StorageClient) {
	vulnScanSummaries, err := storageClient.GetVulnerabilitySummaries(context.Background())
	if err != nil {
		logger.L().Warning("failed getting vulnerability scan summaries", helpers.Error(err))
		return
	}

	metrics.ProcessVulnNamespaceMetrics(vulnScanSummaries)
	metrics.ProcessVulnClusterMetrics(vulnScanSummaries)
}

func objectKey(obj metav1.Object) string {
	return obj.GetNamespace() + "/" + obj.GetName()
}

type objectPointer[T any] interface {
	*T
	metav1.Object
}

// workloadObjects holds the objects behind the workload metrics. The labels of a
// metric come from the labels of the object, not from its name: an object can get
// other ones, and two objects can share them.
type workloadObjects[T any, PT objectPointer[T], L comparable] struct {
	items         map[string]PT
	labels        func(PT) L
	deleteMetrics func(PT)
	setMetrics    func([]T)
}

func newWorkloadObjects[T any, PT objectPointer[T], L comparable](labels func(PT) L, deleteMetrics func(PT), setMetrics func([]T)) *workloadObjects[T, PT, L] {
	return &workloadObjects[T, PT, L]{items: make(map[string]PT), labels: labels, deleteMetrics: deleteMetrics, setMetrics: setMetrics}
}

// replace takes the complete list, and deletes the metrics that no object in it has.
func (o *workloadObjects[T, PT, L]) replace(items []T) {
	previous := o.items
	o.items = make(map[string]PT, len(items))
	listed := make(map[L]struct{}, len(items))
	for i := range items {
		item := PT(&items[i])
		o.items[objectKey(item)] = item
		listed[o.labels(item)] = struct{}{}
	}
	for _, item := range previous {
		if _, present := listed[o.labels(item)]; !present {
			o.deleteMetrics(item)
		}
	}
	o.setMetrics(items)
}

func (o *workloadObjects[T, PT, L]) set(item PT) {
	previous := o.items[objectKey(item)]
	o.items[objectKey(item)] = item
	if previous != nil && o.labels(previous) != o.labels(item) {
		o.release(previous)
	}
	o.setMetrics([]T{*item})
}

func (o *workloadObjects[T, PT, L]) delete(item PT) {
	previous := o.items[objectKey(item)]
	delete(o.items, objectKey(item))
	if previous != nil && o.labels(previous) != o.labels(item) {
		o.release(previous)
	}
	o.release(item)
}

// release deletes the metrics of item, or gives them back to another object with the same labels.
func (o *workloadObjects[T, PT, L]) release(item PT) {
	for _, other := range o.items {
		if o.labels(other) == o.labels(item) {
			o.setMetrics([]T{*other})
			return
		}
	}
	o.deleteMetrics(item)
}

func InfiniteBackOff() backoff.BackOff {
	b := backoff.NewExponentialBackOff()
	// never stop retrying (unless PermanentError is returned)
	b.MaxElapsedTime = 0
	return b
}
