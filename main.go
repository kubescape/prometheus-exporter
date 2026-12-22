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
	known := make(map[string]*v1beta1.VulnerabilityManifestSummary)
	if err := backoff.RetryNotify(func() error {
		watcher, err := storageClient.WatchVulnerabilityManifestSummaries()
		if err != nil {
			return fmt.Errorf("creating watcher: %s", err)
		}
		defer watcher.Stop()
		// A new watch does not replay what changed while the last one was closed,
		// so read the full list each time. The watch is open first to leave no gap.
		if err := handleWorkloadVulnScanSummaries(storageClient, known); err != nil {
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
				known[objectKey(item)] = item
				metrics.ProcessVulnWorkloadMetrics(&v1beta1.VulnerabilityManifestSummaryList{
					Items: []v1beta1.VulnerabilityManifestSummary{*item},
				})
			}

			if event.Type == watch.Deleted {
				delete(known, objectKey(item))
				metrics.DeleteVulnWorkloadMetric(item)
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
	known := make(map[string]*v1beta1.WorkloadConfigurationScanSummary)
	if err := backoff.RetryNotify(func() error {
		watcher, err := storageClient.WatchWorkloadConfigurationScanSummaries()
		if err != nil {
			return fmt.Errorf("creating watcher: %s", err)
		}
		defer watcher.Stop()
		// A new watch does not replay what changed while the last one was closed,
		// so read the full list each time. The watch is open first to leave no gap.
		if err := handleWorkloadConfigScanSummaries(storageClient, known); err != nil {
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
				known[objectKey(item)] = item
				metrics.ProcessConfigscanWorkloadMetrics(&v1beta1.WorkloadConfigurationScanSummaryList{
					Items: []v1beta1.WorkloadConfigurationScanSummary{*item},
				})
			}

			if event.Type == watch.Deleted {
				delete(known, objectKey(item))
				metrics.DeleteConfigscanWorkloadMetric(item)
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

func handleWorkloadConfigScanSummaries(storageClient api.WorkloadStorageClient, known map[string]*v1beta1.WorkloadConfigurationScanSummary) error {
	summaries, err := storageClient.GetWorkloadConfigurationScanSummaries(context.Background())
	if err != nil {
		return fmt.Errorf("listing workload configuration scan summaries: %w", err)
	}
	replaceKnown(known, summaries.Items, metrics.DeleteConfigscanWorkloadMetric)
	metrics.ProcessConfigscanWorkloadMetrics(summaries)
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

func handleWorkloadVulnScanSummaries(storageClient api.WorkloadStorageClient, known map[string]*v1beta1.VulnerabilityManifestSummary) error {
	summaries, err := storageClient.GetVulnerabilityManifestSummaries(context.Background())
	if err != nil {
		return fmt.Errorf("listing vulnerability manifest summaries: %w", err)
	}
	replaceKnown(known, summaries.Items, metrics.DeleteVulnWorkloadMetric)
	metrics.ProcessVulnWorkloadMetrics(summaries)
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

// replaceKnown makes known match the complete list items, and deletes the metrics
// of the objects that are no longer in it.
func replaceKnown[T any, PT interface {
	*T
	metav1.Object
}](known map[string]PT, items []T, deleteMetric func(PT)) {
	listed := make(map[string]PT, len(items))
	for i := range items {
		item := PT(&items[i])
		listed[objectKey(item)] = item
	}
	for key, item := range known {
		if _, present := listed[key]; !present {
			deleteMetric(item)
			delete(known, key)
		}
	}
	for key, item := range listed {
		known[key] = item
	}
}

func InfiniteBackOff() backoff.BackOff {
	b := backoff.NewExponentialBackOff()
	// never stop retrying (unless PermanentError is returned)
	b.MaxElapsedTime = 0
	return b
}
