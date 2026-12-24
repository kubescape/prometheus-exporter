package api

import (
	"context"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"k8s.io/apimachinery/pkg/watch"
)

type StorageClient interface {
	GetVulnerabilitySummaries(context.Context) (*v1beta1.VulnerabilitySummaryList, error)
	GetConfigScanSummaries(context.Context) (*v1beta1.ConfigurationScanSummaryList, error)
}

// WorkloadStorageClient reads the per-workload summaries behind the workload metrics.
type WorkloadStorageClient interface {
	GetVulnerabilityManifestSummaries(context.Context) (*v1beta1.VulnerabilityManifestSummaryList, error)
	WatchVulnerabilityManifestSummaries() (watch.Interface, error)
	GetWorkloadConfigurationScanSummaries(context.Context) (*v1beta1.WorkloadConfigurationScanSummaryList, error)
	WatchWorkloadConfigurationScanSummaries() (watch.Interface, error)
}
