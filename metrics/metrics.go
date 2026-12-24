package metrics

import (
	"os"
	"strings"
	"sync"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/prometheus/client_golang/prometheus"
)

var (
	configNamespaceMu    sync.Mutex
	configNamespaceNames = make(map[string]struct{})
	vulnNamespaceMu      sync.Mutex
	vulnNamespaceNames   = make(map[string]struct{})
)

var (
	workloadCritical = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_workload_critical",
		Help: "Total number of critical vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind"})

	workloadHigh = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_workload_high",
		Help: "Total number of high vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind"})

	workloadMedium = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_workload_medium",
		Help: "Total number of medium vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind"})

	workloadLow = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_workload_low",
		Help: "Total number of low vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind"})

	workloadUnknown = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_workload_unknown",
		Help: "Total number of unknown vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind"})

	namespaceCritical = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_namespace_critical",
		Help: "Total number of critical vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceHigh = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_namespace_high",
		Help: "Total number of high vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceMedium = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_namespace_medium",
		Help: "Total number of medium vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceLow = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_namespace_low",
		Help: "Total number of low vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceUnknown = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_namespace_unknown",
		Help: "Total number of unknown vulnerabilities in the namespace",
	}, []string{"namespace"})
	clusterCritical = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_cluster_critical",
		Help: "Total number of critical vulnerabilities in the cluster",
	})

	clusterHigh = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_cluster_high",
		Help: "Total number of high vulnerabilities in the cluster",
	})

	clusterMedium = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_cluster_medium",
		Help: "Total number of medium vulnerabilities in the cluster",
	})

	clusterLow = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_cluster_low",
		Help: "Total number of low vulnerabilities in the cluster",
	})

	clusterUnknown = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_controls_total_cluster_unknown",
		Help: "Total number of unknown vulnerabilities in the cluster",
	})

	workloadVulnCritical = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_workload_critical",
		Help: "Total number of critical vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind", "workload_container_name"})

	workloadVulnHigh = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_workload_high",
		Help: "Total number of high vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind", "workload_container_name"})

	workloadVulnMedium = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_workload_medium",
		Help: "Total number of medium vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind", "workload_container_name"})

	workloadVulnLow = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_workload_low",
		Help: "Total number of low vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind", "workload_container_name"})

	workloadVulnNegligible = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_workload_negligible",
		Help: "Total number of negligible vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind", "workload_container_name"})

	workloadVulnUnknown = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_workload_unknown",
		Help: "Total number of unknown vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind", "workload_container_name"})

	namespaceVulnCritical = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_namespace_critical",
		Help: "Total number of critical vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceVulnHigh = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_namespace_high",
		Help: "Total number of high vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceVulnMedium = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_namespace_medium",
		Help: "Total number of medium vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceVulnLow = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_namespace_low",
		Help: "Total number of low vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceVulnNegligible = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_namespace_negligible",
		Help: "Total number of negligible vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceVulnUnknown = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_namespace_unknown",
		Help: "Total number of unknown vulnerabilities in the namespace",
	}, []string{"namespace"})
	clusterVulnCritical = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_cluster_critical",
		Help: "Total number of critical vulnerabilities in the cluster",
	})

	clusterVulnHigh = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_cluster_high",
		Help: "Total number of high vulnerabilities in the cluster",
	})

	clusterVulnMedium = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_cluster_medium",
		Help: "Total number of medium vulnerabilities in the cluster",
	})

	clusterVulnLow = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_cluster_low",
		Help: "Total number of low vulnerabilities in the cluster",
	})

	clusterVulnNegligible = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_cluster_negligible",
		Help: "Total number of negligible vulnerabilities in the cluster",
	})

	clusterVulnUnknown = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_total_cluster_unknown",
		Help: "Total number of unknown vulnerabilities in the cluster",
	})

	workloadVulnCriticalRelevant = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_workload_critical",
		Help: "Number of relevant critical vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind", "workload_container_name"})

	workloadVulnHighRelevant = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_workload_high",
		Help: "Number of relevant high vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind", "workload_container_name"})

	workloadVulnMediumRelevant = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_workload_medium",
		Help: "Number of relevant medium vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind", "workload_container_name"})

	workloadVulnLowRelevant = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_workload_low",
		Help: "Number of relevant low vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind", "workload_container_name"})

	workloadVulnNegligibleRelevant = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_workload_negligible",
		Help: "Number of relevant negligible vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind", "workload_container_name"})

	workloadVulnUnknownRelevant = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_workload_unknown",
		Help: "Number of relevant unknown vulnerabilities in the workload",
	}, []string{"namespace", "workload", "workload_kind", "workload_container_name"})

	namespaceVulnCriticalRelevant = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_namespace_critical",
		Help: "Number of relevant critical vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceVulnHighRelevant = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_namespace_high",
		Help: "Number of relevant high vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceVulnMediumRelevant = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_namespace_medium",
		Help: "Number of relevant medium vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceVulnLowRelevant = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_namespace_low",
		Help: "Number of relevant low vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceVulnNegligibleRelevant = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_namespace_negligible",
		Help: "Number of relevant negligible vulnerabilities in the namespace",
	}, []string{"namespace"})

	namespaceVulnUnknownRelevant = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_namespace_unknown",
		Help: "Number of relevant unknown vulnerabilities in the namespace",
	}, []string{"namespace"})

	clusterVulnCriticalRelevant = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_cluster_critical",
		Help: "Number of relevant critical vulnerabilities in the cluster",
	})

	clusterVulnHighRelevant = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_cluster_high",
		Help: "Number of relevant high vulnerabilities in the cluster",
	})

	clusterVulnMediumRelevant = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_cluster_medium",
		Help: "Number of relevant medium vulnerabilities in the cluster",
	})

	clusterVulnLowRelevant = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_cluster_low",
		Help: "Number of relevant low vulnerabilities in the cluster",
	})

	clusterVulnNegligibleRelevant = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_cluster_negligible",
		Help: "Number of relevant negligible vulnerabilities in the cluster",
	})

	clusterVulnUnknownRelevant = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "kubescape_vulnerabilities_relevant_cluster_unknown",
		Help: "Number of relevant unknown vulnerabilities in the cluster",
	})
)

func init() {
	if os.Getenv("ENABLE_WORKLOAD_METRICS") == "true" {
		prometheus.MustRegister(workloadCritical)
		prometheus.MustRegister(workloadHigh)
		prometheus.MustRegister(workloadMedium)
		prometheus.MustRegister(workloadLow)
		prometheus.MustRegister(workloadUnknown)
		prometheus.MustRegister(workloadVulnCritical)
		prometheus.MustRegister(workloadVulnHigh)
		prometheus.MustRegister(workloadVulnMedium)
		prometheus.MustRegister(workloadVulnLow)
		prometheus.MustRegister(workloadVulnNegligible)
		prometheus.MustRegister(workloadVulnUnknown)
		prometheus.MustRegister(workloadVulnCriticalRelevant)
		prometheus.MustRegister(workloadVulnHighRelevant)
		prometheus.MustRegister(workloadVulnMediumRelevant)
		prometheus.MustRegister(workloadVulnLowRelevant)
		prometheus.MustRegister(workloadVulnNegligibleRelevant)
		prometheus.MustRegister(workloadVulnUnknownRelevant)
	}
	prometheus.MustRegister(namespaceCritical)
	prometheus.MustRegister(namespaceHigh)
	prometheus.MustRegister(namespaceMedium)
	prometheus.MustRegister(namespaceLow)
	prometheus.MustRegister(namespaceUnknown)
	prometheus.MustRegister(clusterCritical)
	prometheus.MustRegister(clusterHigh)
	prometheus.MustRegister(clusterMedium)
	prometheus.MustRegister(clusterLow)
	prometheus.MustRegister(clusterUnknown)
	prometheus.MustRegister(namespaceVulnCritical)
	prometheus.MustRegister(namespaceVulnHigh)
	prometheus.MustRegister(namespaceVulnMedium)
	prometheus.MustRegister(namespaceVulnLow)
	prometheus.MustRegister(namespaceVulnNegligible)
	prometheus.MustRegister(namespaceVulnUnknown)
	prometheus.MustRegister(clusterVulnCritical)
	prometheus.MustRegister(clusterVulnHigh)
	prometheus.MustRegister(clusterVulnMedium)
	prometheus.MustRegister(clusterVulnLow)
	prometheus.MustRegister(clusterVulnNegligible)
	prometheus.MustRegister(clusterVulnUnknown)
	prometheus.MustRegister(namespaceVulnCriticalRelevant)
	prometheus.MustRegister(namespaceVulnHighRelevant)
	prometheus.MustRegister(namespaceVulnMediumRelevant)
	prometheus.MustRegister(namespaceVulnLowRelevant)
	prometheus.MustRegister(namespaceVulnNegligibleRelevant)
	prometheus.MustRegister(namespaceVulnUnknownRelevant)
	prometheus.MustRegister(clusterVulnCriticalRelevant)
	prometheus.MustRegister(clusterVulnHighRelevant)
	prometheus.MustRegister(clusterVulnMediumRelevant)
	prometheus.MustRegister(clusterVulnLowRelevant)
	prometheus.MustRegister(clusterVulnNegligibleRelevant)
	prometheus.MustRegister(clusterVulnUnknownRelevant)
}

// ConfigscanWorkloadLabels returns the label values of the metrics of item: namespace, workload and kind.
// Two summaries can have the same ones.
func ConfigscanWorkloadLabels(item *v1beta1.WorkloadConfigurationScanSummary) [3]string {
	return [3]string{
		item.ObjectMeta.Labels["kubescape.io/workload-namespace"],
		item.ObjectMeta.Labels["kubescape.io/workload-name"],
		strings.ToLower(item.ObjectMeta.Labels["kubescape.io/workload-kind"]),
	}
}

func ProcessConfigscanWorkloadMetrics(summary *v1beta1.WorkloadConfigurationScanSummaryList) {
	for _, item := range summary.Items {
		l := ConfigscanWorkloadLabels(&item)
		namespace, workload, kind := l[0], l[1], l[2]

		workloadCritical.WithLabelValues(namespace, workload, kind).Set(float64(item.Spec.Severities.Critical))
		workloadHigh.WithLabelValues(namespace, workload, kind).Set(float64(item.Spec.Severities.High))
		workloadLow.WithLabelValues(namespace, workload, kind).Set(float64(item.Spec.Severities.Low))
		workloadMedium.WithLabelValues(namespace, workload, kind).Set(float64(item.Spec.Severities.Medium))
		workloadUnknown.WithLabelValues(namespace, workload, kind).Set(float64(item.Spec.Severities.Unknown))
	}
}

func DeleteConfigscanWorkloadMetric(item *v1beta1.WorkloadConfigurationScanSummary) {
	l := ConfigscanWorkloadLabels(item)
	namespace, workload, kind := l[0], l[1], l[2]

	workloadCritical.DeleteLabelValues(namespace, workload, kind)
	workloadHigh.DeleteLabelValues(namespace, workload, kind)
	workloadMedium.DeleteLabelValues(namespace, workload, kind)
	workloadLow.DeleteLabelValues(namespace, workload, kind)
	workloadUnknown.DeleteLabelValues(namespace, workload, kind)
}

func ProcessConfigscanNamespaceMetrics(summary *v1beta1.ConfigurationScanSummaryList) {
	// Only a successful, complete list reaches this function. Delete vanished
	// namespaces without briefly removing retained series during a scrape.
	next := make(map[string]struct{}, len(summary.Items))
	for _, item := range summary.Items {
		next[item.ObjectMeta.Name] = struct{}{}
	}
	configNamespaceMu.Lock()
	defer configNamespaceMu.Unlock()
	for namespace := range configNamespaceNames {
		if _, present := next[namespace]; present {
			continue
		}
		namespaceCritical.DeleteLabelValues(namespace)
		namespaceHigh.DeleteLabelValues(namespace)
		namespaceMedium.DeleteLabelValues(namespace)
		namespaceLow.DeleteLabelValues(namespace)
		namespaceUnknown.DeleteLabelValues(namespace)
	}

	for _, item := range summary.Items {
		namespace := item.ObjectMeta.Name
		namespaceCritical.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Critical))
		namespaceHigh.WithLabelValues(namespace).Set(float64(item.Spec.Severities.High))
		namespaceLow.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Low))
		namespaceMedium.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Medium))
		namespaceUnknown.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Unknown))
	}
	configNamespaceNames = next
}

func ProcessConfigscanClusterMetrics(summary *v1beta1.ConfigurationScanSummaryList) (totalCritical, totalHigh, totalLow, totalMedium, totalUnknown int64) {

	for _, item := range summary.Items {
		totalCritical += item.Spec.Severities.Critical
		totalHigh += item.Spec.Severities.High
		totalMedium += item.Spec.Severities.Medium
		totalLow += item.Spec.Severities.Low
		totalUnknown += item.Spec.Severities.Unknown
	}

	clusterCritical.Set(float64(totalCritical))
	clusterHigh.Set(float64(totalHigh))
	clusterLow.Set(float64(totalLow))
	clusterMedium.Set(float64(totalMedium))
	clusterUnknown.Set(float64(totalUnknown))

	return
}

// VulnWorkloadLabels returns the label values of the metrics of item: namespace, workload, kind and container.
// Two summaries can have the same ones.
func VulnWorkloadLabels(item *v1beta1.VulnerabilityManifestSummary) [4]string {
	return [4]string{
		item.ObjectMeta.Labels["kubescape.io/workload-namespace"],
		item.ObjectMeta.Labels["kubescape.io/workload-name"],
		strings.ToLower(item.ObjectMeta.Labels["kubescape.io/workload-kind"]),
		strings.ToLower(item.ObjectMeta.Labels["kubescape.io/workload-container-name"]),
	}
}

func ProcessVulnWorkloadMetrics(summary *v1beta1.VulnerabilityManifestSummaryList) {
	for _, item := range summary.Items {
		l := VulnWorkloadLabels(&item)
		namespace, workload, kind, containerName := l[0], l[1], l[2], l[3]

		workloadVulnCritical.WithLabelValues(namespace, workload, kind, containerName).Set(float64(item.Spec.Severities.Critical.All))
		workloadVulnHigh.WithLabelValues(namespace, workload, kind, containerName).Set(float64(item.Spec.Severities.High.All))
		workloadVulnMedium.WithLabelValues(namespace, workload, kind, containerName).Set(float64(item.Spec.Severities.Medium.All))
		workloadVulnLow.WithLabelValues(namespace, workload, kind, containerName).Set(float64(item.Spec.Severities.Low.All))
		workloadVulnNegligible.WithLabelValues(namespace, workload, kind, containerName).Set(float64(item.Spec.Severities.Negligible.All))
		workloadVulnUnknown.WithLabelValues(namespace, workload, kind, containerName).Set(float64(item.Spec.Severities.Unknown.All))
		workloadVulnCriticalRelevant.WithLabelValues(namespace, workload, kind, containerName).Set(float64(item.Spec.Severities.Critical.Relevant))
		workloadVulnHighRelevant.WithLabelValues(namespace, workload, kind, containerName).Set(float64(item.Spec.Severities.High.Relevant))
		workloadVulnMediumRelevant.WithLabelValues(namespace, workload, kind, containerName).Set(float64(item.Spec.Severities.Medium.Relevant))
		workloadVulnLowRelevant.WithLabelValues(namespace, workload, kind, containerName).Set(float64(item.Spec.Severities.Low.Relevant))
		workloadVulnNegligibleRelevant.WithLabelValues(namespace, workload, kind, containerName).Set(float64(item.Spec.Severities.Negligible.Relevant))
		workloadVulnUnknownRelevant.WithLabelValues(namespace, workload, kind, containerName).Set(float64(item.Spec.Severities.Unknown.Relevant))
	}
}

func DeleteVulnWorkloadMetric(item *v1beta1.VulnerabilityManifestSummary) {
	l := VulnWorkloadLabels(item)
	namespace, workload, kind, containerName := l[0], l[1], l[2], l[3]

	workloadVulnCritical.DeleteLabelValues(namespace, workload, kind, containerName)
	workloadVulnHigh.DeleteLabelValues(namespace, workload, kind, containerName)
	workloadVulnMedium.DeleteLabelValues(namespace, workload, kind, containerName)
	workloadVulnLow.DeleteLabelValues(namespace, workload, kind, containerName)
	workloadVulnNegligible.DeleteLabelValues(namespace, workload, kind, containerName)
	workloadVulnUnknown.DeleteLabelValues(namespace, workload, kind, containerName)
	workloadVulnCriticalRelevant.DeleteLabelValues(namespace, workload, kind, containerName)
	workloadVulnHighRelevant.DeleteLabelValues(namespace, workload, kind, containerName)
	workloadVulnMediumRelevant.DeleteLabelValues(namespace, workload, kind, containerName)
	workloadVulnLowRelevant.DeleteLabelValues(namespace, workload, kind, containerName)
	workloadVulnNegligibleRelevant.DeleteLabelValues(namespace, workload, kind, containerName)
	workloadVulnUnknownRelevant.DeleteLabelValues(namespace, workload, kind, containerName)
}

func ProcessVulnNamespaceMetrics(summary *v1beta1.VulnerabilitySummaryList) {
	// Retain gauges for namespaces still present in the successful snapshot.
	next := make(map[string]struct{}, len(summary.Items))
	for _, item := range summary.Items {
		next[item.ObjectMeta.Name] = struct{}{}
	}
	vulnNamespaceMu.Lock()
	defer vulnNamespaceMu.Unlock()
	for namespace := range vulnNamespaceNames {
		if _, present := next[namespace]; present {
			continue
		}
		namespaceVulnCritical.DeleteLabelValues(namespace)
		namespaceVulnHigh.DeleteLabelValues(namespace)
		namespaceVulnLow.DeleteLabelValues(namespace)
		namespaceVulnNegligible.DeleteLabelValues(namespace)
		namespaceVulnMedium.DeleteLabelValues(namespace)
		namespaceVulnUnknown.DeleteLabelValues(namespace)
		namespaceVulnCriticalRelevant.DeleteLabelValues(namespace)
		namespaceVulnHighRelevant.DeleteLabelValues(namespace)
		namespaceVulnLowRelevant.DeleteLabelValues(namespace)
		namespaceVulnNegligibleRelevant.DeleteLabelValues(namespace)
		namespaceVulnMediumRelevant.DeleteLabelValues(namespace)
		namespaceVulnUnknownRelevant.DeleteLabelValues(namespace)
	}

	for _, item := range summary.Items {
		namespace := item.ObjectMeta.Name
		namespaceVulnCritical.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Critical.All))
		namespaceVulnHigh.WithLabelValues(namespace).Set(float64(item.Spec.Severities.High.All))
		namespaceVulnLow.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Low.All))
		namespaceVulnNegligible.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Negligible.All))
		namespaceVulnMedium.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Medium.All))
		namespaceVulnUnknown.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Unknown.All))
		namespaceVulnCriticalRelevant.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Critical.Relevant))
		namespaceVulnHighRelevant.WithLabelValues(namespace).Set(float64(item.Spec.Severities.High.Relevant))
		namespaceVulnLowRelevant.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Low.Relevant))
		namespaceVulnNegligibleRelevant.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Negligible.Relevant))
		namespaceVulnMediumRelevant.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Medium.Relevant))
		namespaceVulnUnknownRelevant.WithLabelValues(namespace).Set(float64(item.Spec.Severities.Unknown.Relevant))
	}
	vulnNamespaceNames = next
}

func ProcessVulnClusterMetrics(summary *v1beta1.VulnerabilitySummaryList) (totalCritical, totalHigh, totalLow, totalMedium, totalUnknown, relevantCritical, relevantHigh, relevantLow, relevantMedium, relevantUnknown int64) {
	var totalNegligible, relevantNegligible int64

	for _, item := range summary.Items {
		totalCritical += item.Spec.Severities.Critical.All
		totalHigh += item.Spec.Severities.High.All
		totalMedium += item.Spec.Severities.Medium.All
		totalLow += item.Spec.Severities.Low.All
		totalNegligible += item.Spec.Severities.Negligible.All
		totalUnknown += item.Spec.Severities.Unknown.All

		relevantCritical += item.Spec.Severities.Critical.Relevant
		relevantHigh += item.Spec.Severities.High.Relevant
		relevantMedium += item.Spec.Severities.Medium.Relevant
		relevantLow += item.Spec.Severities.Low.Relevant
		relevantNegligible += item.Spec.Severities.Negligible.Relevant
		relevantUnknown += item.Spec.Severities.Unknown.Relevant
	}

	clusterVulnCritical.Set(float64(totalCritical))
	clusterVulnHigh.Set(float64(totalHigh))
	clusterVulnMedium.Set(float64(totalMedium))
	clusterVulnLow.Set(float64(totalLow))
	clusterVulnNegligible.Set(float64(totalNegligible))
	clusterVulnUnknown.Set(float64(totalUnknown))
	clusterVulnCriticalRelevant.Set(float64(relevantCritical))
	clusterVulnHighRelevant.Set(float64(relevantHigh))
	clusterVulnMediumRelevant.Set(float64(relevantMedium))
	clusterVulnLowRelevant.Set(float64(relevantLow))
	clusterVulnNegligibleRelevant.Set(float64(relevantNegligible))
	clusterVulnUnknownRelevant.Set(float64(relevantUnknown))

	return
}
