# Posture alerts for workload owners

Proposal for [issue #23](https://github.com/kubescape/prometheus-exporter/issues/23).
These are scenarios for discussion. They describe what a workload owner would
need to know before choosing how to send notifications.

## A deployment starts running a privileged container

A team deploys a new version of its API. A previously passing control now
reports a privileged container. Notify the team once, identify the cluster,
namespace, workload, container and control, and link to the finding. A second
scrape of the same result should stay quiet. A subsequent complete scan that
passes should resolve the alert. If the deployment regresses, alert again.

A per-workload pass/fail signal for a selected control could support this
case. A missing result is different from a pass. Keep an interrupted scan,
a stale scan and a control that was never evaluated distinguishable from a
clean result. Decide whether the alert should track a workload as a whole or
each affected container independently.

## A new vulnerability affects an unchanged image

A new advisory affects an image that has been running for a week. The team
wants the advisory ID, affected workload and image, severity, and a link to
the scan. If another vulnerability was fixed at the same time, the total
could stay at one. An alert based only on a rising count would miss the new
advisory.

For an explicit watch list, the team may want a notification for one named
CVE even when the severity is below the usual threshold. For an unrestricted
feed, compare finding identities between complete scans. Keep the full list
of CVE IDs in finding details rather than adding a time series for every
workload, container and CVE combination.

## Cases to check with users

| Input | Proposed notification |
| --- | --- |
| First complete scan already has findings | Establish a baseline and offer an initial summary. |
| Same workload, same issue, repeated scans | Keep a single open alert. |
| Control A passes and control B of the same severity fails | Resolve A and notify for B if selected. |
| CVE A disappears and CVE B appears at the same severity | Resolve A and notify for B if selected. |
| Scan fails or only part of the inventory is available | Report missing coverage separately. Keep prior alerts pending confirmation. |
| A complete inventory confirms a workload was removed | Retire its alerts without claiming a fix. |

## Decisions before implementation

- Which controls, severity thresholds and CVE watch lists should a team be
  able to select? Who owns the selection and the destination?
- Should an accepted exception silence an alert, keep it open with context
  or send it to a separate receiver?
- Should the first scan, a change in severity or expiry of an exception
  send a new notification? How long may a scan be stale?

The [current metric samples](../metrics/testdata/summary_metrics.prom)
show counts grouped by severity. They can support a threshold such as
“this workload has critical findings.” They cannot identify which control
or CVE changed when those counts stay constant. The examples above do not
require a specific rule engine or a change to the current metric schema.
