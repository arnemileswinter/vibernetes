use super::MAX_NODE_SCORE;
use crate::model::{NodeInfo, Pod, Snapshot};

const MB: i64 = 1024 * 1024;
const MIN_THRESHOLD: i64 = 23 * MB;
const MAX_CONTAINER_THRESHOLD: i64 = 1000 * MB;

/// Favours nodes that already hold the pod's images, weighting each image by its size and
/// by how widely it is spread, so that one node with a popular image does not attract
/// everything.
#[must_use]
pub fn score(pod: &Pod, node: &NodeInfo, snapshot: &Snapshot) -> i64 {
    if pod.images.is_empty() {
        return 0;
    }
    let total_nodes = snapshot.nodes.len();
    let sum: i64 = pod
        .images
        .iter()
        .filter_map(|image| {
            let size = node.image_size(image)?;
            let holders = snapshot
                .nodes
                .iter()
                .filter(|n| n.image_size(image).is_some())
                .count();
            #[expect(
                clippy::cast_precision_loss,
                clippy::cast_possible_truncation,
                reason = "the spread ratio is at most one, so the product fits"
            )]
            Some((size as f64 * (holders as f64 / total_nodes as f64)) as i64)
        })
        .fold(0, i64::saturating_add);
    let max_threshold = MAX_CONTAINER_THRESHOLD * i64::try_from(pod.images.len()).unwrap_or(1);
    let sum = sum.clamp(MIN_THRESHOLD, max_threshold);
    MAX_NODE_SCORE * (sum - MIN_THRESHOLD) / (max_threshold - MIN_THRESHOLD)
}
