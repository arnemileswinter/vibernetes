use std::net::IpAddr;

use v8s_api::client::Client;
use v8s_api::client::fake::FakeClient;

use super::*;
use crate::Clock;
use crate::cri::fake::FakeRuntime;
use crate::node::Machine;

struct Fixture {
    runtime: Arc<FakeRuntime>,
    gc: ImageGc<FakeRuntime>,
}

fn fixture(configure: impl FnOnce(&mut Config)) -> Fixture {
    let clock = Clock::starting_at(1_000);
    let runtime = FakeRuntime::new(clock);
    let ip: IpAddr = "192.168.1.7".parse().unwrap();
    let mut config = Config::new("n1", vec![ip]);
    config.image_minimum_gc_age = Duration::ZERO;
    configure(&mut config);
    let machine = Machine {
        cpus: 1,
        memory_bytes: 1,
        ephemeral_storage_bytes: 1,
        machine_id: String::new(),
        system_uuid: String::new(),
        boot_id: String::new(),
        kernel_version: String::new(),
        os_image: String::new(),
        hugepages: Vec::new(),
        swap_bytes: 0,
    };
    let client: Arc<dyn Client> = Arc::new(FakeClient::new());
    let (events, task) = EventRecorder::new(client, clock, "n1");
    tokio::spawn(task);
    let stats = Arc::new(StatsProvider::new(
        runtime.clone(),
        clock,
        &config,
        &machine,
    ));
    let gc = ImageGc::new(runtime.clone(), stats, events, &config);
    Fixture { runtime, gc }
}

impl Fixture {
    fn image(&self, name: &str, size: u64, pinned: bool) {
        self.runtime.set_image(
            name,
            v1::Image {
                id: format!("sha256:{name}"),
                repo_tags: vec![name.to_owned()],
                size,
                pinned,
                ..v1::Image::default()
            },
        );
    }

    /// Starts a container from `image`; returns its id.
    async fn use_image(&self, image: &str) -> String {
        let config = v1::PodSandboxConfig::default();
        let sandbox = self
            .runtime
            .run_pod_sandbox(config.clone(), String::new())
            .await
            .unwrap();
        let container = v1::ContainerConfig {
            metadata: Some(v1::ContainerMetadata {
                name: image.to_owned(),
                attempt: 0,
            }),
            image: Some(v1::ImageSpec {
                image: image.to_owned(),
                ..v1::ImageSpec::default()
            }),
            ..v1::ContainerConfig::default()
        };
        let id = self
            .runtime
            .create_container(&sandbox, container, config)
            .await
            .unwrap();
        self.runtime.start_container(&id).await.unwrap();
        id
    }

    async fn images(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .runtime
            .list_images()
            .await
            .unwrap()
            .into_iter()
            .flat_map(|i| i.repo_tags)
            .collect();
        names.sort();
        names
    }
}

#[tokio::test(start_paused = true)]
async fn unused_images_go_and_used_or_pinned_ones_stay() {
    let f = fixture(|_| {});
    f.image("used", 1024, false);
    f.image("unused", 2048, false);
    f.image("pause", 512, true);
    f.use_image("used").await;
    f.gc.delete_unused().await.unwrap();
    assert_eq!(f.images().await, ["pause", "used"]);
}

#[tokio::test(start_paused = true)]
async fn young_images_are_spared() {
    let f = fixture(|c| c.image_minimum_gc_age = Duration::from_secs(120));
    f.image("old", 1024, false);
    f.gc.detect(Instant::now()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(100)).await;
    f.image("young", 1024, false);
    f.gc.detect(Instant::now()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(30)).await;
    f.gc.delete_unused().await.unwrap();
    assert_eq!(f.images().await, ["young"]);
    f.image("newer", 1024, false);
    f.gc.delete_unused().await.unwrap();
    assert_eq!(f.images().await, ["newer", "young"]);
    tokio::time::sleep(Duration::from_secs(100)).await;
    f.gc.delete_unused().await.unwrap();
    assert_eq!(f.images().await, ["newer"]);
}

#[tokio::test(start_paused = true)]
async fn the_least_recently_used_image_goes_first() {
    let f = fixture(|_| {});
    f.image("a", 1024, false);
    f.image("b", 2048, false);
    let a = f.use_image("a").await;
    let b = f.use_image("b").await;
    f.gc.detect(Instant::now()).await.unwrap();
    f.runtime.remove_container(&b).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    f.gc.detect(Instant::now()).await.unwrap();
    f.runtime.remove_container(&a).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;

    // Down to 80 % of a million bytes takes more than both hold.
    f.gc.collect_on(1_000_000, 0).await.unwrap_err();
    assert_eq!(
        f.images().await,
        Vec::<String>::new(),
        "both together free too little"
    );

    f.image("a", 1024, false);
    f.image("b", 2048, false);
    let a = f.use_image("a").await;
    let b = f.use_image("b").await;
    f.gc.detect(Instant::now()).await.unwrap();
    f.runtime.remove_container(&b).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    f.gc.detect(Instant::now()).await.unwrap();
    f.runtime.remove_container(&a).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    f.gc.collect_on(10_000, 0).await.unwrap();
    assert_eq!(
        f.images().await,
        ["a"],
        "b was used last longer ago and is big enough"
    );
}

#[tokio::test(start_paused = true)]
async fn ties_in_use_are_broken_by_time_of_detection() {
    let f = fixture(|_| {});
    f.image("first", 2048, false);
    f.gc.detect(Instant::now()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    f.image("second", 2048, false);
    f.gc.detect(Instant::now()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    f.gc.collect_on(10_000, 0).await.unwrap();
    assert_eq!(f.images().await, ["second"]);
}

#[tokio::test(start_paused = true)]
async fn thresholds_decide_whether_and_how_much() {
    let f = fixture(|_| {});
    f.image("a", 400, false);
    f.image("b", 400, false);
    // 84 % used: below the high threshold.
    f.gc.collect_on(1000, 160).await.unwrap();
    assert_eq!(f.images().await, ["a", "b"]);
    assert!(matches!(
        f.gc.collect_on(0, 0).await,
        Err(ImageGcError::InvalidCapacity)
    ));
    // 95 % used: 150 must go, one image does it.
    f.gc.collect_on(1000, 50).await.unwrap();
    assert_eq!(f.images().await.len(), 1);
    // The rest is not enough for what is asked now.
    let error = f.gc.collect_on(100_000, 0).await.unwrap_err();
    assert!(
        error.to_string().starts_with(
            "Insufficient free disk space on the node's image filesystem (100% of 97.7 KiB used). Failed to free sufficient space by deleting unused images (freed 400 bytes)."
        ),
        "{error}"
    );
    assert!(f.images().await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn images_unused_beyond_the_maximum_age_go_whatever_the_disk() {
    let f = fixture(|c| c.image_maximum_gc_age = Some(Duration::from_secs(3600)));
    f.image("stale", 1024, false);
    f.image("busy", 1024, false);
    f.use_image("busy").await;
    f.gc.collect_on(1000, 900).await.unwrap();
    assert_eq!(f.images().await, ["busy", "stale"]);
    tokio::time::sleep(Duration::from_secs(3601)).await;
    f.gc.collect_on(1000, 900).await.unwrap();
    assert_eq!(f.images().await, ["busy"]);
}

#[tokio::test(start_paused = true)]
async fn images_found_at_the_first_look_count_as_old() {
    let f = fixture(|c| c.image_minimum_gc_age = Duration::from_secs(120));
    f.image("leftover", 1024, false);
    f.gc.delete_unused().await.unwrap();
    assert!(f.images().await.is_empty());
}
