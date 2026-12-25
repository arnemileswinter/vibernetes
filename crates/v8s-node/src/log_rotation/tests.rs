use std::net::IpAddr;

use miniz_oxide::inflate::decompress_to_vec;

use super::*;
use crate::cri::fake::FakeRuntime;

struct Fixture {
    dir: PathBuf,
    runtime: Arc<FakeRuntime>,
    rotator: LogRotator<FakeRuntime>,
    container: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    fn log(&self) -> PathBuf {
        self.dir.join("c/0.log")
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.dir.join("c"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// What the runtime does when told to reopen: it starts a new file.
    fn reopened(&self) -> bool {
        let reopened = self
            .runtime
            .calls()
            .iter()
            .any(|call| call.starts_with("ReopenContainerLog"));
        self.runtime.clear_calls();
        reopened
    }
}

async fn fixture(name: &str, max_files: u32) -> Fixture {
    let dir = std::env::temp_dir().join(format!("v8s-logs-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("c")).unwrap();
    let clock = Clock::starting_at(1_700_000_000);
    let runtime = FakeRuntime::new(clock);
    runtime.add_local_image("busybox:1");
    let ip: IpAddr = "192.168.1.7".parse().unwrap();
    let mut config = Config::new("n1", vec![ip]);
    config.pod_logs_dir.clone_from(&dir);
    config.container_log_max_size_bytes = 1000;
    config.container_log_max_files = max_files;
    let sandbox = v1::PodSandboxConfig {
        log_directory: dir.to_string_lossy().into_owned(),
        ..v1::PodSandboxConfig::default()
    };
    let sandbox_id = runtime
        .run_pod_sandbox(sandbox.clone(), String::new())
        .await
        .unwrap();
    let container = v1::ContainerConfig {
        metadata: Some(v1::ContainerMetadata {
            name: "c".to_owned(),
            attempt: 0,
        }),
        log_path: "c/0.log".to_owned(),
        image: Some(v1::ImageSpec {
            image: "busybox:1".to_owned(),
            ..v1::ImageSpec::default()
        }),
        ..v1::ContainerConfig::default()
    };
    let container = runtime
        .create_container(&sandbox_id, container, sandbox)
        .await
        .unwrap();
    runtime.start_container(&container).await.unwrap();
    runtime.clear_calls();
    Fixture {
        dir,
        rotator: LogRotator::new(runtime.clone(), clock, &config),
        runtime,
        container,
    }
}

fn gunzip(path: &Path) -> Vec<u8> {
    let file = std::fs::read(path).unwrap();
    assert_eq!(file[..4], [0x1f, 0x8b, 8, 0]);
    let (body, trailer) = file[10..].split_at(file.len() - 18);
    let content = decompress_to_vec(body).unwrap();
    assert_eq!(trailer[..4], (!crc32(!0, &content)).to_le_bytes());
    assert_eq!(
        trailer[4..],
        u32::try_from(content.len()).unwrap().to_le_bytes()
    );
    content
}

#[test]
fn checksum_is_the_one_gzip_uses() {
    assert_eq!(!crc32(!0, b"123456789"), 0xCBF4_3926);
}

#[tokio::test(start_paused = true)]
async fn a_log_at_its_size_is_moved_aside_and_older_ones_are_compressed() {
    let f = fixture("rotate", 3).await;
    std::fs::write(f.log(), vec![b'a'; 999]).unwrap();
    f.rotator.rotate_all().await;
    assert_eq!(f.files(), ["0.log"]);
    assert!(!f.reopened());

    let first: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(f.log(), &first).unwrap();
    f.rotator.rotate_all().await;
    // 1_700_000_000 is 2023-11-14 22:13:20 UTC.
    assert_eq!(f.files(), ["0.log.20231114-221320"]);
    assert!(f.reopened());

    tokio::time::sleep(Duration::from_secs(10)).await;
    std::fs::write(f.log(), vec![b'b'; 1000]).unwrap();
    f.rotator.rotate_all().await;
    assert_eq!(
        f.files(),
        ["0.log.20231114-221320.gz", "0.log.20231114-221330"]
    );
    assert_eq!(
        gunzip(&f.dir.join("c/0.log.20231114-221320.gz")),
        first,
        "the compressed log reads back whole"
    );

    // Three files: the current one, the one rotated now and one before it.
    tokio::time::sleep(Duration::from_secs(10)).await;
    std::fs::write(f.log(), vec![b'c'; 1000]).unwrap();
    f.rotator.rotate_all().await;
    assert_eq!(
        f.files(),
        ["0.log.20231114-221330.gz", "0.log.20231114-221340"]
    );
}

#[tokio::test(start_paused = true)]
async fn leftovers_of_an_interrupted_rotation_are_cleared() {
    let f = fixture("leftovers", 5).await;
    for name in [
        "0.log.20231114-000000",
        "0.log.20231114-000000.gz",
        "0.log.20231114-000001.tmp",
        "1.log.20231114-000000",
    ] {
        std::fs::write(f.dir.join("c").join(name), "old").unwrap();
    }
    std::fs::write(f.log(), vec![b'a'; 1000]).unwrap();
    f.rotator.rotate_all().await;
    assert_eq!(
        f.files(),
        [
            "0.log.20231114-000000.gz",
            "0.log.20231114-221320",
            "1.log.20231114-000000"
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_log_the_runtime_cannot_reopen_keeps_its_name() {
    let f = fixture("refused", 5).await;
    std::fs::write(f.log(), vec![b'a'; 1000]).unwrap();
    f.runtime.fail_next(
        "ReopenContainerLog",
        crate::cri::RuntimeError {
            kind: crate::cri::ErrorKind::Other,
            message: "busy".to_owned(),
        },
    );
    f.rotator.rotate_all().await;
    assert_eq!(f.files(), ["0.log"]);

    // A log that is gone is asked for again; stopped containers are left alone.
    std::fs::remove_file(f.log()).unwrap();
    f.rotator.rotate_all().await;
    assert!(f.reopened());
    f.runtime
        .stop_container(&f.container, Duration::ZERO)
        .await
        .unwrap();
    f.runtime.clear_calls();
    f.rotator.rotate_all().await;
    assert!(!f.reopened());
}

#[tokio::test(start_paused = true)]
async fn links_in_the_log_directory_are_not_followed() {
    let f = fixture("links", 3).await;
    let outside = f.dir.join("outside");
    std::fs::create_dir(&outside).unwrap();
    for name in [
        "0.log",
        "0.log.20231114-221310",
        "0.log.20231114-221320.tmp",
    ] {
        std::fs::write(outside.join(name), vec![b's'; 1000]).unwrap();
    }
    let untouched = || {
        let entries = std::fs::read_dir(&outside).unwrap();
        let sizes = entries.map(|entry| entry.unwrap().metadata().unwrap().len());
        assert_eq!(sizes.collect::<Vec<_>>(), [1000; 3]);
    };

    // A rotated log that leads to what only root may read.
    let planted = f.dir.join("c/0.log.20231114-221310");
    std::os::unix::fs::symlink(outside.join("0.log"), &planted).unwrap();
    std::fs::write(f.log(), vec![b'a'; 1000]).unwrap();
    f.rotator.rotate_all().await;
    assert_eq!(f.files(), ["0.log", "0.log.20231114-221310"]);
    untouched();

    // The directory of the container itself.
    std::fs::remove_dir_all(f.dir.join("c")).unwrap();
    std::os::unix::fs::symlink(&outside, f.dir.join("c")).unwrap();
    f.rotator.rotate_all().await;
    untouched();
}

#[tokio::test(start_paused = true)]
async fn a_container_that_panics_its_check_keeps_no_other_log_from_rotation() {
    let f = fixture("panic", 3).await;
    let other = f.runtime.container_config("c").unwrap();
    let other = v1::ContainerConfig {
        log_path: "c/1.log".to_owned(),
        ..other
    };
    let sandbox = f.runtime.list_pod_sandbox(None).await.unwrap().remove(0).id;
    let log_directory = f.dir.to_string_lossy().into_owned();
    let config = v1::PodSandboxConfig {
        log_directory,
        ..v1::PodSandboxConfig::default()
    };
    let other = f.runtime.create_container(&sandbox, other, config).await;
    f.runtime.start_container(&other.unwrap()).await.unwrap();
    f.runtime.clear_calls();
    for log in ["c/0.log", "c/1.log"] {
        std::fs::write(f.dir.join(log), vec![b'a'; 2000]).unwrap();
    }

    // The one looked at first keeps its log, the other's is moved aside.
    f.runtime.panic_next("ContainerStatus", 1);
    f.rotator.rotate_all().await;
    let kept = |files: &[String]| {
        let current = ["0.log", "1.log"];
        files
            .iter()
            .filter(|name| current.contains(&name.as_str()))
            .count()
    };
    assert_eq!(kept(&f.files()), 1);
    f.rotator.rotate_all().await;
    assert_eq!(kept(&f.files()), 0);
}
