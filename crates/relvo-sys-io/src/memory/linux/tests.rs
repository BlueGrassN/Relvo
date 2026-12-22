#![cfg(test)]

use std::{
    fs,
    os::unix::fs::{DirBuilderExt, symlink},
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

use super::{File, MemoryProfile, bounded, effective};

const MIB: u64 = 1024 * 1024;
const HOST: u64 = 1024 * MIB;

struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "relvo-cgroup-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn service_memory_max_controls_profile_at_startup() {
    let Tree(ref root) = Tree::new();
    let service = root.join("system.slice/relvo.service");
    fs::create_dir_all(&service).unwrap();
    let membership = "1:name=systemd:/legacy\n0::/system.slice/relvo.service\n";
    for (mib, expected) in [
        (128, MemoryProfile::Low),
        (256, MemoryProfile::Low),
        (512, MemoryProfile::Standard),
    ] {
        fs::write(service.join("memory.max"), format!("{}\n", mib * MIB)).unwrap();
        let bytes = effective(root, membership, HOST).unwrap();
        assert_eq!(bytes, mib * MIB);
        assert_eq!(MemoryProfile::from_bytes(Some(bytes)), expected);
    }
}

#[test]
fn parent_limits_work_even_when_the_service_is_unlimited() {
    let Tree(ref root) = Tree::new();
    let slice = root.join("tenant.slice");
    let service = slice.join("nested.slice/relvo.service");
    fs::create_dir_all(&service).unwrap();
    let membership = "0::/tenant.slice/nested.slice/relvo.service";
    fs::write(root.join("memory.max"), "536870912").unwrap();
    fs::write(slice.join("memory.max"), "134217728").unwrap();
    fs::write(service.join("memory.max"), "max\n").unwrap();
    assert_eq!(effective(root, membership, HOST).unwrap(), 128 * MIB);
    assert_eq!(effective(root, membership, MIB).unwrap(), MIB);
    fs::write(service.join("memory.max"), "67108864").unwrap();
    assert_eq!(effective(root, membership, HOST).unwrap(), 64 * MIB);
}

#[test]
fn container_root_v1_and_absent_hierarchy_keep_existing_defaults() {
    let Tree(ref root) = Tree::new();
    assert_eq!(effective(&root.join("missing"), "", HOST).unwrap(), HOST);
    assert_eq!(
        effective(root, "7:memory:/user.slice\n", HOST).unwrap(),
        HOST
    );
    fs::write(root.join("memory.max"), "134217728\n").unwrap();
    for membership in ["0::/\n", "", "7:memory:/user.slice\n"] {
        assert_eq!(effective(root, membership, HOST).unwrap(), 128 * MIB);
    }
}

#[test]
fn ambiguous_paths_and_links_are_not_followed() {
    let Tree(ref base) = Tree::new();
    let root = base.join("root");
    fs::create_dir_all(root.join("a")).unwrap();
    symlink(base, root.join("escape")).unwrap();
    for membership in [
        "0::relative",
        "0:cpu:/",
        "0::/\n0::/a",
        "0:://a",
        "0::/a/",
        "0::/.",
        "0::/a/..",
        "0::/..",
        "0::/missing",
        "0::/escape",
        "0::/a\0",
    ] {
        assert!(
            effective(&root, membership, HOST).is_err(),
            "{membership:?}"
        );
    }
    let outside = base.join("outside");
    fs::write(&outside, "max").unwrap();
    symlink(outside, root.join("a/memory.max")).unwrap();
    assert!(effective(&root, "0::/a", HOST).is_err());
}

#[test]
fn truncated_or_malformed_reports_cannot_select_the_standard_profile() {
    let Tree(ref root) = Tree::new();
    let limit = root.join("memory.max");
    for invalid in [
        "",
        "+536870912",
        "18446744073709551616",
        &format!("max{:62}", ""),
    ] {
        fs::write(&limit, invalid).unwrap();
        assert!(effective(root, "0::/", HOST).is_err());
    }
    fs::write(&limit, vec![b'a'; 65537]).unwrap();
    assert!(bounded(File::open(limit).unwrap(), 65536).is_err());
}

#[test]
fn excessive_depth_is_rejected_before_exhausting_file_descriptors() {
    let Tree(ref root) = Tree::new();
    let path = vec!["x"; 128].join("/");
    fs::create_dir_all(root.join(&path).join("x")).unwrap();
    assert_eq!(effective(root, &format!("0::/{path}"), HOST).unwrap(), HOST);
    assert!(effective(root, &format!("0::/{path}/x"), HOST).is_err());
}

#[test]
fn low_memory_activation_requests_small_pages() {
    // Keep process-wide settings and the once-initialized profile isolated
    // from the other tests in this executable.
    const CHILD: &str = "RELVO_TEST_LOW_MEMORY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .env(CHILD, "1")
            .args([
                "--exact",
                concat!(
                    module_path!(),
                    "::low_memory_activation_requests_small_pages"
                )
                .strip_prefix("relvo_sys_io::")
                .unwrap(),
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    let status = || {
        fs::read_to_string("/proc/self/status")
            .ok()?
            .lines()
            .find_map(|s| s.strip_prefix("THP_enabled:")?.trim().parse::<u8>().ok())
    };
    let initial = status();
    assert_eq!(MemoryProfile::detect(true), MemoryProfile::Low);
    assert_eq!(status(), initial);
    assert_eq!(crate::memory::activate(true), MemoryProfile::Low);
    assert_eq!(crate::memory::activate(false), MemoryProfile::Low);
    let after = status();
    if initial.is_some() && super::prefer_small_pages().is_ok() {
        assert_eq!(after, Some(0));
    }
}
