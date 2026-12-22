use relvo_cli::memory::MemoryProfile::{self, Low, Standard};

#[test]
fn exactly_256_mib_is_low_but_one_more_kib_is_standard() {
    for (total, expected) in [(262_143, Low), (262_144, Low), (262_145, Standard)] {
        assert_eq!(
            MemoryProfile::from_meminfo(&format!("MemTotal: {total} kB\n")),
            expected
        );
    }
}

#[test]
fn uses_only_host_total_not_free_or_available_memory() {
    let report = "MemFree: 1 kB\nSwapTotal: 0 kB\nMemTotal:\t 1048576  kB\nMemAvailable: 7 kB\n";
    assert_eq!(MemoryProfile::from_meminfo(report), Standard);
    assert_eq!(MemoryProfile::from_meminfo("MemAvailable: 999999 kB"), Low);
}

#[test]
fn malformed_units_counts_and_duplicate_totals_choose_small_budget() {
    for report in [
        "",
        "MemTotal: 0 kB",
        "MemTotal: -999999 kB",
        "MemTotal: +999999 kB",
        "MemTotal: 999999",
        "MemTotal: 999999 MB",
        "MemTotal: 999999 kB extra",
        "MemTotal: 18446744073709551616 kB",
        "MemTotal: 999999 kB\nMemTotal: 1 kB",
    ] {
        assert_eq!(MemoryProfile::from_meminfo(report), Low, "{report:?}");
    }
    assert_eq!(
        MemoryProfile::from_meminfo("MemTotal: 18446744073709551615 kB"),
        Standard
    );
}

#[test]
fn explicit_low_profile_has_smaller_pipe_and_socket_defaults() {
    let low = MemoryProfile::detect(true);
    assert_eq!(low, Low);
    let limited = low.budget();
    let normal = Standard.budget();
    assert!(limited.pipe_pairs > 0 && limited.pipe_pairs < normal.pipe_pairs);
    assert_eq!(normal.pipe_pairs, 256);
    assert!(limited.pipe_bytes > 0 && limited.pipe_bytes < normal.pipe_bytes);
    assert_eq!(limited.socket_buffer_bytes, Some(32 * 1024));
    assert_eq!(normal.socket_buffer_bytes, None);
    assert_eq!(limited.udp_workers.get(), 1);
    assert!(
        normal.udp_workers.get() > 1,
        "standard profile opens several UDP queues"
    );
}

#[test]
fn cgroup_memory_max_caps_the_host_total_at_the_smaller_value() {
    // 1 GiB host total, limited to 128 MiB by cgroup: low budget.
    let report = "MemTotal: 1048576 kB\n";
    assert_eq!(
        MemoryProfile::from_meminfo_and_cgroup_memory_max(report, "134217728\n"),
        Low
    );
    // 512 MiB cgroup limit on the same host: standard budget.
    assert_eq!(
        MemoryProfile::from_meminfo_and_cgroup_memory_max(report, "536870912"),
        Standard
    );
    // A cgroup limit above the host total never inflates the choice.
    assert_eq!(
        MemoryProfile::from_meminfo_and_cgroup_memory_max("MemTotal: 524288 kB\n", "1099511627776"),
        Standard
    );
}

#[test]
fn cgroup_boundary_matches_the_meminfo_boundary() {
    let report = "MemTotal: 1048576 kB\n";
    // Exactly 256 MiB is low; one more byte is standard.
    assert_eq!(
        MemoryProfile::from_meminfo_and_cgroup_memory_max(report, "268435456"),
        Low
    );
    assert_eq!(
        MemoryProfile::from_meminfo_and_cgroup_memory_max(report, "268435457"),
        Standard
    );
}

#[test]
fn cgroup_max_literal_means_unlimited_and_uses_host_total() {
    assert_eq!(
        MemoryProfile::from_meminfo_and_cgroup_memory_max("MemTotal: 1048576 kB\n", "max\n"),
        Standard
    );
    assert_eq!(
        MemoryProfile::from_meminfo_and_cgroup_memory_max("MemTotal: 1024 kB\n", "max"),
        Low
    );
}

#[test]
fn malformed_cgroup_memory_max_selects_the_small_budget() {
    let report = "MemTotal: 1048576 kB\n";
    for limit in [
        "",
        " ",
        "-536870912",
        "+536870912",
        "512 MiB",
        "536870912 1",
        "abc",
        "18446744073709551616",
    ] {
        assert_eq!(
            MemoryProfile::from_meminfo_and_cgroup_memory_max(report, limit),
            Low,
            "{limit:?}"
        );
    }
    // A malformed host total stays low even with an unlimited cgroup.
    assert_eq!(
        MemoryProfile::from_meminfo_and_cgroup_memory_max("MemTotal: nope kB\n", "max"),
        Low
    );
}

#[cfg(target_os = "linux")]
#[test]
fn detects_the_linux_build_hosts_profile() {
    use std::{io::Read, path::Path};

    let read = |path: &Path| -> std::io::Result<String> {
        let mut text = String::new();
        std::fs::File::open(path)?
            .take(65_537)
            .read_to_string(&mut text)?;
        assert!(text.len() <= 65_536);
        Ok(text)
    };
    let report = read(Path::new("/proc/meminfo")).unwrap();
    let root = Path::new("/sys/fs/cgroup");
    let membership = read(Path::new("/proc/self/cgroup")).unwrap_or_default();
    let mut group = root.to_owned();
    if root.join("cgroup.controllers").exists()
        && let Some(path) = membership
            .lines()
            .find_map(|line| line.strip_prefix("0::/"))
    {
        for component in Path::new(path).components() {
            let std::path::Component::Normal(name) = component else {
                assert_eq!(MemoryProfile::detect(false), Low);
                return;
            };
            group.push(name);
            assert!(!group.is_symlink());
        }
    }
    // Independently check limits from the service up to the visible root.
    let mut expected = MemoryProfile::from_meminfo(&report);
    while group.starts_with(root) {
        match read(&group.join("memory.max")) {
            Ok(limit)
                if MemoryProfile::from_meminfo_and_cgroup_memory_max(&report, &limit)
                    == Standard => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && group.is_dir() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && group == root => {}
            _ => {
                expected = Low;
                break;
            }
        }
        group.pop();
    }
    assert_eq!(MemoryProfile::detect(false), expected);
}
