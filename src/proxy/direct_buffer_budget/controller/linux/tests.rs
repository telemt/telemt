use super::super::{automatic_hard_limit, resolve_direct_buffer_hard_limit};
use super::*;
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;
const V2: &str = "32 24 0:27 / /sys/fs/cgroup rw shared:8 - cgroup2 cgroup rw\n";
const V1: &str = "33 24 0:28 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,cpu,memory\n";

fn write(root: &Path, path: &str, data: impl AsRef<[u8]>) {
    let path = root.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

fn fixture(membership: &str, mounts: &str) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "proc/self/cgroup", membership);
    write(root, "proc/self/mountinfo", mounts);
    write(
        root,
        "proc/meminfo",
        "MemTotal: 4194304 kB\nMemAvailable: 3145728 kB\n",
    );
    write(root, "proc/self/status", "VmRSS: 512 kB\n");
    dir
}

fn v2(root: &Path, path: &str, limit: u64, usage: u64) {
    write(
        root,
        &format!("{path}/memory.max"),
        (limit * MIB).to_string(),
    );
    write(
        root,
        &format!("{path}/memory.current"),
        (usage * MIB).to_string(),
    );
}

fn v1(root: &Path, path: &str, limit: u64, usage: u64) {
    write(
        root,
        &format!("{path}/memory.limit_in_bytes"),
        (limit * MIB).to_string(),
    );
    write(
        root,
        &format!("{path}/memory.usage_in_bytes"),
        (usage * MIB).to_string(),
    );
}

fn check(root: &Path, total: u64, available: u64) {
    let sample = read_sample(root);
    assert_eq!(sample.total_bytes, Some(total * MIB));
    assert_eq!(sample.available_bytes, available * MIB);
    assert_eq!(sample.process_rss_bytes, 512 * 1024);
}

#[test]
fn v2_root_and_nested_groups_use_each_ancestors_own_usage() {
    let dir = fixture("0::/\n", V2);
    let root = dir.path();
    v2(root, "sys/fs/cgroup", 2048, 1024);
    check(root, 2048, 1024);
    write(root, "proc/self/cgroup", "0::/tenant/worker\n");
    v2(root, "sys/fs/cgroup/tenant", 1024, 960);
    v2(root, "sys/fs/cgroup/tenant/worker", 512, 16);
    check(root, 512, 64);
    assert_eq!(automatic_hard_limit(read_sample(root)), 128 * MIB as usize);

    write(root, "sys/fs/cgroup/tenant/worker/memory.max", "max\n");
    check(root, 1024, 64);
    write(
        root,
        "sys/fs/cgroup/tenant/memory.current",
        (1030 * MIB).to_string(),
    );
    check(root, 1024, 0);
}

#[test]
fn v1_memory_membership_wins_over_a_hybrid_unified_mount() {
    let dir = fixture("0::/\n5:cpu,memory:/\n", &format!("{V2}{V1}"));
    let root = dir.path();
    v1(root, "sys/fs/cgroup/memory", 512, 400);
    write(root, "sys/fs/cgroup/memory.max", (1024 * MIB).to_string());
    check(root, 512, 112);

    write(root, "proc/self/cgroup", "5:cpu,memory:/a/b\n0::/\n");
    v1(root, "sys/fs/cgroup/memory/a", 256, 200);
    v1(root, "sys/fs/cgroup/memory/a/b", 128, 16);
    check(root, 128, 56);
    write(
        root,
        "sys/fs/cgroup/memory/a/b/memory.limit_in_bytes",
        "9223372036854771712\n",
    );
    check(root, 256, 56);
    write(root, "sys/fs/cgroup/memory/a/memory.use_hierarchy", "0\n");
    check(root, 4096, 3072);
}

#[test]
fn finite_zero_limit_cannot_select_the_missing_memory_fallback() {
    let dir = fixture("0::/\n", V2);
    let root = dir.path();
    v2(root, "sys/fs/cgroup", 0, 1);
    check(root, 0, 0);
    assert_eq!(automatic_hard_limit(read_sample(root)), 4096);
}

#[test]
fn partial_files_never_borrow_usage_from_a_different_scope() {
    let dir = fixture("0::/job\n", V2);
    let root = dir.path();
    v2(root, "sys/fs/cgroup", 1024, 768);
    v2(root, "sys/fs/cgroup/job", 512, 128);
    write(root, "sys/fs/cgroup/job/memory.current", "invalid\n");
    check(root, 512, 256);
    write(root, "sys/fs/cgroup/memory.max", "max\n");
    check(root, 512, 512);

    write(root, "sys/fs/cgroup/job/memory.max", "unreadable\n");
    v1(root, "sys/fs/cgroup/memory", 128, 96);
    check(root, 4096, 3072);
}

#[test]
fn bind_mount_uses_component_prefix_and_stops_at_its_visible_root() {
    let mounts = "8 1 0:1 /team /wrong rw - cgroup2 none rw\n\
                  9 1 0:1 /team\\040one /custom\\040path rw - cgroup2 none rw\n";
    let dir = fixture("0::/team one/job:42\n", mounts);
    let root = dir.path();
    v2(root, "wrong", 64, 63);
    v2(root, ".", 32, 30);
    v2(root, "custom path", 768, 700);
    v2(root, "custom path/job:42", 256, 20);
    check(root, 256, 68);

    // Both mounts cover the same worker, but only one exposes the higher limit.
    write(root, "proc/self/mountinfo", format!("{mounts}{V2}"));
    v2(root, "sys/fs/cgroup/team one/job:42", 256, 20);
    v2(root, "sys/fs/cgroup", 1024, 1018);
    check(root, 256, 6);
}

#[test]
fn missing_hierarchy_and_invalid_paths_use_the_host() {
    let dir = fixture("", "");
    let root = dir.path();
    check(root, 4096, 3072);
    write(root, "proc/self/mountinfo", V2);
    v2(root, "sys/fs/other", 256, 42);
    for membership in ["3:cpu:/\n", "0::/../other\n", "0::relative\n", "broken"] {
        write(root, "proc/self/cgroup", membership);
        check(root, 4096, 3072);
    }
    write(root, "proc/self/mountinfo", V1);
    v1(root, "sys/fs/cgroup/memory", 128, 100);
    for membership in ["x:memory:/\n", "0:memory:/\n", "1:memoryx:/\n"] {
        write(root, "proc/self/cgroup", membership);
        check(root, 4096, 3072);
    }
}

#[tokio::test]
async fn explicit_limit_and_host_fallback_are_preserved() {
    assert_eq!(
        resolve_direct_buffer_hard_limit(96 * MIB as usize).await,
        96 * MIB as usize
    );
    let dir = fixture("0::/\n", V2);
    let root = dir.path();
    v2(root, "sys/fs/cgroup", 8192, 1);
    check(root, 4096, 3072);
    write(
        root,
        "proc/meminfo",
        "MemTotal: 4194304 kB\nMemAvailable: 0 kB\n",
    );
    check(root, 4096, 0);
    fs::remove_file(root.join("proc/meminfo")).unwrap();
    check(root, 8192, 8191);
    write(root, "sys/fs/cgroup/memory.max", "max");
    assert_eq!(automatic_hard_limit(read_sample(root)), 512 * MIB as usize);
}
