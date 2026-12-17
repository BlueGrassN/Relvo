//! Observe real listener and connected upstream sockets in the child process.
use super::*;

type Buffers = (usize, usize);

async fn udp_kernel_buffers(port: u16, count: usize) -> (usize, usize) {
    let filter = format!(":{port}");
    let report = stdout(Command::new("ss").args(["-HOnuam", "sport", "=", &filter])).await;
    // The standard profile binds a SO_REUSEPORT group (`udp_workers`
    // sockets share the listener port); every matching socket must
    // report the same buffers, so collect them all instead of
    // assuming exactly one listener socket.
    assert_eq!(
        report.lines().filter(|s| s.contains("skmem:(")).count(),
        count,
        "{report}"
    );
    let mut found: Option<(usize, usize)> = None;
    for line in report.lines().filter(|line| line.contains("skmem:(")) {
        let (_, stats) = line.split_once("skmem:(").unwrap();
        let (fields, _) = stats.split_once(')').unwrap();
        let get = |key| {
            let value = fields.split(',').find_map(|s| s.strip_prefix(key)).unwrap();
            value.parse::<usize>().unwrap()
        };
        let buffers = (get("rb"), get("tb"));
        match found {
            None => found = Some(buffers),
            Some(expected) => assert_eq!(buffers, expected, "sockets disagree: {report}"),
        }
    }
    found.unwrap_or_else(|| panic!("no socket bound to port {port}: {report}"))
}

async fn udp_reference_buffers() -> [Buffers; 3] {
    let script = "
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    options = (socket.SO_RCVBUF, socket.SO_SNDBUF)
    def buffers():
        return tuple(sock.getsockopt(socket.SOL_SOCKET, opt) for opt in options)
    print(*buffers())
    if buffers()[0] < 256 * 1024:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 * 1024)
    print(*buffers())
    for opt in options:
        sock.setsockopt(socket.SOL_SOCKET, opt, 32768)
    print(*buffers())
";
    let report = stdout(Command::new("python3").args(["-I", "-c", script])).await;
    let pair = |line: &str| {
        let (rb, tb) = line.split_once(' ').unwrap();
        (rb.parse().unwrap(), tb.parse().unwrap())
    };
    let mut rows = report.lines().map(pair);
    let [default, tuned, low] = std::array::from_fn(|_| rows.next().unwrap());
    assert!(rows.next().is_none());
    assert_ne!(default.0, low.0, "receive buffers must be distinguishable");
    assert_ne!(default.1, low.1, "send buffers must be distinguishable");
    [default, tuned, low]
}

async fn check_udp_profile(
    args: &[&str],
    config_extra: &str,
    workers: usize,
    expected_listener: Buffers,
    expected_session: Buffers,
) {
    use tokio::net::UdpSocket;
    let args = [CONFIG_ARGS, args].concat();
    let origin = UdpSocket::bind(BIND).await.unwrap();
    let client = UdpSocket::bind(BIND).await.unwrap();
    let dir = Fixture::new();
    let (mut child, listen) = retry_bind(async || {
        let lease = UdpSocket::bind(BIND).await.unwrap();
        let listen = lease.local_addr().unwrap();
        let rules = rule(RULE, listen, DIRECT, origin.local_addr().unwrap().port());
        dir.write(
            "rules.toml",
            config(config_extra, &rules.replace("'tcp'", "'udp'")),
        );
        drop(lease);
        let child = dir.startup(&args).await?;
        Ok((child, listen))
    })
    .await;
    dir.exchange_while_serving(&mut child, async {
        client.send_to(REQUEST, listen).await.unwrap();
        let mut data = [0; 64];
        let (n, upstream) = origin.recv_from(&mut data).await.unwrap();
        assert_eq!(&data[..n], REQUEST);
        assert_ne!(upstream.port(), listen.port());
        origin.send_to(REPLY, upstream).await.unwrap();
        let (n, peer) = client.recv_from(&mut data).await.unwrap();
        assert_eq!((peer, &data[..n]), (listen, REPLY));
        assert_eq!(
            udp_kernel_buffers(listen.port(), workers).await,
            expected_listener
        );
        assert_eq!(
            udp_kernel_buffers(upstream.port(), 1).await,
            expected_session
        );
    })
    .await;
    stop(&mut child).await;
}

#[tokio::test]
#[ignore = "requires scripts/test-loopback-netns.sh cli, python3 and iproute2 ss"]
async fn low_memory_udp_applies_buffers_to_listener_and_session() {
    require_loopback_namespace();
    let [_, _, low] = udp_reference_buffers().await;
    check_udp_profile(&["--low-memory"], "", 1, low, low).await;
    check_udp_profile(&["--low-memory"], "udp_workers = 2\n", 2, low, low).await;
}

#[tokio::test]
#[ignore = "requires scripts/test-loopback-netns.sh cli, python3, iproute2 ss and MemTotal > 256 MiB"]
async fn automatic_standard_udp_tunes_only_the_listener() {
    require_loopback_namespace();
    let report = fs::read_to_string("/proc/meminfo").unwrap();
    let total = report
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .expect("/proc/meminfo must report MemTotal");
    let kib: u64 = total.trim().strip_suffix(" kB").unwrap().parse().unwrap();
    assert!(
        kib > 256 * 1024,
        "automatic Standard requires MemTotal > 256 MiB, found {kib} KiB"
    );
    let [default, tuned, _] = udp_reference_buffers().await;
    let workers = std::thread::available_parallelism().unwrap().get().min(16);
    check_udp_profile(&[], "", workers, tuned, default).await;
    check_udp_profile(&[], "udp_workers = 4\n", 4, default, default).await;
}
