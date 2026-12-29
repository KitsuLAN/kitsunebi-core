// SPDX-License-Identifier: AGPL-3.0-or-later
//! Client for tests/routing/run.sh, with a pinned synthetic root.
use kitsunebi_http::{
    Access, Client, Error,
    queue::InstallQueue,
    selection::delivery::{cost::Policy, *},
};
const G: u64 = 16384;
const M: u64 = 1 << 20;
fn main() -> Result<(), Error> {
    let args: Vec<_> = std::env::args().collect();
    let mode = args[3].as_str();
    let root = *blake3::Hash::from_hex(&args[2]).unwrap().as_bytes();
    let t = Target {
        root,
        size: M,
        scope: [0; 32],
        representation: 0,
    };
    let rev = Revision {
        snapshot: root,
        installation: 1,
        generation: 0,
    };
    let client = Client::new(&args[1])?;
    let session = client.blob(root, M, Access::Public)?.session(0)?;
    let queue = InstallQueue::new(1, M, 0)?;
    let exec = Executor::new(&queue, rev, [(t, &session)])?;
    let p = plan(
        rev,
        &[Request {
            target: t,
            consumer: 0,
            offset: 0,
            len: 3 * G,
            rank: 0,
            required: true,
        }],
        Coverage {
            revision: rev,
            ranges: &[Verified {
                target: t,
                offset: G,
                len: G,
            }],
        },
    )?;
    let policy = Policy {
        network_bps: 10 * M,
        disk_bps: 500 * M,
        decode_bps: 200 * M,
        verify_bps: 1000 * M,
        latency_us: 20000,
        seek_us: 100,
        network_budget: 50000,
        buffer_budget: M,
        temporary_budget: 0,
        paid_metadata: 0,
        knr1: matches!(mode, "knr1" | "gone" | "deny"),
        bridge_budget: if mode == "bridge" { G } else { 0 },
    };
    let mut report = RoutedReport::default();
    let mut offsets = vec![];
    let then = std::time::Instant::now();
    let result = exec.execute_routed(
        &p,
        Routing {
            target: t,
            policy,
            inputs: &[],
            max_replans: 1,
        },
        &Default::default(),
        &mut report,
        |_, s, b| {
            assert_eq!(b.len() as u64, G);
            assert!(b.iter().all(|&x| x == (s.offset / G) as u8));
            offsets.push(s.offset);
            Ok(())
        },
    );
    let elapsed = then.elapsed().as_micros();
    if mode == "deny" {
        assert!(matches!(result, Err(Error::Status(403))));
        assert!(offsets.is_empty());
    } else {
        result?;
        assert_eq!(offsets, [0, 2 * G]);
        assert_eq!(
            report.charged,
            match mode {
                "gone" => 33590,
                "verified" => 33552,
                "knr1" => 33676,
                "bridge" => 49608,
                _ => panic!(),
            }
        );
    }
    assert_eq!(report.replans, u32::from(mode == "gone"));
    let stats = session.stats();
    assert_eq!(stats.repeated_bytes, 0);
    println!(
        "{elapsed},{},{},{}",
        report.charged, stats.data_bytes, report.replans
    );
    Ok(())
}
