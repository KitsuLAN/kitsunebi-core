// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline route comparison for a synthetic 1 MiB target.
use kitsunebi_core::tree::GROUP;
use kitsunebi_http::selection::delivery::{
    Coverage, Request, Revision, Target, Verified,
    cost::{Offer, Policy, Source},
    plan,
};

fn main() -> Result<(), kitsunebi_http::Error> {
    let mib = 1 << 20;
    let group = GROUP as u64;
    let revision = Revision {
        snapshot: [1; 32],
        installation: 1,
        generation: 0,
    };
    let target = Target {
        scope: [0; 32],
        representation: 0,
        size: mib,
        root: *blake3::hash(&vec![42; mib as usize]).as_bytes(),
    };
    let requests = [Request {
        target,
        consumer: 0,
        offset: 0,
        len: 3 * group,
        rank: 0,
        required: true,
    }];
    let ranges = [Verified {
        target,
        offset: group,
        len: group,
    }];
    let pending = plan(
        revision,
        &requests,
        Coverage {
            revision,
            ranges: &ranges,
        },
    )?;
    let cache = Offer::local(
        revision,
        target,
        Source::Cache,
        vec![0..group, 2 * group..3 * group],
    )?;
    for (latency_us, knr1, have_cache) in [
        (0, true, false),
        (20_000, true, false),
        (20_000, false, false),
        (20_000, true, true),
    ] {
        let policy = Policy {
            network_bps: 10 * mib,
            disk_bps: 500 * mib,
            decode_bps: 200 * mib,
            verify_bps: 1000 * mib,
            latency_us,
            seek_us: 100,
            network_budget: mib,
            buffer_budget: mib,
            temporary_budget: mib,
            paid_metadata: 0,
            knr1,
            bridge_budget: group,
        };
        let offers = if have_cache {
            std::slice::from_ref(&cache)
        } else {
            &[]
        };
        let report = pending.compare_routes(target, policy, offers)?;
        println!(
            "delay={latency_us} us knr1={knr1} cache={have_cache} reason={:?}",
            report.reason()
        );
        for (i, q) in report.alternatives.iter().enumerate() {
            let mark = if Some(i) == report.selected { "*" } else { " " };
            println!(
                "{mark} source={:?} transport={:?} bytes={} requests={} disk={} us={} rejected={:?}",
                q.source,
                q.transport,
                q.work.network()?,
                q.work.requests,
                q.work.disk_read,
                q.total_us,
                q.rejected
            );
        }
    }
    Ok(())
}
