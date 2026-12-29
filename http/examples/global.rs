// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline synthetic multi-object benchmark. No server, cache or file writes.
use kitsunebi_core::tree::GROUP;
use kitsunebi_http::selection::delivery::{
    Coverage, Request, Revision, Target,
    cost::{Policy, Transport},
    global::{Goal, Limits},
    plan,
};
use std::time::Instant;

fn main() -> Result<(), kitsunebi_http::Error> {
    let revision = Revision {
        snapshot: [1; 32],
        installation: 1,
        generation: 0,
    };
    let mut targets = vec![];
    let mut requests = vec![];
    for i in 0..417u64 {
        let large = i < 17;
        let t = Target {
            root: *blake3::hash(&i.to_le_bytes()).as_bytes(),
            size: if large { 1 << 20 } else { 731 },
            scope: [0; 32],
            representation: 0,
        };
        targets.push(t);
        for offset in if large {
            &[0, 2 * GROUP as u64][..]
        } else {
            &[0][..]
        } {
            let r = Request {
                target: t,
                offset: *offset,
                len: t.size.min(GROUP as u64),
                consumer: i,
                rank: 0,
                required: i < 8,
            };
            requests.push(r);
            requests.push(Request {
                consumer: 1000 + i,
                ..r
            });
        }
    }
    let p = plan(
        revision,
        &requests,
        Coverage {
            revision,
            ranges: &[],
        },
    )?;
    let comparisons = targets
        .iter()
        .enumerate()
        .map(|(i, &t)| {
            p.compare_routes(
                t,
                Policy {
                    network_bps: 10 << 20,
                    disk_bps: 500 << 20,
                    decode_bps: 200 << 20,
                    verify_bps: 1000 << 20,
                    latency_us: 1000 * (1 + i as u64 % 17),
                    seek_us: 100,
                    network_budget: u64::MAX,
                    buffer_budget: 1 << 20,
                    temporary_budget: 0,
                    paid_metadata: 0,
                    knr1: true,
                    bridge_budget: 0,
                },
                &[],
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let base = Limits {
        network: u64::MAX,
        goal: Goal::Complete,
        temporary: 0,
        buffer: 1 << 20,
        max_states: 20000,
    };
    let free = p.optimize_set(&comparisons, base)?;
    let min = free.minimum_network.unwrap();
    let budget = min + (free.selected.unwrap().network - min) * 8 / 17;
    for limits in [
        base,
        Limits {
            network: budget,
            ..base
        },
        Limits {
            goal: Goal::Launch,
            network: budget,
            ..base
        },
    ] {
        let mut times = vec![];
        for _ in 0..101 {
            let start = Instant::now();
            let preview = p.optimize_set(&comparisons, limits)?;
            times.push(start.elapsed().as_micros());
            assert!(preview.selected.is_some());
        }
        times.sort_unstable();
        let preview = p.optimize_set(&comparisons, limits)?;
        let s = preview.selected.unwrap();
        assert_eq!(s.routes.len(), 417);
        let batches = s
            .routes
            .values()
            .filter(|q| q.transport == Transport::Knr1)
            .count();
        println!(
            "{:?} bytes={} calls={} batches={} launch_us={} total_us={} states={} planner_us_p50={} planner_us_p95={}",
            limits.goal,
            s.network,
            s.requests,
            batches,
            s.required_us,
            s.total_us,
            preview.states,
            times[50],
            times[95]
        );
    }
    Ok(())
}
