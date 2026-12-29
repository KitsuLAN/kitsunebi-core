// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use crate::selection::delivery::global::{Parallel, ParallelReport, Selection};
mod parallel;

type Item = (bool, u32, Target, Option<bool>, u64);

fn schedule(
    plan: &Plan,
    selected: &Selection,
    by_target: &BTreeMap<Target, Routing<'_>>,
) -> Result<Vec<Item>> {
    let mut ranks = BTreeMap::new();
    for r in plan.runs().iter().filter(|r| !r.verified) {
        let pair = ranks.entry(r.target).or_insert([None::<u32>; 2]);
        let rank = &mut pair[usize::from(!r.required)];
        *rank = Some(rank.unwrap_or(u32::MAX).min(r.rank));
    }
    let mut schedule = Vec::new();
    for (t, [launch, background]) in ranks {
        let q = &selected.routes[&t];
        let bytes = q.work.network()?;
        let route = &by_target[&t];
        let install = q
            .offer
            .is_some_and(|i| matches!(route.inputs[i], RouteInput::Install { .. }));
        if let (Some(a), Some(b), false) = (launch, background, install) {
            schedule.push((false, a, t, Some(true), q.required_network));
            schedule.push((true, b, t, Some(false), bytes - q.required_network));
        } else {
            schedule.push((
                launch.is_none(),
                launch.or(background).unwrap(),
                t,
                None,
                bytes,
            ));
        }
    }
    schedule.sort_unstable();

    Ok(schedule)
}
fn configure(route: &mut Routing<'_>, q: &Quote, phase: Option<bool>, reserved: u64) -> Result<()> {
    // Preserve the second phase under the object cap as well as the set cap.
    let later = if phase == Some(true) {
        q.work
            .network()?
            .checked_sub(reserved)
            .ok_or(Error::Limit)?
    } else {
        0
    };
    route.policy.network_budget = route
        .policy
        .network_budget
        .checked_sub(later)
        .ok_or(Error::Limit)?;
    if phase == Some(false) {
        route.policy.bridge_budget = route.policy.bridge_budget.saturating_sub(q.required_extra);
    }

    Ok(())
}

pub(super) struct Credit<'a> {
    #[cfg(feature = "bittorrent")]
    pub(super) overlap: bool,
    pub(super) sample: Option<super::Trace>,
    pub(super) pool: &'a Mutex<u64>,
    pub(super) held: u64, // includes this target's paid metadata
    pub(super) limit: u64,
    pub(super) buffer: u64,
    pub(super) temporary: u64,
}

impl Credit<'_> {
    pub(super) fn resize(&mut self, needed: u64, free: &mut u64) -> Result<()> {
        if needed > self.limit {
            return Err(Error::Limit);
        }
        if needed > self.held {
            *free = free.checked_sub(needed - self.held).ok_or(Error::Limit)?;
        } else {
            *free = free.checked_add(self.held - needed).ok_or(Error::Limit)?;
        }
        self.held = needed;
        Ok(())
    }
}
use crate::selection::delivery::global::{Limits, Preview, SetReport, Step};

fn bounded<'a>(mut route: Routing<'a>, limits: Limits) -> Routing<'a> {
    route.policy.buffer_budget = route.policy.buffer_budget.min(limits.buffer);
    route.policy.temporary_budget = route.policy.temporary_budget.min(limits.temporary);
    route
}

impl Executor<'_> {
    #[allow(clippy::too_many_arguments)]
    fn run_step(
        &self,
        plan: &Plan,
        route: Routing<'_>,
        tokens: &BTreeMap<u64, Cancellation>,
        failed: Option<&Vec<u64>>,
        write: impl FnMut(Target, Slice, &[u8]) -> Result<()>,
        q: &Quote,
        phase: Option<bool>,
        credit: Option<&mut Credit<'_>>,
    ) -> (RoutedReport, bool, Result<()>) {
        let mut adjusted;
        let controls = if let Some(ids) = failed {
            adjusted = tokens.clone();
            for &id in ids {
                let cancel = Cancellation::default();
                cancel.cancel();
                adjusted.insert(id, cancel);
            }
            &adjusted
        } else {
            tokens
        };
        let mut result = RoutedReport::default();
        let mut batch_failed = false;
        let status = self.drive(
            plan,
            route,
            controls,
            &mut result,
            write,
            Some(Fixed {
                credit,
                quote: (q.transport != Transport::Knr1 || route.policy.knr1).then_some(q),
                batch_failed: &mut batch_failed,
                phase,
            }),
        );

        (result, batch_failed, status)
    }

    pub fn preview_set(
        &self,
        plan: &Plan,
        routes: &[Routing<'_>],
        limits: Limits,
    ) -> Result<Preview> {
        if self.revision != plan.revision() {
            return Err(Error::Stale);
        }
        let quotes = routes
            .iter()
            .map(|&r| self.preview_routed(plan, &bounded(r, limits)))
            .collect::<Result<Vec<_>>>()?;
        plan.optimize_set(&quotes, limits)
    }

    /// All targets are priced before admission. A retry may spend only unreserved
    /// credit. Queue barriers and per-target policies remain effective.
    pub fn execute_set(
        &self,
        plan: &Plan,
        routes: &[Routing<'_>],
        limits: Limits,
        tokens: &BTreeMap<u64, Cancellation>,
        report: &mut SetReport,
        mut write: impl FnMut(Target, Slice, &[u8]) -> Result<()>,
    ) -> Result<()> {
        *report = SetReport::default();
        let preview = self.preview_set(plan, routes, limits)?;
        report.charged = preview.paid_metadata;
        let preview = report.preview.insert(preview);
        let selected = preview.selected.as_ref().ok_or(Error::Limit)?;
        let mut future = selected.network - preview.paid_metadata;
        let mut by_target: BTreeMap<_, _> = routes
            .iter()
            .map(|&r| (r.target, bounded(r, limits)))
            .collect();
        let schedule = schedule(plan, selected, &by_target)?;
        let mut failures = BTreeMap::<Target, Vec<u64>>::new();
        for (optional, _, target, phase, reserved) in schedule {
            let q = &selected.routes[&target];
            let cfg = by_target.get_mut(&target).unwrap();
            let mut route = *cfg;
            future = future.checked_sub(reserved).ok_or(Error::Limit)?;
            let available = limits
                .network
                .checked_sub(report.charged)
                .and_then(|n| n.checked_sub(future))
                .ok_or(Error::Limit)?;
            let paid = route.policy.paid_metadata;
            configure(&mut route, q, phase, reserved)?;
            route.policy.network_budget = route
                .policy
                .network_budget
                .min(available.saturating_add(paid));
            let (result, batch_failed, status) = self.run_step(
                plan,
                route,
                tokens,
                failures.get(&target),
                &mut write,
                q,
                phase,
                None,
            );
            if batch_failed {
                cfg.policy.knr1 = false;
            }
            let charged = result.charged.saturating_sub(paid);
            report.charged = report.charged.checked_add(charged).ok_or(Error::Limit)?;
            cfg.policy.network_budget = cfg
                .policy
                .network_budget
                .checked_sub(charged)
                .ok_or(Error::Limit)?;
            cfg.max_replans = cfg.max_replans.saturating_sub(result.replans);
            for (&id, o) in &result.delivery.consumers {
                if o.error.is_some() {
                    failures.entry(target).or_default().push(id)
                }
            }
            report.steps.push(Step {
                target,
                required: !optional,
                reserved,
                charged,
                result,
            });
            status?;
        }
        Ok(())
    }
}
