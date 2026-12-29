// SPDX-License-Identifier: AGPL-3.0-or-later
use super::*;
use std::{collections::VecDeque, thread};

struct State<'a> {
    routes: BTreeMap<Target, Routing<'a>>,
    failed: BTreeMap<Target, Vec<u64>>,
    pending: VecDeque<Item>,
    active: usize,
    launch_active: usize,
    buffer: u64,
    temporary: u64,
    report: ParallelReport,
    error: Option<Error>,
}

impl State<'_> {
    // All workers admitted during a phase have distinct targets. Bypass
    // jobs that cannot currently fit, but never cross the launch barrier.
    fn admit(&mut self, selected: &Selection, limits: Limits) -> Option<Item> {
        let optional = self.pending.front()?.0;
        if optional && self.launch_active != 0 {
            return None;
        }
        let i = self
            .pending
            .iter()
            .take_while(|j| j.0 == optional)
            .position(|j| {
                let w = selected.routes[&j.2].work;
                w.buffer <= limits.buffer - self.buffer
                    && w.temporary <= limits.temporary - self.temporary
            })?;
        let item = self.pending.remove(i)?;
        let work = selected.routes[&item.2].work;
        self.active += 1;
        self.launch_active += usize::from(!optional);
        self.buffer += work.buffer;
        self.temporary += work.temporary;
        self.report.peak_active = self.report.peak_active.max(self.active);
        self.report.peak_buffer = self.report.peak_buffer.max(self.buffer);
        self.report.peak_temporary = self.report.peak_temporary.max(self.temporary);
        Some(item)
    }
}

impl Executor<'_> {
    /// Run independent targets concurrently. Writes are serialized. On error
    /// drain admitted phases before returning the partial report.
    pub fn execute_set_parallel(
        &self,
        plan: &Plan,
        routes: &[Routing<'_>],
        options: Parallel,
        tokens: &BTreeMap<u64, Cancellation>,
        report: &mut ParallelReport,
        write: impl FnMut(Target, Slice, &[u8]) -> Result<()> + Send,
    ) -> Result<()> {
        *report = ParallelReport::default();
        if options.workers == 0 {
            return Err(Error::Invalid);
        }
        let mut limits = options.limits;
        limits.buffer = limits.buffer.min(self.queue.route_budget());
        let preview = self.preview_set(plan, routes, limits)?;
        report.set.charged = preview.paid_metadata;
        let Some(selected) = preview.selected.as_ref() else {
            report.set.preview = Some(preview);
            return Err(Error::Limit);
        };
        let pool = Mutex::new(limits.network - selected.network);
        let routes = routes
            .iter()
            .map(|&r| (r.target, bounded(r, limits)))
            .collect();
        let pending = schedule(plan, selected, &routes)?;
        let workers = options
            .workers
            .min(pending.len())
            .min(routes.len())
            .min(self.queue.route_parallel());
        let state = Mutex::new(State {
            routes,
            failed: BTreeMap::new(),
            pending: pending.into(),
            active: 0,
            launch_active: 0,
            buffer: 0,
            temporary: 0,
            report: std::mem::take(report),
            error: None,
        });
        let changed = Condvar::new();
        let writer = Mutex::new(write);
        let worker = || -> Result<()> {
            loop {
                let mut s = state.lock().unwrap();
                let (optional, _, target, phase, reserved) = loop {
                    if s.error.is_some() || s.pending.is_empty() {
                        return Ok(());
                    }
                    if let Some(item) = s.admit(selected, limits) {
                        break item;
                    }
                    s = changed.wait(s).unwrap();
                };
                let mut route = s.routes[&target];
                let failures = s.failed.remove(&target);
                drop(s);

                let q = &selected.routes[&target];
                configure(&mut route, q, phase, reserved)?;
                let paid = route.policy.paid_metadata;
                let mut credit = Credit {
                    pool: &pool,
                    held: paid.checked_add(reserved).ok_or(Error::Limit)?,
                    limit: route.policy.network_budget,
                    buffer: q.work.buffer,
                    temporary: q.work.temporary,
                };
                route.policy.network_budget = credit.held;
                let (result, batch_failed, status) = self.run_step(
                    plan,
                    route,
                    tokens,
                    failures.as_ref(),
                    |t, s, b| writer.lock().unwrap()(t, s, b),
                    q,
                    phase,
                    Some(&mut credit),
                );
                let charged = result.charged.saturating_sub(paid);
                credit.resize(paid + charged, &mut pool.lock().unwrap())?;
                let mut s = state.lock().unwrap();
                s.active -= 1;
                s.launch_active -= usize::from(!optional);
                s.buffer -= q.work.buffer;
                s.temporary -= q.work.temporary;
                let cfg = s.routes.get_mut(&target).unwrap();
                cfg.policy.knr1 &= !batch_failed;
                cfg.policy.network_budget = cfg
                    .policy
                    .network_budget
                    .checked_sub(charged)
                    .ok_or(Error::Limit)?;
                cfg.max_replans = cfg.max_replans.saturating_sub(result.replans);
                for (&id, o) in &result.delivery.consumers {
                    if o.error.is_some() {
                        s.failed.entry(target).or_default().push(id)
                    }
                }
                s.report.set.charged = s
                    .report
                    .set
                    .charged
                    .checked_add(charged)
                    .ok_or(Error::Limit)?;
                s.report.set.steps.push(Step {
                    target,
                    required: !optional,
                    reserved,
                    charged,
                    result,
                });
                if let Err(e) = status {
                    s.error.get_or_insert(e);
                }
                changed.notify_all();
            }
        };
        let stop = |e| {
            state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .error
                .get_or_insert(e);
            changed.notify_all();
        };
        thread::scope(|scope| {
            for _ in 0..workers {
                let task = || match std::panic::catch_unwind(std::panic::AssertUnwindSafe(worker)) {
                    Ok(Ok(())) => (),
                    Ok(Err(e)) => stop(e),
                    Err(panic) => {
                        stop(Error::Cancelled);
                        std::panic::resume_unwind(panic)
                    }
                };
                if let Err(e) = thread::Builder::new().spawn_scoped(scope, task) {
                    stop(Error::Io(e));
                    break;
                }
            }
        });
        let s = state.into_inner().unwrap();
        *report = s.report;
        report.set.preview = Some(preview);
        s.error.map_or(Ok(()), Err)
    }
}
