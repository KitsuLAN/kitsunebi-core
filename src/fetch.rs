// SPDX-License-Identifier: AGPL-3.0-or-later
// Устройство — по ADR 039 deCDN «Multi-Source Parallel Fetch Scheduling»
// (https://github.com/decdn/decdn/blob/main/adr/039-multi-source-parallel-fetch.md, © авторы deCDN,
// MIT OR Apache-2.0): сегменты по группам, запрос на источник, перехват хвоста, сторож, переназначение
// только непроверенного остатка, остановка по ходу всей загрузки. Переписано без ввода-вывода и
// платежей, параметры — под HTTP к узлу Kitsunebi (Р304).
//! Планировщик загрузки файла с одного или нескольких источников (Р304) — машина состояний без
//! ввода-вывода: что запросить у какого источника, решает она, а сеть, проверку и запись делает
//! драйвер (воркер загрузок клиента, потом — Tauri).
//!
//! - Файл — группы по 16 КиБ (Р208); проверенные помечены в карте (`snapshot` — её байты, по ним
//!   загрузка продолжается после перезагрузки).
//! - **Сегмент** — непрерывный кусок недостающих групп, не больше `segment_groups`; у источника за
//!   раз — один запрос.
//! - **Перехват хвоста**: освободившийся источник, которому нечего брать, забирает конец самого
//!   длинного чужого остатка (не меньше `min_steal_groups`), прежнему оставив `victim_keep_groups` за
//!   его фронтом; прежнему источнику уходит `Shorten`.
//! - **Сторож**: запрос без проверенных групп дольше `watchdog_ms` — источник «встал»: его остаток
//!   снова свободен, источник остывает. Остывание растёт вдвое до `max_cooldown_ms`, проверенные
//!   группы сбрасывают его.
//! - **Остановка** — по ходу всей загрузки: ни одной проверенной группы дольше `give_up_ms` — `GiveUp`.

/// Номер источника — выбирает драйвер.
pub type SourceId = u32;

/// Параметры. По умолчанию — для HTTP к узлу: сегмент 4 МиБ (доказательство на запрос — около 1 КБ),
/// перехват — от 1 МиБ, прежнему источнику — 256 КиБ.
#[derive(Clone, Debug)]
pub struct Config {
    pub group: u64,
    pub segment_groups: u64,
    pub min_steal_groups: u64,
    pub victim_keep_groups: u64,
    pub watchdog_ms: u64,
    pub cooldown_ms: u64,
    pub max_cooldown_ms: u64,
    /// `None` — не сдаваться (человек сам отменит).
    pub give_up_ms: Option<u64>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            group: crate::tree::GROUP as u64,
            segment_groups: 256,
            min_steal_groups: 64,
            victim_keep_groups: 16,
            watchdog_ms: 10_000,
            cooldown_ms: 1_000,
            max_cooldown_ms: 30_000,
            give_up_ms: None,
        }
    }
}

/// Что сделать драйверу.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Запросить у источника группы `first..end`: байты `first * group .. min(end * group, size)`.
    Request {
        source: SourceId,
        first: u64,
        end: u64,
    },
    /// Источнику хватит групп до `end`: остальное взял другой. Запрос можно оборвать, дойдя до `end`.
    Shorten { source: SourceId, end: u64 },
    /// Все группы проверены.
    Done,
    /// Ни одной проверенной группы дольше `give_up_ms`.
    GiveUp,
}

/// Чем кончился запрос, кроме удачи.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Связь оборвалась или ответ кончился раньше.
    Broken,
    /// Байты не сошлись с адресом файла.
    Corrupt,
    /// Источник занят и просит подождать (например, узел собирает копию из роя).
    Busy { retry_after_ms: u64 },
    /// Источник отказал насовсем: этого файла у него нет или нет доступа.
    Refused,
}

#[derive(Clone, Debug)]
struct Lane {
    /// Первая непроверенная группа запроса.
    next: u64,
    end: u64,
    last_progress: u64,
}

#[derive(Clone, Debug)]
struct Source {
    id: SourceId,
    lane: Option<Lane>,
    cool_until: u64,
    cooldown: u64,
    removed: bool,
}

pub struct Fetch {
    config: Config,
    size: u64,
    groups: u64,
    have: Vec<u64>,
    missing: u64,
    sources: Vec<Source>,
    last_progress: u64,
    actions: Vec<Action>,
    finished: bool,
}

impl Fetch {
    /// Загрузка файла размера `size`; `have` — карта из прошлого `snapshot` (или `None`).
    pub fn new(size: u64, config: Config, have: Option<&[u8]>, now: u64) -> Fetch {
        let groups = size.div_ceil(config.group);
        let words = groups.div_ceil(64) as usize;
        let mut bitmap = vec![0u64; words];

        if let Some(bytes) = have {
            for (i, word) in bitmap.iter_mut().enumerate() {
                let mut b = [0u8; 8];
                for (j, byte) in b.iter_mut().enumerate() {
                    *byte = bytes.get(i * 8 + j).copied().unwrap_or(0);
                }
                *word = u64::from_le_bytes(b);
            }
            // Хвост за последней группой — нули.
            if groups % 64 != 0
                && let Some(last) = bitmap.last_mut()
            {
                *last &= (1u64 << (groups % 64)) - 1;
            }
        }

        let have_count: u64 = bitmap.iter().map(|w| w.count_ones() as u64).sum();
        let mut fetch = Fetch {
            config,
            size,
            groups,
            have: bitmap,
            missing: groups - have_count,
            sources: Vec::new(),
            last_progress: now,
            actions: Vec::new(),
            finished: false,
        };
        fetch.schedule(now);
        fetch
    }

    /// Карта проверенных групп — байтами, по 1 биту на группу.
    pub fn snapshot(&self) -> Vec<u8> {
        let mut bytes: Vec<u8> = self.have.iter().flat_map(|w| w.to_le_bytes()).collect();
        bytes.truncate(self.groups.div_ceil(8) as usize);
        bytes
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Сколько байтов уже проверено.
    pub fn verified_bytes(&self) -> u64 {
        let full = self.groups - self.missing;
        let last_missing = self.groups > 0 && !self.has(self.groups - 1);
        let tail = self.size - (self.groups.saturating_sub(1)) * self.config.group;
        if self.groups == 0 {
            0
        } else if last_missing {
            full * self.config.group
        } else {
            (full - 1) * self.config.group + tail
        }
    }

    pub fn add_source(&mut self, id: SourceId, now: u64) {
        if let Some(source) = self.sources.iter_mut().find(|s| s.id == id) {
            source.removed = false;
        } else {
            self.sources.push(Source {
                id,
                lane: None,
                cool_until: 0,
                cooldown: self.config.cooldown_ms,
                removed: false,
            });
            self.sources.sort_by_key(|s| s.id);
        }
        self.schedule(now);
    }

    pub fn remove_source(&mut self, id: SourceId, now: u64) {
        if let Some(source) = self.sources.iter_mut().find(|s| s.id == id) {
            source.removed = true;
            source.lane = None;
        }
        self.schedule(now);
    }

    /// Источник прислал проверенные группы `first..end`. Запрос источника остаётся открытым, пока
    /// драйвер не скажет `finished`, даже если всё его уже пришло: следующий запрос тому же источнику
    /// — только после конца ответа на этот.
    pub fn verified(&mut self, id: SourceId, first: u64, end: u64, now: u64) {
        let end = end.min(self.groups);
        let mut added = false;
        for g in first..end {
            if !self.has(g) {
                self.set(g);
                self.missing -= 1;
                added = true;
            }
        }
        if added {
            self.last_progress = now;
        }

        let base = self.config.cooldown_ms;
        if let Some(source) = self.sources.iter_mut().find(|s| s.id == id) {
            source.cooldown = base;
            if let Some(lane) = source.lane.as_mut()
                && first <= lane.next
                && end > lane.next
            {
                lane.next = end;
                lane.last_progress = now;
            }
        }
        self.schedule(now);
    }

    /// Запрос источника кончился. Не всё пришло — как обрыв.
    pub fn finished(&mut self, id: SourceId, now: u64) {
        let incomplete = self
            .sources
            .iter()
            .find(|s| s.id == id)
            .and_then(|s| s.lane.as_ref())
            .is_some_and(|lane| (lane.next..lane.end).any(|g| !self.has(g)));
        if incomplete {
            self.fault(id, Fault::Broken, now);
        } else {
            if let Some(source) = self.sources.iter_mut().find(|s| s.id == id) {
                source.lane = None;
            }
            self.schedule(now);
        }
    }

    /// Запрос источника не удался: непроверенный остаток снова свободен.
    pub fn fault(&mut self, id: SourceId, fault: Fault, now: u64) {
        let max = self.config.max_cooldown_ms;
        if let Some(source) = self.sources.iter_mut().find(|s| s.id == id) {
            source.lane = None;
            match fault {
                Fault::Refused => source.removed = true,
                Fault::Busy { retry_after_ms } => source.cool_until = now + retry_after_ms,
                Fault::Broken | Fault::Corrupt => {
                    source.cool_until = now + source.cooldown;
                    source.cooldown = (source.cooldown * 2).min(max);
                }
            }
        }
        self.schedule(now);
    }

    /// Ход часов: сторож и остывание.
    pub fn tick(&mut self, now: u64) {
        let watchdog = self.config.watchdog_ms;
        let stalled: Vec<SourceId> = self
            .sources
            .iter()
            .filter(|s| {
                s.lane
                    .as_ref()
                    .is_some_and(|lane| now.saturating_sub(lane.last_progress) > watchdog)
            })
            .map(|s| s.id)
            .collect();
        for id in stalled {
            self.fault(id, Fault::Broken, now);
        }
        self.schedule(now);
    }

    /// Что сделать драйверу с прошлого вызова.
    pub fn poll(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.actions)
    }

    fn has(&self, g: u64) -> bool {
        self.have[(g / 64) as usize] & (1 << (g % 64)) != 0
    }

    fn set(&mut self, g: u64) {
        self.have[(g / 64) as usize] |= 1 << (g % 64);
    }

    fn assigned(&self, g: u64) -> bool {
        self.sources.iter().any(|s| {
            s.lane
                .as_ref()
                .is_some_and(|lane| (lane.next..lane.end).contains(&g))
        })
    }

    // Следующий непрерывный кусок недостающих и никому не отданных групп, не длиннее сегмента.
    fn next_gap(&self) -> Option<(u64, u64)> {
        let mut g = 0;
        while g < self.groups {
            if self.have[(g / 64) as usize] == u64::MAX {
                g = (g / 64 + 1) * 64;
                continue;
            }
            if !self.has(g) && !self.assigned(g) {
                let mut end = g + 1;
                while end < self.groups
                    && end - g < self.config.segment_groups
                    && !self.has(end)
                    && !self.assigned(end)
                {
                    end += 1;
                }
                return Some((g, end));
            }
            g += 1;
        }
        None
    }

    // Самый длинный чужой остаток, у которого можно забрать хвост: `(источник, точка раздела, конец)`.
    fn steal(&self) -> Option<(SourceId, u64, u64)> {
        self.sources
            .iter()
            .filter_map(|s| s.lane.as_ref().map(|lane| (s.id, lane)))
            .map(|(id, lane)| (id, lane.next, lane.end))
            .filter(|(_, next, end)| end - next >= self.config.min_steal_groups)
            .max_by_key(|(id, next, end)| (end - next, std::cmp::Reverse(*id)))
            .map(|(id, next, end)| {
                let half = (end - next) / 2;
                let split = next + half.max(self.config.victim_keep_groups);
                (id, split, end)
            })
            .filter(|(_, split, end)| split < end)
    }

    fn schedule(&mut self, now: u64) {
        if self.finished {
            return;
        }
        if self.missing == 0 {
            self.finished = true;
            for source in &mut self.sources {
                source.lane = None;
            }
            self.actions.push(Action::Done);
            return;
        }
        if let Some(limit) = self.config.give_up_ms
            && now.saturating_sub(self.last_progress) > limit
        {
            self.finished = true;
            self.actions.push(Action::GiveUp);
            return;
        }

        let idle: Vec<SourceId> = self
            .sources
            .iter()
            .filter(|s| !s.removed && s.lane.is_none() && s.cool_until <= now)
            .map(|s| s.id)
            .collect();

        for id in idle {
            let (first, end) = if let Some(gap) = self.next_gap() {
                gap
            } else if let Some((victim, split, end)) = self.steal() {
                let source = self
                    .sources
                    .iter_mut()
                    .find(|s| s.id == victim)
                    .expect("источник есть");
                source.lane.as_mut().expect("у источника запрос").end = split;
                self.actions.push(Action::Shorten {
                    source: victim,
                    end: split,
                });
                (split, end)
            } else {
                break;
            };

            let source = self
                .sources
                .iter_mut()
                .find(|s| s.id == id)
                .expect("источник есть");
            source.lane = Some(Lane {
                next: first,
                end,
                last_progress: now,
            });
            self.actions.push(Action::Request {
                source: id,
                first,
                end,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: u64 = 16 * 1024;

    fn requests(actions: &[Action]) -> Vec<(SourceId, u64, u64)> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Request { source, first, end } => Some((*source, *first, *end)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn one_source_takes_segments_in_turn_and_finishes() {
        // 10 МиБ и ещё 100 байтов: 641 группа, сегменты по 256.
        let size = 10 * 1024 * 1024 + 100;
        let mut fetch = Fetch::new(size, Config::default(), None, 0);
        fetch.add_source(1, 0);
        assert_eq!(requests(&fetch.poll()), vec![(1, 0, 256)]);

        // Следующий запрос — только после конца ответа на этот.
        fetch.verified(1, 0, 256, 10);
        assert_eq!(requests(&fetch.poll()), vec![]);
        fetch.finished(1, 10);
        assert_eq!(requests(&fetch.poll()), vec![(1, 256, 512)]);
        fetch.verified(1, 256, 512, 20);
        fetch.finished(1, 20);
        assert_eq!(requests(&fetch.poll()), vec![(1, 512, 641)]);
        assert_eq!(fetch.verified_bytes(), 512 * G);

        fetch.verified(1, 512, 641, 30);
        assert_eq!(fetch.poll(), vec![Action::Done]);
        assert_eq!(fetch.verified_bytes(), size);
    }

    #[test]
    fn a_resumed_download_asks_only_for_the_gaps() {
        let size = 100 * G;
        let mut first = Fetch::new(size, Config::default(), None, 0);
        first.add_source(1, 0);
        first.poll();
        first.verified(1, 0, 40, 1);
        first.verified(1, 60, 100, 2);
        let snapshot = first.snapshot();

        let mut fetch = Fetch::new(size, Config::default(), Some(&snapshot), 0);
        fetch.add_source(7, 0);
        assert_eq!(requests(&fetch.poll()), vec![(7, 40, 60)]);
        fetch.verified(7, 40, 60, 5);
        assert_eq!(fetch.poll(), vec![Action::Done]);
    }

    #[test]
    fn a_freed_source_steals_the_tail_of_a_slow_one() {
        let size = 300 * G;
        let mut fetch = Fetch::new(size, Config::default(), None, 0);
        fetch.add_source(1, 0);
        fetch.add_source(2, 0);
        assert_eq!(requests(&fetch.poll()), vec![(1, 0, 256), (2, 256, 300)]);

        // Быстрый второй кончил; у первого — 200 групп остатка: забирает хвост.
        fetch.verified(1, 0, 56, 10);
        fetch.verified(2, 256, 300, 10);
        fetch.finished(2, 10);
        let actions = fetch.poll();
        assert!(actions.contains(&Action::Shorten {
            source: 1,
            end: 156
        }));
        assert_eq!(requests(&actions), vec![(2, 156, 256)]);

        // Остаток меньше 64 групп — не делится.
        fetch.verified(1, 56, 120, 20);
        fetch.verified(2, 156, 256, 20);
        fetch.finished(2, 20);
        assert_eq!(requests(&fetch.poll()), vec![]);
        fetch.verified(1, 120, 156, 30);
        assert_eq!(fetch.poll(), vec![Action::Done]);
    }

    #[test]
    fn a_stalled_source_gives_its_rest_away_and_cools_down() {
        let size = 400 * G;
        let mut fetch = Fetch::new(size, Config::default(), None, 0);
        fetch.add_source(1, 0);
        fetch.add_source(2, 0);
        fetch.poll();
        fetch.verified(1, 0, 10, 1_000);
        fetch.verified(2, 256, 400, 1_000);
        fetch.finished(2, 1_000);
        fetch.poll();

        // Второй взял хвост у первого; оба встали, но первый — дольше сторожа.
        fetch.tick(11_500);
        let actions = fetch.poll();
        assert!(requests(&actions).is_empty(), "оба остывают: {actions:?}");

        // После остывания (1 с) — берут свободное снова.
        fetch.tick(12_600);
        let again = requests(&fetch.poll());
        assert!(!again.is_empty());
        assert!(again.iter().all(|(_, first, _)| *first >= 10));
    }

    #[test]
    fn cooling_doubles_and_verified_groups_reset_it() {
        let mut fetch = Fetch::new(100 * G, Config::default(), None, 0);
        fetch.add_source(1, 0);
        fetch.poll();

        fetch.fault(1, Fault::Broken, 0);
        assert!(requests(&fetch.poll()).is_empty());
        fetch.tick(1_000);
        assert_eq!(requests(&fetch.poll()), vec![(1, 0, 100)]);

        fetch.fault(1, Fault::Corrupt, 1_000);
        fetch.tick(2_500);
        assert!(requests(&fetch.poll()).is_empty(), "второй раз — 2 с");
        fetch.tick(3_000);
        assert_eq!(requests(&fetch.poll()), vec![(1, 0, 100)]);

        fetch.verified(1, 0, 10, 3_100);
        fetch.fault(1, Fault::Broken, 3_100);
        fetch.tick(4_100);
        assert_eq!(
            requests(&fetch.poll()),
            vec![(1, 10, 100)],
            "сброшено до 1 с"
        );
    }

    #[test]
    fn busy_waits_as_asked_and_refused_leaves() {
        let mut fetch = Fetch::new(10 * G, Config::default(), None, 0);
        fetch.add_source(1, 0);
        fetch.add_source(2, 0);
        assert_eq!(requests(&fetch.poll()), vec![(1, 0, 10)]);

        // Первый занят — свободное берёт второй.
        fetch.fault(
            1,
            Fault::Busy {
                retry_after_ms: 5_000,
            },
            0,
        );
        assert_eq!(requests(&fetch.poll()), vec![(2, 0, 10)]);

        // Второй отказал насовсем — ждём первого столько, сколько он просил.
        fetch.fault(2, Fault::Refused, 0);
        fetch.tick(4_000);
        assert!(requests(&fetch.poll()).is_empty());
        fetch.tick(5_000);
        assert_eq!(requests(&fetch.poll()), vec![(1, 0, 10)]);
    }

    #[test]
    fn it_gives_up_with_no_progress_when_asked_and_an_empty_file_is_done() {
        let config = Config {
            give_up_ms: Some(60_000),
            ..Config::default()
        };
        let mut fetch = Fetch::new(10 * G, config, None, 0);
        fetch.add_source(1, 0);
        fetch.poll();
        fetch.fault(1, Fault::Refused, 1);
        fetch.tick(60_002);
        assert_eq!(fetch.poll(), vec![Action::GiveUp]);

        let mut empty = Fetch::new(0, Config::default(), None, 0);
        assert_eq!(empty.poll(), vec![Action::Done]);
        assert_eq!(empty.verified_bytes(), 0);
    }

    #[test]
    fn the_snapshot_has_a_bit_per_group_and_ignores_bits_past_the_end() {
        let mut fetch = Fetch::new(10 * G, Config::default(), None, 0);
        fetch.add_source(1, 0);
        fetch.poll();
        fetch.verified(1, 0, 3, 1);
        assert_eq!(fetch.snapshot(), vec![0b0000_0111, 0]);

        let restored = Fetch::new(10 * G, Config::default(), Some(&[0xFF, 0xFF, 0xFF]), 0);
        assert_eq!(restored.verified_bytes(), 10 * G);
    }
}
