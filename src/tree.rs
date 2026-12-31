// SPDX-License-Identifier: AGPL-3.0-or-later
//! Дерево BLAKE3 файла для проверяемой раздачи (Р301): группы по 16 КиБ (Р208), формат `bao-tree`.
//! Перенесено из NIF узла Kitsunebi (Р302).
//!
//! - **Строитель** (`TreeBuilder`) идёт по байтам один раз и даёт сразу адрес файла (корень дерева —
//!   это и есть BLAKE3 всего содержимого) и дерево в порядке post-order: пары хешей детей (64 байта)
//!   в том порядке, в каком узлы закрываются. Так дерево строится, пока размер файла ещё неизвестен
//!   (загрузка по частям), и пишется по мере готовности. Группа, после которой байтов пока нет,
//!   хешируется только на следующем вызове или в конце: последняя группа файла может оказаться
//!   корнем.
//! - **План** (`plan`) — что отдать на запрос диапазона: пары узлов из дерева и целые группы данных
//!   в порядке обхода pre-order, как их кодирует `bao-tree` (`io::sync::encode_ranges`). Диапазон
//!   округляется до целых групп — тогда внутри групп кодировать нечего.
//! - **Разбор** (`Decoder`, `decode`) — проверка ответа по корню: что пришло не то — ошибка. Ответ
//!   начинается с размера файла (u64, младший байт первым), как у iroh-blobs. `Decoder` берёт байты
//!   кусками, как они приходят из сети, и отдаёт каждую группу, как только она проверена (Р304).
//!
//! Слияние узлов — `blake3::hazmat` по образцу эталонного потокового хешера BLAKE3; что строитель
//! совпадает с `bao-tree` байт в байт, проверяют тесты внизу.

use bao_tree::io::{round_up_to_chunks, round_up_to_chunks_groups};
use bao_tree::iter::{BaoChunk, ResponseIter};
use bao_tree::{BaoTree, BlockSize, ByteRanges, ChunkNum, ChunkRanges};
use blake3::hazmat::{
    ChainingValue, HasherExt, Mode, merge_subtrees_non_root, merge_subtrees_root,
};

/// Группа — 16 фрагментов BLAKE3 по 1 КиБ.
pub const BLOCK: BlockSize = BlockSize::from_chunk_log(4);
pub const GROUP: usize = 16 * 1024;

pub struct TreeBuilder {
    /// Байты, ещё не ставшие группой, и последняя полная группа, после которой байтов пока нет.
    buffer: Vec<u8>,
    /// Сколько групп уже захешировано.
    groups: u64,
    /// Корни законченных поддеревьев слева направо, размеры — убывающие степени двойки.
    stack: Vec<ChainingValue>,
}

impl Default for TreeBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl TreeBuilder {
    pub fn new() -> Self {
        TreeBuilder {
            buffer: Vec::new(),
            groups: 0,
            stack: Vec::new(),
        }
    }

    /// Подать байты; ответ — пары узлов, закрывшихся за этот вызов (post-order).
    pub fn update(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        self.buffer.extend_from_slice(data);
        let mut start = 0;

        while self.buffer.len() - start > GROUP {
            let cv = group_cv(&self.buffer[start..start + GROUP], self.groups);
            self.push(cv, &mut out);
            start += GROUP;
        }

        self.buffer.drain(..start);
        out
    }

    /// Конец файла: корень (BLAKE3 всего содержимого) и пары правого края дерева.
    pub fn finish(mut self) -> ([u8; 32], Vec<u8>) {
        let mut out = Vec::new();

        // Одна группа (или пустой файл): дерева нет, корень — BLAKE3 байтов.
        if self.stack.is_empty() {
            return (*blake3::hash(&self.buffer).as_bytes(), out);
        }

        let mut right = group_cv(&self.buffer, self.groups);

        loop {
            let left = self.stack.pop().expect("стек не пуст");
            out.extend_from_slice(&left);
            out.extend_from_slice(&right);

            if self.stack.is_empty() {
                let root = merge_subtrees_root(&left, &right, Mode::Hash);
                return (*root.as_bytes(), out);
            }

            right = merge_subtrees_non_root(&left, &right, Mode::Hash);
        }
    }

    // Новая группа не последняя: сливаем законченные поддеревья, как эталонный хешер BLAKE3.
    fn push(&mut self, cv: ChainingValue, out: &mut Vec<u8>) {
        let mut cv = cv;
        let mut total = self.groups + 1;

        while total & 1 == 0 {
            let left = self.stack.pop().expect("слева есть поддерево");
            out.extend_from_slice(&left);
            out.extend_from_slice(&cv);
            cv = merge_subtrees_non_root(&left, &cv, Mode::Hash);
            total >>= 1;
        }

        self.stack.push(cv);
        self.groups += 1;
    }
}

fn group_cv(data: &[u8], index: u64) -> ChainingValue {
    let mut hasher = blake3::Hasher::new();
    hasher.set_input_offset(index * GROUP as u64);
    hasher.update(data);
    hasher.finalize_non_root()
}

/// Шаг ответа на запрос диапазона.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Пара узла: 64 байта дерева со смещения.
    Parent(u64),
    /// Группа данных: с байта `start`, `len` байтов.
    Leaf(u64, usize),
}

/// Группы, покрывающие байты `start..end` файла размера `size`. Диапазон до конца файла — открытый
/// (`a..`), как его приводит `bao-tree` (`truncate_ranges`): иначе последняя неполная группа
/// разбиралась бы по фрагментам, а не целиком.
pub fn ranges(size: u64, start: u64, end: u64) -> ChunkRanges {
    let end = end.min(size);
    let start = start.min(end);
    let bytes = ByteRanges::from(start..end);
    let groups = round_up_to_chunks_groups(round_up_to_chunks(&bytes), BLOCK);
    match groups.boundaries() {
        [from, to] if *to >= ChunkNum::chunks(size) => ChunkRanges::from(*from..),
        _ => groups,
    }
}

/// План ответа на запрос байтов `start..end`: границы округлённого диапазона и шаги.
pub fn plan(size: u64, start: u64, end: u64) -> (u64, u64, Vec<Step>) {
    let tree = BaoTree::new(size, BLOCK);
    let ranges = ranges(size, start, end);
    let mut steps = Vec::new();
    let (mut first, mut last) = (u64::MAX, 0);

    for item in tree.ranges_pre_order_chunks_iter_ref(&ranges, 0) {
        match item {
            BaoChunk::Parent { node, .. } => {
                let offset = tree
                    .post_order_offset(node)
                    .expect("у узла есть пара")
                    .value();
                steps.push(Step::Parent(offset * 64));
            }
            BaoChunk::Leaf {
                start_chunk,
                size: len,
                ranges,
                ..
            } => {
                debug_assert!(ranges.is_all(), "группы целые");
                let from = start_chunk.to_bytes();
                first = first.min(from);
                last = last.max(from + len as u64);
                steps.push(Step::Leaf(from, len));
            }
        }
    }

    if first == u64::MAX {
        first = 0;
    }

    (first, last, steps)
}

/// Проверить ответ на запрос байтов `start..end` по корню `root`: данные групп по порядку или
/// ошибка. Ответ начинается с размера файла (u64, младший байт первым — как у iroh-blobs); он
/// должен совпасть с `size`, который клиент знает от ядра.
pub fn decode(
    root: [u8; 32],
    size: u64,
    start: u64,
    end: u64,
    encoded: &[u8],
) -> Result<Vec<u8>, String> {
    let mut decoder = Decoder::new(root, size, start, end);
    // The complete response is already contiguous. Verify borrowed items and
    // copy only accepted leaves into one result, without a Vec per group.
    let mut data = Vec::new();
    let mut bytes = encoded;
    while let Some(need) = decoder.needed() {
        let (part, rest) = bytes
            .split_at_checked(need)
            .ok_or("ответ кончился раньше")?;
        if decoder.step(part)?.is_some() {
            if data.is_empty() {
                // Bound the initial reservation by the actual input, not a remote size.
                data.reserve(encoded.len().min(64 * 1024 * 1024));
            }
            data.extend_from_slice(part);
        }
        bytes = rest;
    }
    if !bytes.is_empty() {
        return Err("лишние байты после ответа".into());
    }
    Ok(data)
}

/// Проверенная группа ответа: данные с байта `offset` файла.
#[derive(Debug, PartialEq, Eq)]
pub struct Piece {
    pub offset: u64,
    pub data: Vec<u8>,
}

/// Потоковая проверка ответа на запрос байтов `start..end`: байты подаются кусками любой длины,
/// каждая группа отдаётся, как только сошлась с деревом. Ход — как у `DecodeResponseIter` из
/// `bao-tree` (стек ожидаемых хешей, обход pre-order), только без блокирующего чтения: в браузере
/// ответ приходит потоком, и загрузчик видит ход каждые 16 КиБ, а не по концу запроса.
///
/// После ошибки разбор не продолжают: ответ отбрасывается.
pub struct Decoder {
    size: u64,
    items: ResponseIter,
    /// Что ждём следующим; `None` — ответ разобран.
    next: Option<BaoChunk>,
    /// Ожидаемые хеши: пара узла снимает свой и кладёт хеши нужных детей.
    stack: Vec<blake3::Hash>,
    buf: Vec<u8>,
    /// Размер в начале ответа уже сверен.
    sized: bool,
}

impl Decoder {
    pub fn new(root: [u8; 32], size: u64, start: u64, end: u64) -> Self {
        let mut items = ResponseIter::new(BaoTree::new(size, BLOCK), ranges(size, start, end));
        let next = items.next();
        Decoder {
            size,
            items,
            next,
            stack: vec![blake3::Hash::from_bytes(root)],
            buf: Vec::new(),
            sized: false,
        }
    }

    /// Ещё байты ответа: проверенные за этот вызов группы по порядку или ошибка.
    pub fn push(&mut self, mut bytes: &[u8]) -> Result<Vec<Piece>, String> {
        let mut pieces = Vec::new();
        while let Some(need) = self.needed() {
            let take = (need - self.buf.len()).min(bytes.len());
            self.buf.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.buf.len() < need {
                return Ok(pieces);
            }
            let mut part = std::mem::take(&mut self.buf);
            match self.step(&part) {
                Ok(Some(offset)) => pieces.push(Piece { offset, data: part }),
                Ok(None) => {
                    part.clear();
                    self.buf = part;
                }
                Err(reason) => {
                    self.buf = part;
                    self.next = None;
                    self.stack.clear();
                    return Err(reason);
                }
            }
        }
        if !bytes.is_empty() {
            return Err("лишние байты после ответа".into());
        }
        Ok(pieces)
    }

    fn needed(&self) -> Option<usize> {
        match (&self.next, self.sized) {
            (_, false) => Some(8),
            (Some(BaoChunk::Parent { .. }), true) => Some(64),
            (Some(BaoChunk::Leaf { size, .. }), true) => Some(*size),
            (None, true) => None,
        }
    }

    /// Пришёл весь ответ.
    pub fn finished(&self) -> bool {
        self.sized && self.next.is_none() && self.buf.is_empty()
    }

    // Only a verified leaf returns an offset. Both entry points use the same checks.
    fn step(&mut self, part: &[u8]) -> Result<Option<u64>, String> {
        if !self.sized {
            let size = u64::from_le_bytes(part[..8].try_into().expect("8 байтов"));
            if size != self.size {
                return Err("размер в ответе не тот".into());
            }
            self.sized = true;
            return Ok(None);
        }

        let expected = self.stack.pop().ok_or("ответ длиннее дерева")?;
        let leaf = match self.next.take().expect("ждём часть ответа") {
            BaoChunk::Parent {
                is_root,
                left,
                right,
                ..
            } => {
                let l: ChainingValue = part[..32].try_into().expect("32 байта");
                let r: ChainingValue = part[32..].try_into().expect("32 байта");
                let actual = if is_root {
                    merge_subtrees_root(&l, &r, Mode::Hash)
                } else {
                    blake3::Hash::from(merge_subtrees_non_root(&l, &r, Mode::Hash))
                };
                if actual != expected {
                    return Err("пара узлов не сходится с деревом".into());
                }
                if right {
                    self.stack.push(blake3::Hash::from(r));
                }
                if left {
                    self.stack.push(blake3::Hash::from(l));
                }
                None
            }
            BaoChunk::Leaf {
                start_chunk,
                is_root,
                ..
            } => {
                let offset = start_chunk.to_bytes();
                let actual = if is_root {
                    blake3::hash(part)
                } else {
                    let mut hasher = blake3::Hasher::new();
                    hasher.set_input_offset(offset);
                    hasher.update(part);
                    blake3::Hash::from(hasher.finalize_non_root())
                };
                if actual != expected {
                    return Err("группа данных не сходится с деревом".into());
                }
                Some(offset)
            }
        };
        self.next = self.items.next();
        Ok(leaf)
    }
}

/// Размер post-order дерева без префикса длины файла.
pub fn outboard_len(size: u64) -> u64 {
    size.div_ceil(GROUP as u64).saturating_sub(1) * 64
}

/// Проверенные пары дерева. Для одной группы пар нет, проверяется сама группа.
pub struct Outboard {
    root: [u8; 32],
    size: u64,
    pairs: Vec<u8>,
}

impl Outboard {
    /// Verified post-order pairs without the length prefix.
    pub fn as_bytes(&self) -> &[u8] {
        &self.pairs
    }

    /// Проверить все внутренние узлы перед повторным использованием метаданных.
    pub fn new(root: [u8; 32], size: u64, pairs: Vec<u8>) -> Option<Self> {
        if pairs.len() as u64 != outboard_len(size)
            || (size == 0 && blake3::hash(&[]).as_bytes() != &root)
            || !Self::valid(&pairs, root, true)
        {
            return None;
        }
        Some(Self { root, size, pairs })
    }

    fn valid(pairs: &[u8], expected: ChainingValue, root: bool) -> bool {
        if pairs.is_empty() {
            return true;
        }
        // Post-order: две ветви, затем пара их корней. Левая ветвь полная.
        let (children, pair) = pairs.split_at(pairs.len() - 64);
        let l = pair[..32].try_into().expect("32 байта");
        let r = pair[32..].try_into().expect("32 байта");
        let actual = if root {
            *merge_subtrees_root(&l, &r, Mode::Hash).as_bytes()
        } else {
            merge_subtrees_non_root(&l, &r, Mode::Hash)
        };
        let left_groups = 1usize << (pairs.len() / 64).ilog2();
        let (left, right) = children.split_at((left_groups - 1) * 64);
        actual == expected && Self::valid(left, l, false) && Self::valid(right, r, false)
    }

    /// Проверить полную группу по целевому смещению. Результат совместим с
    /// ответом verified для одной группы и пригоден для дискового кеша.
    pub fn verified_record(&self, at: u64, bytes: &[u8]) -> Option<Vec<u8>> {
        if at >= self.size
            || at % GROUP as u64 != 0
            || bytes.len() as u64 != (self.size - at).min(GROUP as u64)
        {
            return None;
        }
        let end = at + bytes.len() as u64;
        let mut record = Vec::with_capacity(8 + bytes.len() + 64 * 32);
        record.extend_from_slice(&self.size.to_le_bytes());
        for step in plan(self.size, at, end).2 {
            match step {
                Step::Parent(pos) => {
                    let i = usize::try_from(pos).ok()?;
                    record.extend_from_slice(self.pairs.get(i..i + 64)?);
                }
                Step::Leaf(..) => record.extend_from_slice(bytes),
            }
        }
        let mut decoder = Decoder::new(self.root, self.size, at, end);
        let pieces = decoder.push(&record).ok()?;
        (decoder.finished() && pieces.len() == 1 && pieces[0].offset == at).then_some(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bao_tree::io::BaoContentItem;
    use bao_tree::io::outboard::PostOrderMemOutboard;
    use bao_tree::io::sync::{DecodeResponseIter, encode_ranges};

    fn bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect()
    }

    fn build(data: &[u8], piece: usize) -> ([u8; 32], Vec<u8>) {
        let mut builder = TreeBuilder::new();
        let mut outboard = Vec::new();
        for part in data.chunks(piece.max(1)) {
            outboard.extend(builder.update(part));
        }
        let (root, tail) = builder.finish();
        outboard.extend(tail);
        (root, outboard)
    }

    const SIZES: [usize; 16] = [
        0,
        1,
        1023,
        1024,
        GROUP - 1,
        GROUP,
        GROUP + 1,
        2 * GROUP,
        2 * GROUP + 7,
        3 * GROUP,
        4 * GROUP,
        5 * GROUP - 1,
        7 * GROUP + 100,
        8 * GROUP,
        33 * GROUP + 5,
        100 * GROUP + 12_345,
    ];

    #[test]
    fn validated_outboard_reconstructs_single_group_answers() {
        for size in SIZES {
            let data = bytes(size);
            let (root, mut pairs) = build(&data, GROUP);
            let size = size as u64;
            assert_eq!(pairs.len() as u64, outboard_len(size));
            let tree = Outboard::new(root, size, pairs.clone()).unwrap();
            assert!(tree.verified_record(size, &[]).is_none());
            for (index, group) in data.chunks(GROUP).enumerate() {
                let at = (index * GROUP) as u64;
                let record = tree.verified_record(at, group).unwrap();
                assert_eq!(
                    decode(root, size, at, at + group.len() as u64, &record).unwrap(),
                    group
                );
                let mut bad = group.to_vec();
                bad[0] ^= 1;
                assert!(tree.verified_record(at, &bad).is_none());
            }
            if !pairs.is_empty() {
                pairs[0] ^= 1;
                assert!(Outboard::new(root, size, pairs).is_none());
            }
        }
    }

    #[test]
    fn root_is_blake3_and_outboard_is_bao_tree_post_order() {
        for size in SIZES {
            let data = bytes(size);
            let reference = PostOrderMemOutboard::create(&data, BLOCK);

            for piece in [1, 1000, GROUP, GROUP + 1, 3 * GROUP + 17, size.max(1)] {
                let (root, outboard) = build(&data, piece);
                assert_eq!(
                    root,
                    *blake3::hash(&data).as_bytes(),
                    "корень, размер {size}"
                );
                assert_eq!(
                    root,
                    *reference.root.as_bytes(),
                    "корень bao-tree, размер {size}"
                );
                assert_eq!(
                    outboard, reference.data,
                    "дерево, размер {size}, порции {piece}"
                );
            }
        }
    }

    #[test]
    fn plan_encodes_like_bao_tree_and_decodes() {
        for size in SIZES {
            let data = bytes(size);
            let (root, outboard) = build(&data, 5000);
            let reference = PostOrderMemOutboard {
                root: blake3::Hash::from_bytes(root),
                tree: BaoTree::new(size as u64, BLOCK),
                data: outboard.clone(),
            };

            let len = size as u64;
            for (start, end) in [
                (0, len),
                (0, 1),
                (len / 3, len / 2 + 1),
                (len.saturating_sub(1), len),
                (0, 0),
            ] {
                let (first, last, steps) = plan(len, start, end);
                let mut encoded = len.to_le_bytes().to_vec();
                for step in &steps {
                    match *step {
                        Step::Parent(at) => {
                            encoded.extend_from_slice(&outboard[at as usize..at as usize + 64])
                        }
                        Step::Leaf(from, n) => {
                            encoded.extend_from_slice(&data[from as usize..from as usize + n])
                        }
                    }
                }

                let mut expected = len.to_le_bytes().to_vec();
                encode_ranges(
                    &data[..],
                    &reference,
                    &ranges(len, start, end),
                    &mut expected,
                )
                .unwrap();
                assert_eq!(
                    encoded, expected,
                    "кодирование, размер {size}, {start}..{end}"
                );

                let decoded = decode(root, len, start, end, &encoded)
                    .unwrap_or_else(|e| panic!("{e}: размер {size}, {start}..{end}"));
                assert_eq!(
                    decoded,
                    data[first as usize..last as usize],
                    "размер {size}, {start}..{end}"
                );
                assert!(first <= start.min(len) && last >= end.min(len));

                // Эталонный разбор `bao-tree` даёт те же группы.
                let mut reference_data = Vec::new();
                for item in DecodeResponseIter::new(
                    blake3::Hash::from_bytes(root),
                    BaoTree::new(len, BLOCK),
                    &encoded[8..],
                    &ranges(len, start, end),
                ) {
                    if let BaoContentItem::Leaf(leaf) = item.unwrap() {
                        reference_data.extend_from_slice(&leaf.data);
                    }
                }
                assert_eq!(
                    decoded, reference_data,
                    "эталон, размер {size}, {start}..{end}"
                );

                // Потоком, кусками любой длины — те же группы, по порядку и без пропусков.
                for piece in [1, 7, 64, 1000, GROUP + 3] {
                    let mut decoder = Decoder::new(root, len, start, end);
                    let mut at = first;
                    for part in encoded.chunks(piece) {
                        for got in decoder.push(part).unwrap() {
                            assert_eq!(got.offset, at, "размер {size}, куски {piece}");
                            at += got.data.len() as u64;
                            assert_eq!(got.data, data[got.offset as usize..at as usize]);
                        }
                    }
                    assert!(decoder.finished(), "размер {size}, куски {piece}");
                    assert_eq!(at, last.max(first));
                }
            }
        }
    }

    #[test]
    fn a_short_or_long_answer_is_not_finished() {
        let data = bytes(5 * GROUP + 3);
        let len = data.len() as u64;
        let (root, outboard) = build(&data, 4096);
        let (_, _, steps) = plan(len, 0, len);
        let mut encoded = len.to_le_bytes().to_vec();
        for step in &steps {
            match *step {
                Step::Parent(at) => {
                    encoded.extend_from_slice(&outboard[at as usize..at as usize + 64])
                }
                Step::Leaf(from, n) => {
                    encoded.extend_from_slice(&data[from as usize..from as usize + n])
                }
            }
        }

        let mut decoder = Decoder::new(root, len, 0, len);
        let pieces = decoder.push(&encoded[..encoded.len() - 1]).unwrap();
        assert!(!decoder.finished());
        assert_eq!(pieces.len(), 5, "целые группы уже отданы");
        assert!(decode(root, len, 0, len, &encoded[..encoded.len() - 1]).is_err());

        // A bad final leaf must discard the entire one-shot result, even after
        // earlier leaves have been verified. A partial parent is never accepted.
        for at in [0, 8, 39, 71, 72, encoded.len() - 1] {
            assert!(decode(root, len, 0, len, &encoded[..at]).is_err());
            encoded[at] ^= 1;
            let error = decode(root, len, 0, len, &encoded).unwrap_err();
            let mut streaming = Decoder::new(root, len, 0, len);
            assert_eq!(streaming.push(&encoded).unwrap_err(), error);
            encoded[at] ^= 1;
        }

        encoded.push(0);
        assert!(decode(root, len, 0, len, &encoded).is_err());
    }

    #[test]
    fn a_wrong_byte_fails_the_check() {
        let data = bytes(5 * GROUP + 3);
        let (root, outboard) = build(&data, 4096);
        let (_, _, steps) = plan(data.len() as u64, GROUP as u64, 2 * GROUP as u64);
        let mut encoded = (data.len() as u64).to_le_bytes().to_vec();
        for step in &steps {
            match *step {
                Step::Parent(at) => {
                    encoded.extend_from_slice(&outboard[at as usize..at as usize + 64])
                }
                Step::Leaf(from, n) => {
                    encoded.extend_from_slice(&data[from as usize..from as usize + n])
                }
            }
        }
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        assert!(
            decode(
                root,
                data.len() as u64,
                GROUP as u64,
                2 * GROUP as u64,
                &encoded
            )
            .is_err()
        );

        encoded[last] ^= 1;
        encoded[0] ^= 1;
        assert!(
            decode(
                root,
                data.len() as u64,
                GROUP as u64,
                2 * GROUP as u64,
                &encoded
            )
            .is_err()
        );
    }
}
