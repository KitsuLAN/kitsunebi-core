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
//! - **Разбор** (`decode`) — проверка ответа по корню: что пришло не то — ошибка. Ответ начинается с
//!   размера файла (u64, младший байт первым), как у iroh-blobs.
//!
//! Слияние узлов — `blake3::hazmat` по образцу эталонного потокового хешера BLAKE3; что строитель
//! совпадает с `bao-tree` байт в байт, проверяют тесты внизу.

use bao_tree::io::sync::DecodeResponseIter;
use bao_tree::io::{BaoContentItem, round_up_to_chunks, round_up_to_chunks_groups};
use bao_tree::iter::BaoChunk;
use bao_tree::{BaoTree, BlockSize, ByteRanges, ChunkRanges};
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

/// Группы, покрывающие байты `start..end` файла размера `size`.
pub fn ranges(size: u64, start: u64, end: u64) -> ChunkRanges {
    let end = end.min(size);
    let start = start.min(end);
    let bytes = ByteRanges::from(start..end);
    round_up_to_chunks_groups(round_up_to_chunks(&bytes), BLOCK)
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
    let (prefix, encoded) = encoded
        .split_at_checked(8)
        .ok_or("нет размера в начале ответа")?;
    if u64::from_le_bytes(prefix.try_into().expect("8 байтов")) != size {
        return Err("размер в ответе не тот".into());
    }
    let tree = BaoTree::new(size, BLOCK);
    let ranges = ranges(size, start, end);
    let mut data = Vec::new();

    for item in DecodeResponseIter::new(blake3::Hash::from_bytes(root), tree, encoded, &ranges) {
        match item.map_err(|error| error.to_string())? {
            BaoContentItem::Parent(_) => {}
            BaoContentItem::Leaf(leaf) => data.extend_from_slice(&leaf.data),
        }
    }

    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bao_tree::io::outboard::PostOrderMemOutboard;
    use bao_tree::io::sync::encode_ranges;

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

                let decoded = decode(root, len, start, end, &encoded).unwrap();
                assert_eq!(
                    decoded,
                    data[first as usize..last as usize],
                    "размер {size}, {start}..{end}"
                );
                assert!(first <= start.min(len) && last >= end.min(len));
            }
        }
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
