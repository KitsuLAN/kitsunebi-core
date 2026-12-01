// SPDX-License-Identifier: AGPL-3.0-or-later
// По образцу доказательства размера deCDN (`crates/bao-range/src/size_proof.rs`,
// https://github.com/decdn/decdn, © авторы deCDN, MIT OR Apache-2.0): обход правого края дерева и
// проверка штатным декодером `bao-tree`. Переписано под ответ узла Kitsunebi (Р303).
//! Доказательство размера файла (Р303): размер, проверенный одним адресом — корнем дерева BLAKE3.
//!
//! BLAKE3 вплетает длину входа в дерево, поэтому последний фрагмент (1 КиБ) сходится с корнем только
//! при настоящем размере. Доказательство — кодирование `bao-tree` этого фрагмента на гранулярности
//! фрагментов: по паре хешей (64 байта) на каждый уровень пути от корня до последнего фрагмента,
//! затем сам фрагмент (до 1 КиБ). В нём нет ни узла, ни подписи: кто его получил, может отдать
//! дальше. Так источник, которому не доверяют (узел друга, зеркало, пир), может назвать размер, а
//! клиент — проверить его, не спрашивая ядро.
//!
//! - [`proof_from_answer`] строит доказательство из проверяемого ответа узла на последнюю группу
//!   (`…/verified` с `Range` от [`tail_start`] до конца): в нём пары пути сверху вниз и байты группы;
//!   пары внутри группы досчитываются из её байтов.
//! - [`verify`] проверяет доказательство.

use bao_tree::io::sync::DecodeResponseIter;
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges};
use blake3::hazmat::{HasherExt, left_subtree_len};

use crate::tree::GROUP;

const CHUNK: u64 = 1024;
const PAIR: usize = 64;

/// Самое длинное доказательство: полный последний фрагмент и пара на каждый уровень самого глубокого
/// дерева, какое допускает длина `u64` (2^54 фрагментов).
pub const MAX_PROOF: usize = 1024 + PAIR * 54;

/// Где начинается последняя группа файла размера `size`: с этого байта нужен ответ узла для
/// [`proof_from_answer`]. У пустого файла — 0.
pub const fn tail_start(size: u64) -> u64 {
    size.saturating_sub(1) / GROUP as u64 * GROUP as u64
}

/// Доказывает ли `proof`, что файл с адресом `root` длиной ровно `size` байтов. Доказательство не
/// доверенное: длиннее [`MAX_PROOF`], с лишними байтами за последним фрагментом или не сходящееся с
/// корнем при этом размере — `false`.
pub fn verify(root: [u8; 32], size: u64, proof: &[u8]) -> bool {
    if proof.len() > MAX_PROOF {
        return false;
    }

    let tree = BaoTree::new(size, BlockSize::ZERO);
    let mut reader = proof;
    // Диапазон за концом файла `bao-tree` понимает как его последний фрагмент.
    let ranges = ChunkRanges::from(ChunkNum(u64::MAX)..);
    let iter = DecodeResponseIter::new(blake3::Hash::from_bytes(root), tree, &mut reader, &ranges);
    let decoded = iter.into_iter().all(|item| item.is_ok());
    decoded && reader.is_empty()
}

/// Построить доказательство размера из ответа узла `…/verified` на байты от [`tail_start`] до конца
/// файла `root` размера `size` (с размером в начале, как его отдаёт узел). Ответ не доверенный:
/// построенное доказательство проверяется перед тем, как его вернуть.
pub fn proof_from_answer(root: [u8; 32], size: u64, answer: &[u8]) -> Result<Vec<u8>, String> {
    let (prefix, wire) = answer
        .split_at_checked(8)
        .ok_or("нет размера в начале ответа")?;
    if u64::from_le_bytes(prefix.try_into().expect("8 байтов")) != size {
        return Err("размер в ответе не тот".into());
    }

    let start = tail_start(size);
    let tail_len = (size - start) as usize;
    let split = wire
        .len()
        .checked_sub(tail_len)
        .ok_or("ответ короче последней группы")?;
    let (pairs, tail) = wire.split_at(split);
    if pairs.len() % PAIR != 0 {
        return Err("пары ответа не по 64 байта".into());
    }

    let mut pairs = pairs.chunks_exact(PAIR);
    let proof = walk(size, tail, |_| pairs.next())?;

    if pairs.next().is_some() {
        return Err("в ответе лишние пары".into());
    }
    if !verify(root, size, &proof) {
        return Err("ответ не доказывает этот размер".into());
    }

    Ok(proof)
}

// Правый край дерева от корня до последнего фрагмента. Пары поддеревьев шире группы — из ответа
// узла, сверху вниз; внутри последней группы — из её байтов.
fn walk<'a>(
    size: u64,
    tail: &[u8],
    mut next_pair: impl FnMut(u64) -> Option<&'a [u8]>,
) -> Result<Vec<u8>, String> {
    let tail_start = tail_start(size);
    let at = |from: u64, to: u64| -> Result<&[u8], String> {
        tail.get((from - tail_start) as usize..(to - tail_start) as usize)
            .ok_or_else(|| "хвост файла не той длины".to_string())
    };

    let mut proof = Vec::new();
    let (mut start, mut len) = (0u64, size);

    while len > CHUNK {
        let left = left_subtree_len(len);
        if len > GROUP as u64 {
            proof.extend_from_slice(next_pair(left).ok_or("в ответе не хватает пар")?);
        } else {
            let mid = start + left;
            proof.extend_from_slice(&subtree_cv(start, at(start, mid)?));
            proof.extend_from_slice(&subtree_cv(mid, at(mid, start + len)?));
        }
        start += left;
        len -= left;
    }

    proof.extend_from_slice(at(start, start + len)?);
    Ok(proof)
}

fn subtree_cv(offset: u64, input: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.set_input_offset(offset);
    hasher.update(input);
    hasher.finalize_non_root()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::{Step, TreeBuilder, plan};
    use bao_tree::io::outboard::PostOrderMemOutboard;
    use bao_tree::io::sync::encode_ranges;

    fn bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
            .collect()
    }

    // Ответ узла на байты от `tail_start` до конца — как его собирает `Kitsunebi.Verified`.
    fn tail_answer(data: &[u8]) -> ([u8; 32], Vec<u8>) {
        let mut builder = TreeBuilder::new();
        let mut outboard = builder.update(data);
        let (root, rest) = builder.finish();
        outboard.extend(rest);

        let size = data.len() as u64;
        let (_, _, steps) = plan(size, tail_start(size), size);
        let mut answer = size.to_le_bytes().to_vec();
        for step in steps {
            match step {
                Step::Parent(at) => {
                    answer.extend_from_slice(&outboard[at as usize..at as usize + 64])
                }
                Step::Leaf(from, n) => {
                    answer.extend_from_slice(&data[from as usize..from as usize + n])
                }
            }
        }
        (root, answer)
    }

    const SIZES: [usize; 15] = [
        0,
        1,
        1023,
        1024,
        1025,
        3000,
        GROUP - 1,
        GROUP,
        GROUP + 1,
        2 * GROUP,
        3 * GROUP + 1024,
        8 * GROUP,
        33 * GROUP + 5,
        100 * GROUP + 12_345,
        1000 * GROUP + 777,
    ];

    #[test]
    fn the_proof_is_bao_tree_encoding_of_the_last_chunk_and_proves_only_the_true_size() {
        for size in SIZES {
            let data = bytes(size);
            let (root, answer) = tail_answer(&data);
            let proof = proof_from_answer(root, size as u64, &answer).unwrap();

            // Эталон — `bao-tree` на гранулярности фрагментов по всему файлу.
            let reference = PostOrderMemOutboard::create(&data, BlockSize::ZERO);
            let mut expected = Vec::new();
            encode_ranges(
                &data[..],
                &reference,
                &ChunkRanges::from(ChunkNum(u64::MAX)..),
                &mut expected,
            )
            .unwrap();
            assert_eq!(proof, expected, "размер {size}");
            assert!(proof.len() <= MAX_PROOF);

            assert!(verify(root, size as u64, &proof), "размер {size}");
            assert!(!verify(root, size as u64 + 1, &proof), "размер {size} + 1");
            if size > 0 {
                assert!(!verify(root, size as u64 - 1, &proof), "размер {size} − 1");
            }

            let mut longer = proof.clone();
            longer.push(0);
            assert!(
                !verify(root, size as u64, &longer),
                "лишний байт, размер {size}"
            );

            if !proof.is_empty() {
                let mut spoiled = proof.clone();
                spoiled[0] ^= 1;
                assert!(
                    !verify(root, size as u64, &spoiled),
                    "подмена, размер {size}"
                );
            }
        }
    }

    #[test]
    fn a_wrong_answer_builds_no_proof() {
        let data = bytes(5 * GROUP + 100);
        let size = data.len() as u64;
        let (root, answer) = tail_answer(&data);

        let mut spoiled = answer.clone();
        let last = spoiled.len() - 1;
        spoiled[last] ^= 1;
        assert!(proof_from_answer(root, size, &spoiled).is_err());

        assert!(proof_from_answer(root, size + 1, &answer).is_err());
        assert!(proof_from_answer(root, size, &answer[..answer.len() - 1]).is_err());

        let mut extra = answer[..8].to_vec();
        extra.extend_from_slice(&[0; 64]);
        extra.extend_from_slice(&answer[8..]);
        assert!(proof_from_answer(root, size, &extra).is_err());
    }
}
