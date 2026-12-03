//! What the bundler keeps of the chain: the tip, the mode, and the anchor data of recent blocks.

use crate::statement::AnchorInfo;
use crate::types::{Nf, B32, B48};
use std::collections::BTreeMap;
use yugen_ref::{params, transfer};

/// A transfer a block applied (leaf or bundled).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedTransfer {
    pub nf: [Nf; 2],
    pub cm: [B48; 2],
    /// The transaction that applied it (the leaf's, or the bundle's), as the node prints it; zero when
    /// not known.
    pub txid: B32,
}

/// A connected block, as the node reports it.
#[derive(Clone, Debug)]
pub struct BlockInfo {
    pub height: u32,
    /// In the byte order the transfer hash covers (§7.2).
    pub hash: B32,
    /// The note-tree root and the exit-registry root after this block.
    pub anchor_root: B48,
    pub reg_root: B48,
    /// `auth_mode` in force for the next block (§15.8).
    pub auth_mode: u8,
    pub applied: Vec<AppliedTransfer>,
    /// Nullifiers the block added otherwise (exit reveals).
    pub spent_other: Vec<Nf>,
    /// `bstmt` of every bundle in the block: a node of ours among them was mined, and its provers paid.
    pub bundles: Vec<B32>,
}

#[derive(Clone, Debug)]
pub struct ChainState {
    pub tip: u32,
    pub mode: u8,
    pub blocks: BTreeMap<u32, AnchorInfo>,
    /// Yugen's activation height on this network (`Config::activation_height`): no anchor below it.
    pub activation: u32,
}

impl Default for ChainState {
    fn default() -> Self {
        ChainState { tip: 0, mode: 0, blocks: BTreeMap::new(), activation: params::ACTIVATION_HEIGHT }
    }
}

/// `yugen_ref::transfer::anchor_valid` with the activation height as a parameter (the reference
/// fixes it at `params::ACTIVATION_HEIGHT`).
pub fn anchor_valid_at(ha: u32, h: u32, activation: u32) -> bool {
    ha >= activation && ha % params::ANCHOR_GRID == 0 && ha < h && h - ha <= params::ANCHOR_WINDOW
}

/// `yugen_ref::transfer::resolve_anchor` with the activation height as a parameter.
pub fn resolve_anchor_at(slot: u8, h: u32, activation: u32) -> Option<u32> {
    let mut ha = (h.checked_sub(1)?) / params::ANCHOR_GRID * params::ANCHOR_GRID;
    loop {
        if !anchor_valid_at(ha, h, activation) {
            return None;
        }
        if transfer::anchor_slot(ha) == slot {
            return Some(ha);
        }
        ha = ha.checked_sub(params::ANCHOR_GRID)?;
    }
}

impl ChainState {
    /// The height of the next block: every validity question is asked for it.
    pub fn next(&self) -> u32 {
        self.tip + 1
    }
    pub fn record(&mut self, b: &BlockInfo) {
        self.blocks.insert(b.height, AnchorInfo { height: b.height, anchor_root: b.anchor_root, reg_root: b.reg_root, block_hash: b.hash });
        self.tip = b.height;
        self.mode = b.auth_mode;
        // Anchors older than the window plus the deepest reorganisation are never read again.
        let keep = b.height.saturating_sub(yugen_ref::params::ANCHOR_WINDOW + yugen_ref::params::REORG_DEPTH_MAX + 16);
        self.blocks = self.blocks.split_off(&keep);
    }
    /// Resolves a slot for the next block (§8.2) to the anchor the chain holds.
    pub fn resolve(&self, slot: u8) -> Option<&AnchorInfo> {
        let ha = resolve_anchor_at(slot, self.next(), self.activation)?;
        self.blocks.get(&ha)
    }
    /// Blocks, the next one included, in which a transfer anchored at `ha` can still be mined.
    pub fn blocks_left(&self, ha: u32) -> u32 {
        (transfer::expiry_height(ha) + 1).saturating_sub(self.next())
    }
}
