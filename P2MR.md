# Pay-to-Merkle-Root support

This branch (`26-12-08-p2mr-shrincs-p521`, on top of v3.3.2) teaches the explorer about
Pay-to-Merkle-Root outputs (P2MR, [BIP 360]) with SHRINCS and P-521 keys, as the prototype node of
[portlandhodl/bitcoin] specifies them in its `doc/p2mr-pqc.md`. It is meant for the test networks
which run that node.

## What it shows

- **Output type.** `OP_2 <32 bytes>` outputs are `v2_p2mr` in the API (the node's
  `witness_v2_p2mr`), shown as **P2MR**. Addresses (`tb1z...`, `bc1z...`) are recognised.
- **Spends.** The witness of a P2MR input is annotated like a taproot script path spend: stack
  items, leaf script and control block (which has no internal key and no parity). A **P2MR spend**
  panel decodes it:
  - the leaf version: `0xc2`, the PQC leaf version, or `0xc4`, the ECC leaf version;
  - the keys of the leaf: SHRINCS (`0x01` + 48 bytes), hybrid SHRINCS + P-521 (`0x03` + 48 + 66
    bytes) or P-521 (66 bytes), for the `<KEY> OP_CHECKSIG` and `OP_CHECKSIGADD` threshold
    templates;
  - each signature: P-521 Schnorr, SHRINCS stateful (with the position of its one-time key) or
    stateless, their sizes and the sighash type;
  - warnings for a tree of a single leaf (spendable by anyone) and for undefined leaf versions.
- **Badges.** Transactions get `P2MR`, `PQC` and `ECC` badges, and the `P2MR` transaction flag
  drives a filter in the block views.
- **Script tree.** The address page draws the script tree of a P2MR address from the leaves its
  spends revealed, with the Merkle root at the top and no internal key.
- **Standardness.** P2MR spends follow the node's policy: an annex, a tree of a single leaf, an
  undefined leaf version and oversized stack items of the ECC leaf version are non-standard.

## HashStone

SHRINCSnet activated the SHRINCS opcodes of [HashStone](https://hashstone.org/) at height 1850 (BIP draft
[bip-checkshrincs], node [shrincsnet/bitcoin-dev#2]): `OP_CHECKSHRINCS`, `OP_CHECKSHRINCSVERIFY`
and `OP_CHECKSHRINCSADD` (`0xd2`–`0xd4`) in BIP 342 tapscript, in Taproot script paths and in
P2MR leaves of version `0xc0`, which run tapscript at every depth. The explorer labels it:

- **Script ASM** names the three opcodes, in place of `OP_RETURN_210`–`212`.
- **Badge.** Transactions that spend a P2MR `0xc0` leaf or a Taproot leaf with `OP_CHECKSHRINCS*`
  get a **HashStone** badge, beside **PQC** and **ECC** (now described as the Delving design's leaf
  versions). A `hashcover` transaction flag drives a **HashStone** filter in the block views.
- **Spend panel.** Those inputs get a **HashStone** spend panel (also for Taproot): the proposal,
  the leaf, the keys (x-only secp256k1 with `OP_CHECKSIG*`, bare 48-byte SHRINCS keys with
  `OP_CHECKSHRINCS*`) for the templates `<KEY> CHECK`, chains of `CHECK*VERIFY` ending in a check
  (hybrids such as `<k1> OP_CHECKSIGVERIFY <shrincs> OP_CHECKSHRINCS`) and `CHECK*ADD` thresholds,
  and each signature: BIP 340, or SHRINCS stateful (with its one-time key) or stateless, with its
  size and optional sighash byte.
- **Script trees.** Address pages label HashStone leaves ("HashStone SHRINCS", "HashStone secp256k1
  + SHRINCS", ...), for P2MR and Taproot addresses.
- **Single leaf.** A P2MR tree of a single `0xc0` leaf runs its script (BIP 360 0.13.0) and is no
  longer flagged as spendable by anyone; one of `0xc2` or `0xc4` still is.
- **Standardness.** From height 1850, P2MR `0xc0` spends are standard, with tapscript's 80-byte
  stack items, or 5778 bytes when the script contains `OP_CHECKSHRINCS*` (SHRINCSnet's relay policy).

## P-521 in tapscript

[bitcoin-dev#122](https://github.com/shrincsnet/bitcoin-dev/pull/122) proposes P-521 checks
from block 6,990. In Taproot and P2MR `0xc0` scripts, the explorer detects a 66-byte push followed
by `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` or `OP_CHECKSIGADD`. The spend panel decodes packed keys
and 132-byte signatures with an optional hash type, including scripts with multiple checks.
The **HashStone P-521** badge and block filter identify a single packed 66-byte key
followed by `OP_CHECKSIG` in a `0xc0` leaf.
The broader **P-521 tapscript** filter also includes mixed and threshold scripts.
These tags describe script patterns, including in the mempool.
The stack item policy limit is 133 bytes for this pattern, or 5,778 with `OP_CHECKSHRINCS*`.

## What it does not do

- It does not verify signatures. It reads their encoding only.
- Difficulty and block time estimates still assume 2016-block periods of ten-minute blocks, which
  is wrong for a signet started with `-signetblocktime`.
- The Electrum backend reports balances only; funded and spent totals of an address stay at zero,
  as for any address with that backend.

## Running it

Build the two images from this branch and use them in place of the released ones:

```sh
docker/init.sh
docker buildx build --load -t mempool-p2mr/frontend ./frontend/
docker buildx build --load -t mempool-p2mr/backend \
  --build-context rustgbt=./rust --build-context backend=./backend ./backend/
```

The backend needs nothing new in its configuration. The node must be the one above for the
output type; with any other node the explorer behaves as before.

[BIP 360]: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
[portlandhodl/bitcoin]: https://github.com/portlandhodl/bitcoin/blob/26-12-08-p2mr-shrincs-p521/doc/p2mr-pqc.md
[bip-checkshrincs]: https://github.com/bitcoin/bips/compare/master...bitcoin-hashcover:bips:p2mr-checkshrincs
[shrincsnet/bitcoin-dev#2]: https://github.com/shrincsnet/bitcoin-dev/pull/2
