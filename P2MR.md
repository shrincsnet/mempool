# Hashstone and Waystone support

This branch (on top of v3.3.2) teaches the explorer the rules of [Hashstone](https://hashstone.org/), as the
reference node of [bitcoin-hashstone/bitcoin#7] implements them (BIP draft [bitcoin-hashstone/bips#4]). SHRINCSnet
runs that node ([shrincsnet/bitcoin-dev#130], which adds `-signetblocktime`) with Hashstone active from block 1.

The rules:

- **P2MR outputs** ([BIP 360]): witness version 2 with a 32-byte program, the Merkle root of a script tree. There
  is no internal key and no key path. Leaves run as tapscript at every depth, a tree of a single leaf included.
- **Leaf version `0xc2`**, in Taproot and in P2MR: BIP 342 tapscript in which `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`
  and `OP_CHECKSIGADD` select the scheme by the size of the key: 32 bytes for secp256k1 (BIP 340), 48 bytes for
  SHRINCS (BIP 363), 66 bytes for P-521 Schnorr. Stack elements and pushes may be up to 6000 bytes. Each check is
  charged to the validation weight by key type: 50 for secp256k1, 160 for a stateful SHRINCS signature, 750 for a
  stateless one, 201 for P-521.
- **Leaf version `0xc0`** is unchanged, in Taproot and in P2MR. No opcode is added: `0xd2`–`0xd4` are `OP_SUCCESS`.
- **Policy**: stack items of up to 80 bytes in `0xc0` leaves and 5778 bytes in `0xc2` leaves relay.

[Waystone], which SHRINCSnet also runs, from block 4800 and in witness version 3 ([shrincsnet/bitcoin-dev,
branch `waystone-hashstone`][waystone-node]; the drafts use version 2):

- **Outputs**: witness version 3 with a 32-byte program, the Merkle root of a script tree. The witness is as in
  P2MR, but the whole first byte of the control block is the leaf version.
- **Leaf version `0xc2`** is Wayscript, the only one defined. A key is a key type byte and then the keys of its
  schemes, one per bit: `0x01` secp256k1, `0x02` P-521, `0x40` SHRINCS. A signature is theirs in that order, then
  a hash type byte, which is mandatory. It costs 50 (secp256k1), 131 (P-521) and its size (SHRINCS) of a budget of
  the witness size.
- **Policy**: stack items of up to 5973 bytes relay.

## What it shows

- **Output type.** `OP_2 <32 bytes>` outputs are `v2_p2mr` in the API (the node's `witness_v2_p2mr`), shown as
  **P2MR**. Addresses (`tb1z...`, `bc1z...`) are recognised.
- **Spends.** The witness of a P2MR input is annotated like a Taproot script path spend: stack items, leaf script
  and control block (which has no internal key and no parity).
- **Spend panel.** P2MR inputs, and Taproot inputs that spend a `0xc2` leaf, get a panel with:
  - the leaf version: `0xc0` (tapscript), `0xc2` (Hashstone tapscript) or an undefined one (not executed);
  - the depth of the leaf (0 for a tree of a single leaf);
  - the number of keys checked by `OP_CHECKSIG*` by scheme (secp256k1, SHRINCS, P-521, or an unknown size);
  - for the templates `<KEY> OP_CHECKSIG`, chains of `OP_CHECKSIGVERIFY` ending in `OP_CHECKSIG` (such as a
    secp256k1 + SHRINCS script) and `OP_CHECKSIGADD` thresholds: each key and its scheme, and each signature:
    BIP 340, P-521 Schnorr, or SHRINCS stateful (with the position of its one-time key) or stateless, its size,
    its validation weight and its hash type;
  - the validation weight budget of the input (witness size + 50) and, for templates, what the signatures use.
- **Badges.** Transactions get a **P2MR** badge, a **Hashstone** badge when an input spends a `0xc2` leaf, and
  **SHRINCS** and **P-521** badges when such a leaf checks a key of that scheme.
- **Filters.** The `p2mr` (address types), `hashstone`, `shrincs` and `p521` (features) transaction flags drive
  filters in the block views.
- **Script trees.** The address page draws the script tree of a P2MR address from the leaves its spends revealed,
  with the Merkle root at the top and no internal key. `0xc2` leaves, of P2MR and Taproot addresses, are labelled
  by their keys ("Hashstone SHRINCS", "Hashstone secp256k1 + SHRINCS", "Hashstone 2 of 3 SHRINCS / P-521", ...).
- **Standardness.** Taproot and P2MR spends follow the node's policy: an annex, an empty control block, a leaf
  version other than `0xc0` and `0xc2`, an `OP_SUCCESS` opcode, or stack items above 80 bytes (`0xc0`) or 5778
  bytes (`0xc2`) are non-standard.

Waystone outputs are `v3_waystone` in the API (the node's `witness_v3_waystone`), shown as **Waystone**, with
`tb1r...` and `bc1r...` addresses. They get the same views: an annotated witness, a spend panel (key types, hybrid
signatures and their parts, the budget), a **Waystone** badge and `waystone` filter, script trees with labels such
as "Wayscript hybrid P-521 + SHRINCS", and the node's policy. The SHRINCS and P-521 badges and filters cover both.

## What it does not do

- It does not verify signatures. It reads their encoding only.
- It does not evaluate scripts, so a check of a key of an unknown size with a signature, which the node's relay
  policy rejects (`DISCOURAGE_UPGRADABLE_PUBKEYTYPE`), is not marked non-standard.
- Difficulty and block time estimates still assume 2016-block periods of ten-minute blocks, which is wrong for a
  signet started with `-signetblocktime`.
- The Electrum backend reports balances only; funded and spent totals of an address stay at zero, as for any
  address with that backend.

## Running it

Build the two images from this branch and use them in place of the released ones:

```sh
docker/init.sh
docker buildx build --load -t mempool-p2mr/frontend ./frontend/
docker buildx build --load -t mempool-p2mr/backend \
  --build-context rustgbt=./rust --build-context backend=./backend ./backend/
```

The backend needs nothing new in its configuration. The node must be the one above for the output type; with any
other node the explorer behaves as before.

[Waystone]: https://delvingbitcoin.org/t/waystone-updates/4108
[waystone-node]: https://github.com/shrincsnet/bitcoin-dev/tree/waystone-hashstone
[BIP 360]: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
[bitcoin-hashstone/bitcoin#7]: https://github.com/bitcoin-hashstone/bitcoin/pull/7
[bitcoin-hashstone/bips#4]: https://github.com/bitcoin-hashstone/bips/pull/4
[shrincsnet/bitcoin-dev#130]: https://github.com/shrincsnet/bitcoin-dev/pull/130
