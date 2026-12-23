import * as bitcoinjs from 'bitcoinjs-lib';
import bitcoinApi from '../../api/bitcoin/bitcoin-api-factory';
import blocks from '../../api/blocks';
import transactionUtils from '../../api/transaction-utils';
import { Common } from '../../api/common';
import { TransactionExtended, TransactionFlags } from '../../mempool.interfaces';
import { IEsploraApi } from '../../api/bitcoin/esplora-api.interface';

// Success cases of the shared script vectors of the Hashstone node (src/test/data/pq_script_assets.json).
// eslint-disable-next-line @typescript-eslint/no-var-requires
const vectors: { comment: string, tx: string, prevout: string, index: number, witness: string[] }[] = require('./test-data/hashstone-vectors.json').vectors;

function compactSize(n: number): number {
  return n < 0xfd ? 1 : n <= 0xffff ? 3 : 5;
}

/** The transaction of a vector, as the backend sees it, with its witness and the output it spends. */
function vectorTx(vector: typeof vectors[number]): TransactionExtended {
  const raw = bitcoinjs.Transaction.fromHex(vector.tx);
  // prevout: 8-byte value, compact size, scriptPubKey
  const scriptpubkey = vector.prevout.slice(18);
  const witnessBytes = 2 + vector.witness.reduce((total, item) => total + compactSize(item.length / 2) + item.length / 2, compactSize(vector.witness.length));
  return {
    txid: raw.getId(),
    version: raw.version,
    locktime: raw.locktime,
    weight: raw.byteLength(false) * 4 + witnessBytes,
    vin: raw.ins.map((input, i) => ({
      txid: Buffer.from(input.hash).reverse().toString('hex'),
      vout: input.index,
      is_coinbase: false,
      scriptsig: '',
      scriptsig_asm: '',
      sequence: input.sequence,
      witness: i === vector.index ? vector.witness : [],
      prevout: i === vector.index ? {
        scriptpubkey,
        scriptpubkey_type: scriptpubkey.startsWith('5120') ? 'v1_p2tr' : 'v2_p2mr',
        value: 100000,
      } : null,
    })),
    vout: raw.outs.map(output => ({
      scriptpubkey: output.script.toString('hex'),
      scriptpubkey_type: output.script.toString('hex').startsWith('5120') ? 'v1_p2tr' : 'unknown',
      value: Number(output.value),
    })),
  } as unknown as TransactionExtended;
}

const F = TransactionFlags;
const HASHSTONE = F.hashstone, SHRINCS = F.shrincs, P521 = F.p521;
const ALL = F.hashstone | F.shrincs | F.p521 | F.sighash_default | F.sighash_all | F.sighash_none | F.sighash_single | F.sighash_acp | F.annex | F.nonstandard;

/**
 * Expected Hashstone, sighash, annex and standardness flags of each vector. `nonstandard: null` marks the
 * cases relay rejects for an upgradable key type checked with a signature
 * (DISCOURAGE_UPGRADABLE_PUBKEYTYPE), which the explorer does not evaluate.
 */
const expected: { [comment: string]: { flags: bigint, nonstandard: boolean | null } } = {
  'c2/single: stateful signature, SIGHASH_DEFAULT': { flags: HASHSTONE | SHRINCS | F.sighash_default, nonstandard: false },
  'c2/single: explicit SIGHASH_ALL (S + 1 bytes)': { flags: HASHSTONE | SHRINCS | F.sighash_all, nonstandard: false },
  'c2/single: explicit SIGHASH_SINGLE': { flags: HASHSTONE | SHRINCS | F.sighash_single, nonstandard: false },
  'c2/single: stateful signature at depth 21 (3-byte leaf index)': { flags: HASHSTONE | SHRINCS | F.sighash_default, nonstandard: false },
  'c2/deep: stateful signature at depth 255 (4615 bytes)': { flags: HASHSTONE | SHRINCS | F.sighash_default, nonstandard: false },
  'c2/single: stateless signature (5777 bytes)': { flags: HASHSTONE | SHRINCS | F.sighash_default, nonstandard: false },
  'c2/single: stateless signature, explicit SIGHASH_ALL': { flags: HASHSTONE | SHRINCS | F.sighash_all, nonstandard: false },
  'c2/unknown: 49-byte key, an unknown type: any signature passes': { flags: HASHSTONE, nonstandard: null },
  'c2/unknown_relay: 49-byte key, an unknown type: relay rejects it': { flags: HASHSTONE, nonstandard: null },
  'c2/xonly: 32-byte key, BIP340 signature': { flags: HASHSTONE | F.sighash_default, nonstandard: false },
  'c2/add2: 2-of-2': { flags: HASHSTONE | SHRINCS | F.sighash_default, nonstandard: false },
  'c2/hybrid: secp256k1 and SHRINCS in one script': { flags: HASHSTONE | SHRINCS | F.sighash_default, nonstandard: false },
  // 6000 bytes is valid in a 0xc2 leaf, but above the 5778-byte relay limit
  'c2/drop: a 6000-byte witness element': { flags: HASHSTONE, nonstandard: true },
  'c2/success_d2: 0xd2 is OP_SUCCESS210': { flags: HASHSTONE, nonstandard: true },
  'c2/c0_single: 48-byte key in leaf version 0xc0: an unknown type': { flags: 0n, nonstandard: null },
  'c2/c4: leaf version 0xc4 succeeds unexecuted': { flags: 0n, nonstandard: true },
  'p2mr/secp: secp256k1 key, valid signature': { flags: F.sighash_default, nonstandard: false },
  'p2mr/future: leaf version 0xc4 succeeds unexecuted': { flags: 0n, nonstandard: true },
  'p2mr/secp: with an annex the signature covers': { flags: F.sighash_default | F.annex, nonstandard: true },
  'p2mr/future: leaf version 0xc4 with an annex': { flags: F.annex, nonstandard: true },
  'p2mr/leaf: 2-of-2 of secp256k1 keys': { flags: F.sighash_default, nonstandard: false },
  'p2mr/shrincs: SHRINCS key, stateful signature': { flags: HASHSTONE | SHRINCS | F.sighash_default, nonstandard: false },
  'p2mr/shrincs: SHRINCS key, stateless signature (5777 bytes)': { flags: HASHSTONE | SHRINCS | F.sighash_default, nonstandard: false },
  'p2mr/shrincs2: 2-of-2 of SHRINCS and secp256k1 keys': { flags: HASHSTONE | SHRINCS | F.sighash_default, nonstandard: false },
  'p2mr/c2_drop: a 6000-byte element in leaf version 0xc2': { flags: HASHSTONE, nonstandard: true },
  'p2mr/p521: P-521 key, valid signature': { flags: HASHSTONE | P521 | F.sighash_default, nonstandard: false },
  'p2mr/p521leaf: 2-of-2 of P-521 and secp256k1 keys in a single leaf': { flags: HASHSTONE | P521 | F.sighash_default, nonstandard: false },
  'p2mr/p521nofn: 2-of-2 of P-521 keys in a single leaf fits the budget': { flags: HASHSTONE | P521 | F.sighash_default, nonstandard: false },
  'p521/tapscript: explicit SIGHASH_ALL (133 bytes)': { flags: HASHSTONE | P521 | F.sighash_all, nonstandard: false },
  'p521/tapscript: hash type 0x02': { flags: HASHSTONE | P521 | F.sighash_none, nonstandard: false },
  'p521/tapscript: 66-byte key in leaf version 0xc0: an unknown type': { flags: 0n, nonstandard: null },
  'p521/tapscript: 3-of-3 fits the budget at weight 201': { flags: HASHSTONE | P521 | F.sighash_default, nonstandard: false },
};

describe('Hashstone (bip-tapscript-c2, BIP 360)', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test('every vector has an expectation', () => {
    expect(vectors.map(v => v.comment).sort()).toEqual(Object.keys(expected).sort());
  });

  test.each(vectors.map(v => [v.comment, v] as const))('%s', (comment, vector) => {
    const tx = vectorTx(vector);
    const flags = BigInt(Common.getTransactionFlags(tx));
    const want = expected[comment];
    const mask = want.nonstandard === null ? ALL & ~F.nonstandard : ALL;
    expect(flags & mask).toBe(want.flags | (want.nonstandard ? F.nonstandard : 0n));
    const type = vector.prevout.slice(18).startsWith('5120') ? F.p2tr : F.p2mr;
    expect(flags & type).toBe(type);
  });

  test('key checks by size, skipping pushed opcodes and requiring an adjacent check', () => {
    const shrincs = '30' + '11'.repeat(48);
    const p521 = '42' + '22'.repeat(66);
    const secp = '20' + '33'.repeat(32);
    expect(Common.tapscriptKeyChecks(secp + 'ad' + shrincs + 'ad' + p521 + 'ac')).toEqual({ secp256k1: 1, shrincs: 1, p521: 1, other: 0 });
    expect(Common.tapscriptKeyChecks(shrincs + 'ac' + shrincs + 'ba' + p521 + 'ba529c')).toEqual({ secp256k1: 0, shrincs: 2, p521: 1, other: 0 });
    expect(Common.tapscriptKeyChecks('31' + '00'.repeat(49) + 'ac')).toEqual({ secp256k1: 0, shrincs: 0, p521: 0, other: 1 });
    // an opcode byte inside a push, a check that is not adjacent to the key, a truncated push
    for (const script of ['4c03' + 'acadba', p521 + '75ac', p521 + '4d01', '20' + 'ac'.repeat(32)]) {
      expect(Common.tapscriptKeyChecks(script)).toEqual({ secp256k1: 0, shrincs: 0, p521: 0, other: 0 });
    }
  });

  test('SHRINCS signature sizes: the indicator separates a default signature from an explicit hash type', () => {
    const shrincsKey = '30' + '00'.repeat(48) + 'ac';
    // depth one (indicator 0xfe): 548 bytes, whose last byte is part of the signature
    const depthOne = 'fe' + '00'.repeat(546) + '02';
    // depth 255 (indicator 0x00), 32-bit leaf index: 4615 bytes
    const depth255 = '00' + '00'.repeat(4614);
    const input = {
      prevout: { scriptpubkey_type: 'v1_p2tr' },
      witness: [depthOne, shrincsKey, 'c2' + '00'.repeat(32)],
    } as IEsploraApi.Vin;
    const base = F.hashstone | F.shrincs;
    expect(Common.setTapscriptFlags(0n, input)).toBe(base | F.sighash_default);
    input.witness[0] = depthOne + '83';
    expect(Common.setTapscriptFlags(0n, input)).toBe(base | F.sighash_single | F.sighash_acp);
    input.witness[0] = depth255;
    expect(Common.setTapscriptFlags(0n, input)).toBe(base | F.sighash_default);
    input.witness[0] = depth255 + '01';
    expect(Common.setTapscriptFlags(0n, input)).toBe(base | F.sighash_all);
    for (const invalid of ['', depthOne + '00', depthOne + '04', depthOne + '0102', 'ff' + depthOne, depth255 + '0000']) {
      input.witness[0] = invalid;
      expect(Common.setTapscriptFlags(0n, input)).toBe(base);
    }
  });

  test.each(['v1_p2tr', 'v2_p2mr'])('no Hashstone flags outside leaf version 0xc2 for %s', type => {
    const p521 = '42' + '22'.repeat(66) + 'ac';
    const input = { prevout: { scriptpubkey_type: type }, witness: ['00'.repeat(132), p521, 'c1' + '00'.repeat(32)] } as IEsploraApi.Vin;
    expect(Common.setTapscriptFlags(0n, input)).toBe(0n);
    input.witness[2] = 'c3' + '00'.repeat(32);
    expect(Common.setTapscriptFlags(0n, input)).toBe(F.hashstone | F.p521 | F.sighash_default);
    input.witness[2] = 'c5' + '00'.repeat(32);
    expect(Common.setTapscriptFlags(0n, input)).toBe(0n);
  });

  test('witness policy of Taproot and P2MR script path spends', () => {
    const check = (witness: string[], type: 'v1_p2tr' | 'v2_p2mr' = 'v2_p2mr'): boolean => Common.isNonStandardTaprootWitness(witness, type);
    const cb = (leaf: string): string => leaf + '00'.repeat(32);
    for (const type of ['v1_p2tr', 'v2_p2mr'] as const) {
      expect(check(['00'.repeat(80), '51', cb('c1')], type)).toBe(false);
      expect(check(['00'.repeat(81), '51', cb('c1')], type)).toBe(true);
      expect(check(['00'.repeat(5778), '51', cb('c3')], type)).toBe(false);
      expect(check(['00'.repeat(5779), '51', cb('c3')], type)).toBe(true);
      expect(check(['51', cb('c5')], type)).toBe(true);
      expect(check(['51', ''], type)).toBe(true);
      expect(check(['51', cb('c1'), '50'], type)).toBe(true);
      // OP_SUCCESS187 is non-standard; inside a push it is data
      expect(check(['bb', cb('c3')], type)).toBe(true);
      expect(check(['01bb', cb('c3')], type)).toBe(false);
    }
    // a P2MR tree of a single leaf runs its script
    expect(check(['51', 'c3'])).toBe(false);
    // P2MR has no key path
    expect(check(['00'.repeat(64)], 'v2_p2mr')).toBe(true);
    expect(check(['00'.repeat(64)], 'v1_p2tr')).toBe(false);
  });

  test('resolve missing prevouts of leaf version 0xc2 spends for lightweight block and mempool fetches', async () => {
    const input = {
      txid: 'ab'.repeat(32), vout: 0, scriptsig: '', prevout: null,
      witness: ['00'.repeat(132), '42' + '22'.repeat(66) + 'ac', 'c3'],
    };
    const tx: IEsploraApi.Transaction = {
      txid: 'cd'.repeat(32), version: 2, weight: 540, size: 286, locktime: 0, fee: 270,
      vin: [input as IEsploraApi.Vin], vout: [], status: { confirmed: true },
    };
    const parent = { vout: [{ scriptpubkey_type: 'v2_p2mr' }] } as IEsploraApi.Transaction;
    const lookup = jest.spyOn(bitcoinApi, '$getRawTransaction').mockResolvedValueOnce(tx).mockResolvedValueOnce(parent);
    const result = await transactionUtils.$getMempoolTransactionExtended(tx.txid);
    expect(lookup).toHaveBeenLastCalledWith(input.txid);
    expect(Common.setTapscriptFlags(0n, result.vin[0])).toBe(F.hashstone | F.p521 | F.sighash_default);
  });

  test('classify an uncached block when only the hash is supplied', async () => {
    const vector = vectors.find(v => v.comment === 'p2mr/p521: P-521 key, valid signature');
    const tx = vectorTx(vector!);
    jest.spyOn(Common, 'blocksSummariesIndexingEnabled').mockReturnValue(false);
    jest.spyOn(bitcoinApi, '$getBlock').mockResolvedValue({ height: 1 } as IEsploraApi.Block);
    jest.spyOn(bitcoinApi, '$getTxsForBlock').mockResolvedValue([tx]);
    const [summary] = await blocks.$getStrippedBlockTransactions('uncached');
    const flags = BigInt(summary.flags);
    expect(flags & (F.hashstone | F.p521 | F.p2mr | F.sighash_default)).toBe(F.hashstone | F.p521 | F.p2mr | F.sighash_default);
    expect(flags & F.nonstandard).toBe(0n);
  });

  test('OP_CHECKSHRINCS is gone: 0xd2 is OP_SUCCESS210 in script ASM', () => {
    expect(transactionUtils.convertScriptSigAsm('d2')).not.toContain('CHECKSHRINCS');
  });
});
