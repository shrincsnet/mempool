import * as bitcoinjs from 'bitcoinjs-lib';
import bitcoinApi from '../../api/bitcoin/bitcoin-api-factory';
import { Common } from '../../api/common';
import transactionUtils from '../../api/transaction-utils';
import { TransactionExtended, TransactionFlags } from '../../mempool.interfaces';
import { IEsploraApi } from '../../api/bitcoin/esplora-api.interface';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const vectors: { comment: string, tx: string, index: number, spent: string[] }[] = require('./test-data/waystone-vectors.json').vectors;

const F = TransactionFlags;
const SIGHASHES = F.sighash_default | F.sighash_all | F.sighash_none | F.sighash_single | F.sighash_acp;
const MASK = F.hashstone | F.shrincs | F.p521 | F.annex | F.nonstandard | SIGHASHES;

/** The transaction of a vector with only the input that its signature is for. */
function vectorTx(vector: typeof vectors[number]): TransactionExtended {
  const raw = bitcoinjs.Transaction.fromHex(vector.tx);
  const input = raw.ins[vector.index];
  return {
    txid: raw.getId(),
    version: raw.version,
    locktime: raw.locktime,
    weight: raw.weight(),
    vin: [{
      txid: Buffer.from(input.hash).reverse().toString('hex'),
      vout: input.index,
      is_coinbase: false,
      scriptsig: '',
      scriptsig_asm: '',
      sequence: input.sequence,
      witness: input.witness.map(item => item.toString('hex')),
      prevout: { scriptpubkey: vector.spent[vector.index].slice(18), scriptpubkey_type: 'v3_waystone', value: 100000 },
    }],
    vout: raw.outs.map(output => ({
      scriptpubkey: output.script.toString('hex'), scriptpubkey_type: 'v1_p2tr', value: Number(output.value),
    })),
  } as unknown as TransactionExtended;
}

const sighashFlags = { '01': F.sighash_all, '02': F.sighash_none, '03': F.sighash_single, '81': F.sighash_all | F.sighash_acp, '83': F.sighash_single | F.sighash_acp };

describe('Waystone (witness v3)', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test('covers every key type', () => {
    expect(new Set(vectors.map(v => v.comment.slice(9, 13)))).toEqual(new Set(['0x01', '0x02', '0x03', '0x40', '0x41', '0x42', '0x43']));
  });

  test.each(vectors.map(v => [v.comment, v] as const))('%s', (comment, vector) => {
    const [, keyType, hashType] = /^key type 0x(..), hash type 0x(..)/.exec(comment)!;
    const type = parseInt(keyType, 16);
    expect(vector.spent[vector.index].slice(18)).toMatch(/^5320[0-9a-f]{64}$/);
    const flags = BigInt(Common.getTransactionFlags(vectorTx(vector)));
    expect(flags & MASK).toBe((type & 0x40 ? F.shrincs : 0n) | (type & 0x02 ? F.p521 : 0n) | sighashFlags[hashType]);
    expect(flags & (F.waystone | F.p2mr)).toBe(F.waystone);
  });

  test('key types: a type byte and the exact size', () => {
    const key = (type: string, size: number): string => (size > 0x4b ? '4c' : '') + size.toString(16).padStart(2, '0') + type + '11'.repeat(size - 1);
    expect(Common.wayscriptKeyTypes(key('01', 33) + 'ad' + key('43', 147) + 'ba' + key('40', 49) + 'ac')).toEqual([0x01, 0x43, 0x40]);
    for (const script of [key('01', 32) + 'ac', key('41', 49) + 'ac', key('80', 49) + 'ac', key('00', 33) + 'ac', key('02', 67) + '75ac', '00ac', '']) {
      expect(Common.wayscriptKeyTypes(script)).toEqual([]);
    }
  });

  test('witness policy', () => {
    const check = (witness: string[]): boolean => Common.isNonStandardTaprootWitness(witness, 'v3_waystone');
    const path = '00'.repeat(32);
    expect(check(['00'.repeat(5973), '51', 'c2' + path])).toBe(false);
    expect(check(['00'.repeat(5974), '51', 'c2' + path])).toBe(true);
    expect(check(['51', 'c2'])).toBe(false);
    // no parity bit, and no other leaf version
    for (const control of ['c3', 'c0', 'c1', 'c4', '']) {
      expect(check(['51', control])).toBe(true);
    }
    expect(check(['51', 'c2', '50'])).toBe(true);
    expect(check(['bb', 'c2'])).toBe(true);
    expect(check(['00'.repeat(64)])).toBe(true);
  });

  test('an annex is flagged, and other leaf versions are not read as Wayscript', () => {
    const script = '2101' + '11'.repeat(32) + 'ac';
    const signature = '00'.repeat(64) + '01';
    expect(Common.setWayscriptFlags(0n, [signature, script, 'c2', '50'])).toBe(F.annex | F.sighash_all);
    expect(Common.setWayscriptFlags(0n, [signature, script, 'c3'])).toBe(0n);
    // there is no default hash type
    expect(Common.setWayscriptFlags(0n, ['00'.repeat(64), script, 'c2'])).toBe(0n);
    expect(Common.setWayscriptFlags(0n, ['00'.repeat(65), script, 'c2'])).toBe(0n);
  });

  test('resolves missing prevouts and fills in the leaf script', async () => {
    const vector = vectors[0];
    const tx = vectorTx(vector) as unknown as IEsploraApi.Transaction;
    const prevout = tx.vin[0].prevout;
    tx.vin[0].prevout = null;
    const vout: IEsploraApi.Vout[] = [];
    vout[tx.vin[0].vout] = prevout as IEsploraApi.Vout;
    jest.spyOn(bitcoinApi, '$getRawTransaction').mockResolvedValueOnce({ ...tx, fee: 1000, status: { confirmed: true } } as IEsploraApi.Transaction)
      .mockResolvedValueOnce({ vout } as IEsploraApi.Transaction);
    const result = await transactionUtils.$getMempoolTransactionExtended(tx.txid);
    expect(result.vin[0].inner_witnessscript_asm).toMatch(/OP_CHECKSIG$/);
    expect(transactionUtils.translateScriptPubKeyType('witness_v3_waystone')).toBe('v3_waystone');
  });
});
