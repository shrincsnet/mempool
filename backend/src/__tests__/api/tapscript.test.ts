import bitcoinApi from '../../api/bitcoin/bitcoin-api-factory';
import blocks from '../../api/blocks';
import transactionUtils from '../../api/transaction-utils';
import { Common } from '../../api/common';
import { TransactionExtended, TransactionFlags } from '../../mempool.interfaces';
import { IEsploraApi } from '../../api/bitcoin/esplora-api.interface';

describe('SHRINCSnet tapscript', () => {
  const key = '42' + '80' + '00'.repeat(65);
  const shrincs = '30' + '00'.repeat(48) + 'd2';
  const output = { scriptpubkey_type: 'v0_p2wpkh', scriptpubkey: '0014' + '00'.repeat(20), value: 10000 };

  afterEach(() => {
    jest.restoreAllMocks();
  });

  test.each(['ac', 'ad', 'ba'])('P-521 before opcode %s', opcode => {
    expect(Common.tapscriptStackLimit(key + opcode, 6989)).toBe(80);
    expect(Common.tapscriptStackLimit(key + opcode, 6990)).toBe(133);
    expect(Common.tapscriptStackLimit(key + opcode)).toBe(133);
  });

  test('SHRINCS takes precedence for a mixed script', () => {
    const script = '20' + '00'.repeat(32) + 'ad' + key + 'ad' + shrincs;
    expect(Common.tapscriptFeatures(script)).toEqual({ p521: true, shrincs: true, bareP521: false });
    expect(Common.tapscriptStackLimit(script, 6990)).toBe(5778);
  });

  test.each(['v1_p2tr', 'v2_p2mr'])('classify %s spends by leaf and height, skipping the annex', type => {
    const input = {
      prevout: { scriptpubkey_type: type },
      witness: ['00'.repeat(132) + '81', key + 'ac', 'c1' + '00'.repeat(32), '50aa'],
    } as IEsploraApi.Vin;
    const flags = Common.setTapscriptFlags(0n, input, 6990);
    expect(flags & TransactionFlags.p521_tapscript).toBeTruthy();
    expect(flags & TransactionFlags.hashstone_p521).toBeTruthy();
    expect(flags & TransactionFlags.sighash_acp).toBeTruthy();
    expect(Common.setTapscriptFlags(0n, input, 6989) & TransactionFlags.p521_tapscript).toBe(0n);
    input.witness[2] = 'c5' + '00'.repeat(32);
    expect(Common.setTapscriptFlags(0n, input, 6990)).toBe(0n);
  });

  test('distinguish bare P-521 keys by leaf version, even with identical key bytes', () => {
    const xOnly = '42' + '01'.repeat(66);
    const input = {
      prevout: { scriptpubkey_type: 'v2_p2mr' },
      witness: ['00'.repeat(132), xOnly + 'ac', 'c5' + '00'.repeat(32), '50aa'],
    } as IEsploraApi.Vin;
    const bare = TransactionFlags.hashstone_p521;
    expect(Common.setTapscriptFlags(0n, input) & bare).toBe(0n);
    input.witness[2] = 'c1' + '00'.repeat(32);
    expect(Common.setTapscriptFlags(0n, input) & bare).toBe(bare);
    for (const script of [xOnly + 'ac519c', xOnly + 'ad' + shrincs, xOnly + 'ac' + xOnly + 'ba529c']) {
      input.witness[1] = script;
      expect(Common.setTapscriptFlags(0n, input) & bare).toBe(0n);
    }
  });

  test.each(['v1_p2tr', 'v2_p2mr'])('include both P-521 ALL and SHRINCS NONE for %s', type => {
    const p521All = '00'.repeat(132) + '01';
    const shrincsNone = 'ff' + '00'.repeat(5776) + '02';
    const input = {
      scriptsig: '',
      prevout: { scriptpubkey_type: type },
      witness: [shrincsNone, p521All, key + 'ad' + shrincs, 'c1' + '00'.repeat(32)],
    };
    const tx = { version: 2, weight: 6600, vin: [input], vout: [output] } as TransactionExtended;
    const flags = BigInt(Common.getTransactionFlags(tx, 6990));
    expect(flags & TransactionFlags.sighash_all).toBeTruthy();
    expect(flags & TransactionFlags.sighash_none).toBeTruthy();
    expect(flags & TransactionFlags.sighash_default).toBe(0n);
  });

  test('resolve missing P-521 prevouts for lightweight block and mempool fetches', async () => {
    const input = {
      txid: 'ab'.repeat(32), vout: 0, scriptsig: '', prevout: null,
      witness: ['00'.repeat(132), key + 'ac', 'c1'],
    };
    const tx: IEsploraApi.Transaction = {
      txid: 'cd'.repeat(32), version: 2, weight: 540, size: 286, locktime: 0, fee: 270,
      vin: [input as IEsploraApi.Vin], vout: [], status: { confirmed: true },
    };
    const parent = { vout: [{ scriptpubkey_type: 'v2_p2mr' }] } as IEsploraApi.Transaction;
    const lookup = jest.spyOn(bitcoinApi, '$getRawTransaction').mockResolvedValueOnce(tx).mockResolvedValueOnce(parent);
    const result = await transactionUtils.$getMempoolTransactionExtended(tx.txid);
    expect(lookup).toHaveBeenLastCalledWith(input.txid);
    expect(Common.setTapscriptFlags(0n, result.vin[0], 6990) & TransactionFlags.hashstone_p521).toBeTruthy();
  });

  test('classify an uncached block by its actual height when only the hash is supplied', async () => {
    const input = {
      scriptsig: '',
      prevout: { scriptpubkey_type: 'v2_p2mr' },
      witness: ['00'.repeat(132), key + 'ac', 'c1'],
    };
    const tx = { version: 2, weight: 540, vin: [input], vout: [output] } as IEsploraApi.Transaction;
    jest.spyOn(Common, 'blocksSummariesIndexingEnabled').mockReturnValue(false);
    jest.spyOn(bitcoinApi, '$getBlock').mockResolvedValue({ height: 6990 } as IEsploraApi.Block);
    jest.spyOn(bitcoinApi, '$getTxsForBlock').mockResolvedValue([tx]);
    const [summary] = await blocks.$getStrippedBlockTransactions('uncached');
    const flags = BigInt(summary.flags);
    expect(flags & TransactionFlags.p521_tapscript).toBeTruthy();
    expect(flags & TransactionFlags.sighash_default).toBeTruthy();
    expect(flags & TransactionFlags.nonstandard).toBe(0n);
  });

  test('use the SHRINCS indicator to distinguish a default signature from an explicit hash type', () => {
    // A depth-one stateful signature is 548 bytes. Its last byte is part of the signature.
    const signature = 'fe' + '00'.repeat(546) + '02';
    const input = {
      prevout: { scriptpubkey_type: 'v1_p2tr' },
      witness: [signature, shrincs, 'c0' + '00'.repeat(32), '50aa'],
    } as IEsploraApi.Vin;
    const base = TransactionFlags.hashcover;
    expect(Common.setTapscriptFlags(0n, input, 1850)).toBe(base | TransactionFlags.sighash_default);
    input.witness[0] = signature + '83';
    expect(Common.setTapscriptFlags(0n, input, 1850)).toBe(base | TransactionFlags.sighash_single | TransactionFlags.sighash_acp);
    expect(Common.setTapscriptFlags(0n, input, 1849) & TransactionFlags.sighash_single).toBe(0n);
    for (const invalid of ['', signature + '00', signature + '04', signature + '0102', 'ff' + signature]) {
      input.witness[0] = invalid;
      expect(Common.setTapscriptFlags(0n, input, 6990)).toBe(base);
    }
  });

  test('skip pushed opcodes and require an adjacent check', () => {
    for (const script of ['4e45000000' + key + 'acd2', key + '75ac', key + '4d01', '20' + 'd2'.repeat(32) + 'ac']) {
      expect(Common.tapscriptStackLimit(script, 6990)).toBe(80);
    }
  });
});
