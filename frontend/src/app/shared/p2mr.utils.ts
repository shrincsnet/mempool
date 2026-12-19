/**
 * Pay-to-Merkle-Root (P2MR, BIP 360) outputs with SHRINCS, P-521 and secp256k1 hybrid keys, as specified
 * by doc/p2mr-pqc.md of https://github.com/shrincsnet/bitcoin-dev (branch hashcover).
 *
 * - The output is a witness program of version 2: OP_2 <32-byte Merkle root>. There is no internal
 *   key and no key path.
 * - The witness is <stack items...> <script> <control block> [annex], where the control block is one
 *   byte (leaf version | 1) followed by the Merkle branch.
 * - Leaf version 0xc2 is the PQC leaf version: keys are a type byte (a bitmask: 0x01 SHRINCS,
 *   0x02 P-521, 0x04 secp256k1) and then the keys of the type: a SHRINCS key (0x01), a SHRINCS key and
 *   a P-521 key (0x03, "hybrid"), or a SHRINCS key, a P-521 key and an x-only secp256k1 key (0x07).
 * - Leaf version 0xc4 is the ECC leaf version: keys are 66-byte x-only P-521 keys, or 98-byte hybrid
 *   keys of a P-521 key and an x-only secp256k1 key.
 * - A hybrid signature is the signatures of its parts, weakest first (secp256k1, P-521, SHRINCS),
 *   then the sighash byte (mandatory in 0xc2, optional in 0xc4). Each part signs the sighash and the
 *   signature parts before it.
 *
 * HashCover (https://hashcover.org, BIP draft bip-checkshrincs), active on SHRINCSnet from height 1850:
 * - OP_CHECKSHRINCS (0xd2), OP_CHECKSHRINCSVERIFY (0xd3) and OP_CHECKSHRINCSADD (0xd4) in BIP 342
 *   tapscript (leaf version 0xc0), in Taproot script paths and in P2MR leaves.
 * - P2MR leaves of version 0xc0 run as tapscript at every depth, a tree of a single leaf included.
 * - Keys: x-only secp256k1 (32 bytes) with OP_CHECKSIG*, bare SHRINCS keys (48 bytes) with
 *   OP_CHECKSHRINCS*. A SHRINCS signature's first byte fixes its size; one more byte is the sighash.
 */
import type { ParsedTaproot } from '@app/shared/transaction.utils';

export const P2MR_LEAF_PQC = 0xc2;
export const P2MR_LEAF_ECC = 0xc4;
/** BIP 342 tapscript; in P2MR, HashCover's leaf version */
export const LEAF_TAPSCRIPT = 0xc0;
/** the height from which SHRINCSnet enforces HashCover */
export const HASHCOVER_ACTIVATION_HEIGHT = 1850;
export const P521_ACTIVATION_HEIGHT = 7000;
export const OP_CHECKSHRINCS = 0xd2;
export const OP_CHECKSHRINCSVERIFY = 0xd3;
export const OP_CHECKSHRINCSADD = 0xd4;
export const P2MR_KEY_TYPE_SHRINCS = 0x01;
export const P2MR_KEY_TYPE_HYBRID = 0x03;
export const P2MR_KEY_TYPE_HYBRID_SECP256K1 = 0x07;
export const SHRINCS_PUBLIC_KEY_SIZE = 48;
export const P521_PUBLIC_KEY_SIZE = 66;
export const P521_SIGNATURE_SIZE = 132;
export const SECP256K1_PUBLIC_KEY_SIZE = 32;
export const SECP256K1_SIGNATURE_SIZE = 64;
export const SHRINCS_STATELESS_SIGNATURE_SIZE = 5777;

const SHRINCS_N = 16;
const SHRINCS_WOTS_C_SIGNATURE_SIZE = 514;
const SHRINCS_STATELESS_INDICATOR = 255;

export type P2mrLeafType = 'pqc' | 'ecc' | 'hashcover' | 'tapscript' | 'unknown';
/** shrincs_tapscript and secp256k1 are HashCover's tapscript keys (OP_CHECKSHRINCS*, OP_CHECKSIG*) */
export type P2mrKeyType = 'shrincs' | 'hybrid' | 'hybrid_secp256k1' | 'p521' | 'p521_secp256k1' | 'shrincs_tapscript' | 'p521_tapscript' | 'secp256k1' | 'unknown';

export interface P2mrKey {
  type: P2mrKeyType;
  /** the key as pushed in the script */
  hex: string;
  /** the 48-byte SHRINCS key, if any */
  shrincs?: string;
  /** the 66-byte P-521 key (packed in tapscript, x-only in Delving), if any */
  p521?: string;
  /** the 32-byte x-only secp256k1 key, if any */
  secp256k1?: string;
}

export interface ShrincsSignatureInfo {
  kind: 'stateful' | 'stateless' | 'malformed';
  /** size in bytes */
  size: number;
  /** stateful signatures: the height of the one-time key's leaf in the tree, and its index */
  leafHeight?: number;
  leafIndex?: string;
}

export interface P2mrSignature {
  /** the witness item */
  hex: string;
  /** size of the witness item in bytes */
  size: number;
  /** sighash type byte, 0 for SIGHASH_DEFAULT; null if the item cannot be a signature for the key */
  sighash: number | null;
  /** the 64-byte BIP 340 secp256k1 signature, if any */
  secp256k1?: string;
  /** the 132-byte P-521 Schnorr signature, if any */
  p521?: string;
  /** the SHRINCS signature, if any */
  shrincs?: ShrincsSignatureInfo;
  /** whether the encoding is what the consensus rules expect for the key */
  wellFormed: boolean;
}

export interface P2mrLeafKey {
  key: P2mrKey;
  /** null if the key did not sign (empty witness item), undefined if the witness is not available */
  signature?: P2mrSignature | null;
}

export interface P2mrSpend {
  /** 'p2tr' for a Taproot script path spend with SHRINCS or P-521, else a P2MR spend */
  outputType?: 'p2mr' | 'p2tr';
  leafVersion: number;
  leafType: P2mrLeafType;
  /** depth of the leaf in the script tree */
  depth: number;
  /** a tree of a single leaf is spendable by anyone */
  singleLeaf: boolean;
  /** 'pk' for <KEY> OP_CHECKSIG, 'multi' for a CHECKSIGADD threshold, 'all' for a chain of
   *  CHECK*VERIFY checks ending in a check (every key signs, e.g. a secp256k1 + SHRINCS hybrid),
   *  null for any other script */
  template: 'pk' | 'multi' | 'all' | null;
  threshold?: number;
  keys: P2mrLeafKey[];
}

export function isP2mrScriptPubKey(scriptPubKey: string): boolean {
  return /^5220[0-9a-f]{64}$/.test(scriptPubKey || '');
}

export function p2mrLeafType(leafVersion: number): P2mrLeafType {
  switch (leafVersion) {
    case P2MR_LEAF_PQC: return 'pqc';
    case P2MR_LEAF_ECC: return 'ecc';
    case LEAF_TAPSCRIPT: return 'hashcover';
    default: return 'unknown';
  }
}

export function p2mrLeafLabel(leafVersion: number): string {
  switch (leafVersion) {
    case P2MR_LEAF_PQC: return 'PQC, Delving design';
    case P2MR_LEAF_ECC: return 'ECC, Delving design';
    case LEAF_TAPSCRIPT: return 'tapscript';
    default: return 'unknown';
  }
}

/** Whether a script (hex) contains OP_CHECKSHRINCS, OP_CHECKSHRINCSVERIFY or OP_CHECKSHRINCSADD. */
export function usesCheckShrincs(scriptHex: string): boolean {
  const ops = parseScript(scriptHex || '');
  return !!ops && ops.some(op => op.data === undefined && op.opcode >= OP_CHECKSHRINCS && op.opcode <= OP_CHECKSHRINCSADD);
}

/** Relay looks for a 66-byte push immediately followed by a signature check, even in a non-template script. */
export function usesP521(scriptHex: string): boolean {
  const ops = parseScript(scriptHex);
  return !!ops && ops.some((op, i) => ops[i - 1]?.data?.length === P521_PUBLIC_KEY_SIZE * 2 &&
    [OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD].includes(op.opcode));
}

export function tapscriptStackLimit(script: string, height?: number): number {
  if ((height == null || height >= HASHCOVER_ACTIVATION_HEIGHT) && usesCheckShrincs(script)) {
    return SHRINCS_STATELESS_SIGNATURE_SIZE + 1;
  }
  return (height == null || height >= P521_ACTIVATION_HEIGHT) && usesP521(script) ? P521_SIGNATURE_SIZE + 1 : 80;
}

export function isP521Spend(parsed: ParsedTaproot, height?: number): boolean {
  return parsed?.scriptPath?.leafVersion === LEAF_TAPSCRIPT &&
    (height == null || height >= P521_ACTIVATION_HEIGHT) && usesP521(parsed.scriptPath.script);
}

/** Whether a Taproot or P2MR input spends with HashCover: a P2MR leaf of version 0xc0, or a Taproot leaf with OP_CHECKSHRINCS*. */
export function isHashCoverSpend(parsed: ParsedTaproot): boolean {
  if (!parsed?.scriptPath || parsed.scriptPath.leafVersion !== LEAF_TAPSCRIPT) {
    return false;
  }
  return parsed.p2mr ? true : usesCheckShrincs(parsed.scriptPath.script);
}

export function p2mrKeyLabel(type: P2mrKeyType): string {
  switch (type) {
    case 'shrincs': return 'SHRINCS';
    case 'hybrid': return 'SHRINCS + P-521';
    case 'hybrid_secp256k1': return 'SHRINCS + P-521 + secp256k1';
    case 'p521': return 'P-521';
    case 'p521_tapscript': return 'P-521 (packed, key version 0x04)';
    case 'p521_secp256k1': return 'P-521 + secp256k1';
    case 'shrincs_tapscript': return 'SHRINCS (OP_CHECKSHRINCS)';
    case 'secp256k1': return 'secp256k1';
    default: return 'unknown key type';
  }
}

/**
 * Parse out the parts of a P2MR witness, in the shape of a taproot script path spend so that the
 * views of taproot witnesses can show it. There is no internal key and no parity.
 */
export function parseP2mr(witness: string[]): ParsedTaproot {
  const parsed: ParsedTaproot = {
    keyPath: false,
    p2mr: true,
    stack: [],
  };
  if (!witness || witness.length < 2) {
    return parsed;
  }
  // the annex is only there if at least three elements remain
  const hasAnnex = witness.length >= 3 && witness[witness.length - 1].startsWith('50');
  if (hasAnnex) {
    parsed.annexIndex = witness.length - 1;
    parsed.annex = witness[parsed.annexIndex];
  }
  parsed.controlBlockIndex = witness.length - (hasAnnex ? 2 : 1);
  parsed.scriptIndex = witness.length - (hasAnnex ? 3 : 2);
  parsed.controlBlock = witness[parsed.controlBlockIndex];
  const leafVersionByte = parseInt(parsed.controlBlock.slice(0, 2), 16) || 0;
  parsed.scriptPath = {
    script: witness[parsed.scriptIndex],
    leafVersion: leafVersionByte & 0xfe,
    // the lowest bit of the control byte is always set
    parity: leafVersionByte & 0x01,
    internalKey: '',
    isNUMS: false,
    merkleBranches: [],
    p2mr: true,
  };
  for (let i = 2; (i + 64) <= parsed.controlBlock.length; i += 64) {
    parsed.scriptPath.merkleBranches.push(parsed.controlBlock.slice(i, i + 64));
  }
  parsed.stack = witness.slice(0, parsed.scriptIndex);
  return parsed;
}

export function decodeP2mrKey(hex: string, leafVersion: number): P2mrKey {
  const size = hex.length / 2;
  if (leafVersion === P2MR_LEAF_ECC) {
    if (size === P521_PUBLIC_KEY_SIZE) {
      return { type: 'p521', hex, p521: hex };
    }
    if (size === P521_PUBLIC_KEY_SIZE + SECP256K1_PUBLIC_KEY_SIZE) {
      return {
        type: 'p521_secp256k1',
        hex,
        p521: hex.slice(0, P521_PUBLIC_KEY_SIZE * 2),
        secp256k1: hex.slice(P521_PUBLIC_KEY_SIZE * 2),
      };
    }
  } else if (leafVersion === P2MR_LEAF_PQC) {
    const type = parseInt(hex.slice(0, 2), 16);
    if (type === P2MR_KEY_TYPE_SHRINCS && size === 1 + SHRINCS_PUBLIC_KEY_SIZE) {
      return { type: 'shrincs', hex, shrincs: hex.slice(2) };
    }
    if (type === P2MR_KEY_TYPE_HYBRID && size === 1 + SHRINCS_PUBLIC_KEY_SIZE + P521_PUBLIC_KEY_SIZE) {
      return {
        type: 'hybrid',
        hex,
        shrincs: hex.slice(2, 2 + SHRINCS_PUBLIC_KEY_SIZE * 2),
        p521: hex.slice(2 + SHRINCS_PUBLIC_KEY_SIZE * 2),
      };
    }
    if (type === P2MR_KEY_TYPE_HYBRID_SECP256K1 && size === 1 + SHRINCS_PUBLIC_KEY_SIZE + P521_PUBLIC_KEY_SIZE + SECP256K1_PUBLIC_KEY_SIZE) {
      const p521Start = 2 + SHRINCS_PUBLIC_KEY_SIZE * 2;
      const secp256k1Start = p521Start + P521_PUBLIC_KEY_SIZE * 2;
      return {
        type: 'hybrid_secp256k1',
        hex,
        shrincs: hex.slice(2, p521Start),
        p521: hex.slice(p521Start, secp256k1Start),
        secp256k1: hex.slice(secp256k1Start),
      };
    }
  }
  return { type: 'unknown', hex };
}

interface ScriptOp {
  opcode: number;
  data?: string;
}

function parseScript(hex: string): ScriptOp[] | null {
  if (hex.length % 2 || /[^0-9a-f]/i.test(hex)) {
    return null;
  }
  const ops: ScriptOp[] = [];
  let i = 0;
  const readByte = (): number => {
    const byte = parseInt(hex.slice(i, i + 2), 16);
    i += 2;
    return byte;
  };
  while (i < hex.length) {
    const opcode = readByte();
    if (Number.isNaN(opcode)) {
      return null;
    }
    let size = -1;
    if (opcode >= 0x01 && opcode <= 0x4b) {
      size = opcode;
    } else if (opcode >= 0x4c && opcode <= 0x4e) {
      const width = 1 << (opcode - 0x4c);
      if (i + width * 2 > hex.length) {
        return null;
      }
      size = 0;
      for (let j = 0; j < width; j++) {
        size += readByte() * 256 ** j;
      }
    }
    if (size >= 0) {
      if (Number.isNaN(size) || i + size * 2 > hex.length) {
        return null;
      }
      ops.push({ opcode, data: hex.slice(i, i + size * 2) });
      i += size * 2;
    } else {
      ops.push({ opcode });
    }
  }
  return ops;
}

const OP_CHECKSIG = 0xac;
const OP_CHECKSIGADD = 0xba;
const OP_NUMEQUAL = 0x9c;

/** The number pushed by a small-number opcode or a minimal data push, or null. */
function scriptNumber(op: ScriptOp): number | null {
  if (op.opcode >= 0x51 && op.opcode <= 0x60) {
    return op.opcode - 0x50;
  }
  if (op.data && op.data.length >= 2 && op.data.length <= 4) {
    // little-endian, positive
    let n = 0;
    for (let i = op.data.length - 2; i >= 0; i -= 2) {
      n = (n << 8) | parseInt(op.data.slice(i, i + 2), 16);
    }
    return n;
  }
  return null;
}

/**
 * Decode a leaf script that follows one of the two templates
 *   <KEY> OP_CHECKSIG
 *   <KEY_1> OP_CHECKSIG <KEY_2> OP_CHECKSIGADD ... <KEY_n> OP_CHECKSIGADD <k> OP_NUMEQUAL
 * Returns null for any other script.
 */
export function decodeP2mrLeafScript(scriptHex: string, leafVersion: number): { template: 'pk' | 'multi', threshold: number, keys: P2mrKey[] } | null {
  const ops = parseScript(scriptHex || '');
  if (!ops || ops.length < 2) {
    return null;
  }
  const keys: P2mrKey[] = [];
  let i = 0;
  while (i + 1 < ops.length && ops[i].data !== undefined && ops[i + 1].opcode === (keys.length ? OP_CHECKSIGADD : OP_CHECKSIG) && ops[i + 1].data === undefined) {
    keys.push(decodeP2mrKey(ops[i].data, leafVersion));
    i += 2;
  }
  if (!keys.length) {
    return null;
  }
  if (i === ops.length) {
    return keys.length === 1 ? { template: 'pk', threshold: 1, keys } : null;
  }
  if (i + 2 === ops.length && ops[i + 1].opcode === OP_NUMEQUAL) {
    const threshold = scriptNumber(ops[i]);
    if (threshold !== null && threshold >= 1 && threshold <= keys.length) {
      return { template: 'multi', threshold, keys };
    }
  }
  return null;
}

const OP_CHECKSIGVERIFY = 0xad;

/** The key of a tapscript signature check: x-only secp256k1 or packed P-521 for OP_CHECKSIG*, SHRINCS for OP_CHECKSHRINCS*. */
function decodeTapscriptKey(hex: string, shrincs: boolean): P2mrKey {
  const size = hex.length / 2;
  if (shrincs && size === SHRINCS_PUBLIC_KEY_SIZE) {
    return { type: 'shrincs_tapscript', hex, shrincs: hex };
  }
  if (!shrincs && size === P521_PUBLIC_KEY_SIZE && !(parseInt(hex.slice(0, 2), 16) & 0x7e)) {
    return { type: 'p521_tapscript', hex, p521: hex };
  }
  if (!shrincs && size === SECP256K1_PUBLIC_KEY_SIZE) {
    return { type: 'secp256k1', hex, secp256k1: hex };
  }
  return { type: 'unknown', hex };
}

/**
 * Decode a HashCover tapscript leaf (BIP 342 with OP_CHECKSHRINCS*) that follows one of the templates
 *   <KEY> CHECK                                                    (pk)
 *   <KEY_1> CHECKVERIFY ... <KEY_n-1> CHECKVERIFY <KEY_n> CHECK    (all: every key signs)
 *   <KEY_1> CHECK <KEY_2> CHECKADD ... <KEY_n> CHECKADD <k> OP_NUMEQUAL   (multi)
 * where CHECK is OP_CHECKSIG or OP_CHECKSHRINCS (and likewise VERIFY and ADD), per key.
 * Returns null for any other script.
 */
export function decodeHashCoverLeafScript(scriptHex: string): { template: 'pk' | 'multi' | 'all', threshold: number, keys: P2mrKey[] } | null {
  const ops = parseScript(scriptHex || '');
  if (!ops || ops.length < 2) {
    return null;
  }
  const isOp = (op: ScriptOp, ...codes: number[]): boolean => op.data === undefined && codes.includes(op.opcode);
  const keys: P2mrKey[] = [];
  let i = 0;
  // all: CHECK*VERIFY chain then a final CHECK
  while (i + 1 < ops.length && ops[i].data !== undefined && isOp(ops[i + 1], OP_CHECKSIGVERIFY, OP_CHECKSHRINCSVERIFY)) {
    keys.push(decodeTapscriptKey(ops[i].data, ops[i + 1].opcode === OP_CHECKSHRINCSVERIFY));
    i += 2;
  }
  if (keys.length) {
    if (i + 2 === ops.length && ops[i].data !== undefined && isOp(ops[i + 1], OP_CHECKSIG, OP_CHECKSHRINCS)) {
      keys.push(decodeTapscriptKey(ops[i].data, ops[i + 1].opcode === OP_CHECKSHRINCS));
      return { template: 'all', threshold: keys.length, keys };
    }
    return null;
  }
  // pk and multi
  while (i + 1 < ops.length && ops[i].data !== undefined &&
         isOp(ops[i + 1], ...(keys.length ? [OP_CHECKSIGADD, OP_CHECKSHRINCSADD] : [OP_CHECKSIG, OP_CHECKSHRINCS]))) {
    keys.push(decodeTapscriptKey(ops[i].data, ops[i + 1].opcode === OP_CHECKSHRINCS || ops[i + 1].opcode === OP_CHECKSHRINCSADD));
    i += 2;
  }
  if (!keys.length) {
    return null;
  }
  if (i === ops.length) {
    return keys.length === 1 ? { template: 'pk', threshold: 1, keys } : null;
  }
  if (i + 2 === ops.length && isOp(ops[i + 1], OP_NUMEQUAL)) {
    const threshold = scriptNumber(ops[i]);
    if (threshold !== null && threshold >= 1 && threshold <= keys.length) {
      return { template: 'multi', threshold, keys };
    }
  }
  return null;
}

/** The size in bytes of a SHRINCS signature whose first byte is `indicator`. */
function shrincsSignatureSize(indicator: number): number {
  if (indicator === SHRINCS_STATELESS_INDICATOR) {
    return SHRINCS_STATELESS_SIGNATURE_SIZE;
  }
  const depth = SHRINCS_STATELESS_INDICATOR - indicator;
  const indexSize = Math.ceil(Math.min(depth, 64) / 8);
  return 1 + SHRINCS_N + indexSize + SHRINCS_WOTS_C_SIGNATURE_SIZE + depth * SHRINCS_N;
}

/** Read the header of a SHRINCS signature: which signing path made it, and with which one-time key. */
export function decodeShrincsSignature(hex: string): ShrincsSignatureInfo {
  const size = hex.length / 2;
  const indicator = parseInt(hex.slice(0, 2), 16);
  if (Number.isNaN(indicator) || size !== shrincsSignatureSize(indicator)) {
    return { kind: 'malformed', size };
  }
  if (indicator === SHRINCS_STATELESS_INDICATOR) {
    return { kind: 'stateless', size };
  }
  const depth = SHRINCS_STATELESS_INDICATOR - indicator;
  const indexSize = Math.ceil(Math.min(depth, 64) / 8);
  const indexHex = hex.slice((1 + SHRINCS_N) * 2, (1 + SHRINCS_N + indexSize) * 2);
  return {
    kind: 'stateful',
    size,
    leafHeight: indicator,
    leafIndex: BigInt('0x' + (indexHex || '0')).toString(),
  };
}

const VALID_SIGHASH_BYTES = [0x01, 0x02, 0x03, 0x81, 0x82, 0x83];

/** Decode a witness item as a signature for `key`. An empty item is "no signature". */
export function decodeP2mrSignature(hex: string, key: Pick<P2mrKey, 'type'>): P2mrSignature | null {
  if (!hex) {
    return null;
  }
  const size = hex.length / 2;
  const lastByte = parseInt(hex.slice(-2), 16);
  switch (key.type) {
    case 'p521_tapscript':
    case 'p521': {
      if (size === P521_SIGNATURE_SIZE) {
        return { hex, size, sighash: 0, p521: hex, wellFormed: true };
      }
      if (size === P521_SIGNATURE_SIZE + 1) {
        return { hex, size, sighash: lastByte, p521: hex.slice(0, -2), wellFormed: VALID_SIGHASH_BYTES.includes(lastByte) };
      }
      return { hex, size, sighash: null, wellFormed: false };
    }
    case 'shrincs': {
      const shrincs = decodeShrincsSignature(hex.slice(0, -2));
      return { hex, size, sighash: lastByte, shrincs, wellFormed: shrincs.kind !== 'malformed' && VALID_SIGHASH_BYTES.includes(lastByte) };
    }
    case 'hybrid': {
      if (size <= P521_SIGNATURE_SIZE + 1) {
        return { hex, size, sighash: null, wellFormed: false };
      }
      const shrincs = decodeShrincsSignature(hex.slice(P521_SIGNATURE_SIZE * 2, -2));
      return {
        hex,
        size,
        sighash: lastByte,
        p521: hex.slice(0, P521_SIGNATURE_SIZE * 2),
        shrincs,
        wellFormed: shrincs.kind !== 'malformed' && VALID_SIGHASH_BYTES.includes(lastByte),
      };
    }
    case 'p521_secp256k1': {
      const partsSize = SECP256K1_SIGNATURE_SIZE + P521_SIGNATURE_SIZE;
      if (size !== partsSize && size !== partsSize + 1) {
        return { hex, size, sighash: null, wellFormed: false };
      }
      const explicitSighash = size === partsSize + 1;
      return {
        hex,
        size,
        sighash: explicitSighash ? lastByte : 0,
        secp256k1: hex.slice(0, SECP256K1_SIGNATURE_SIZE * 2),
        p521: hex.slice(SECP256K1_SIGNATURE_SIZE * 2, partsSize * 2),
        wellFormed: !explicitSighash || VALID_SIGHASH_BYTES.includes(lastByte),
      };
    }
    case 'hybrid_secp256k1': {
      const partsSize = SECP256K1_SIGNATURE_SIZE + P521_SIGNATURE_SIZE;
      if (size <= partsSize + 1) {
        return { hex, size, sighash: null, wellFormed: false };
      }
      const shrincs = decodeShrincsSignature(hex.slice(partsSize * 2, -2));
      return {
        hex,
        size,
        sighash: lastByte,
        secp256k1: hex.slice(0, SECP256K1_SIGNATURE_SIZE * 2),
        p521: hex.slice(SECP256K1_SIGNATURE_SIZE * 2, partsSize * 2),
        shrincs,
        wellFormed: shrincs.kind !== 'malformed' && VALID_SIGHASH_BYTES.includes(lastByte),
      };
    }
    case 'secp256k1': {
      // BIP 340: 64 bytes (SIGHASH_DEFAULT) or 65 with a sighash byte
      if (size === SECP256K1_SIGNATURE_SIZE) {
        return { hex, size, sighash: 0, secp256k1: hex, wellFormed: true };
      }
      if (size === SECP256K1_SIGNATURE_SIZE + 1) {
        return { hex, size, sighash: lastByte, secp256k1: hex.slice(0, -2), wellFormed: VALID_SIGHASH_BYTES.includes(lastByte) };
      }
      return { hex, size, sighash: null, wellFormed: false };
    }
    case 'shrincs_tapscript': {
      // HashCover: the indicator byte fixes the size; one more byte is the sighash (not 0x00)
      const indicator = parseInt(hex.slice(0, 2), 16);
      const expected = Number.isNaN(indicator) ? -1 : shrincsSignatureSize(indicator);
      if (size === expected) {
        return { hex, size, sighash: 0, shrincs: decodeShrincsSignature(hex), wellFormed: true };
      }
      if (size === expected + 1) {
        return { hex, size, sighash: lastByte, shrincs: decodeShrincsSignature(hex.slice(0, -2)), wellFormed: VALID_SIGHASH_BYTES.includes(lastByte) };
      }
      return { hex, size, sighash: null, shrincs: { kind: 'malformed', size }, wellFormed: false };
    }
    default:
      return { hex, size, sighash: null, wellFormed: false };
  }
}

/** For non-template scripts, infer probable signatures without assigning them to keys. */
export function probableTapscriptSignatures(parsed: ParsedTaproot, height?: number): (P2mrSignature | null)[] {
  const p521 = isP521Spend(parsed, height);
  const shrincs = (height == null || height >= HASHCOVER_ACTIVATION_HEIGHT) && usesCheckShrincs(parsed.scriptPath.script);
  return parsed.stack.map(hex => {
    const size = hex.length / 2;
    if (size === SECP256K1_SIGNATURE_SIZE || size === SECP256K1_SIGNATURE_SIZE + 1) {
      return decodeP2mrSignature(hex, { type: 'secp256k1' });
    }
    if (p521 && (size === P521_SIGNATURE_SIZE || size === P521_SIGNATURE_SIZE + 1)) {
      return decodeP2mrSignature(hex, { type: 'p521_tapscript' });
    }
    return shrincs ? decodeP2mrSignature(hex, { type: 'shrincs_tapscript' }) : null;
  });
}

/** Decode a P2MR spend from its parsed witness: the leaf, its keys and the signature of each key. */
export function decodeP2mrSpend(parsed: ParsedTaproot, height?: number): P2mrSpend | null {
  if (!parsed?.scriptPath) {
    return null;
  }
  const hashCoverSpend = isHashCoverSpend(parsed);
  if (!parsed.p2mr && !hashCoverSpend && !isP521Spend(parsed, height)) {
    return null;
  }
  const leafVersion = parsed.scriptPath.leafVersion;
  const hashCover = leafVersion === LEAF_TAPSCRIPT;
  const hashCoverActive = height === undefined || height === null || height >= HASHCOVER_ACTIVATION_HEIGHT;
  const spend: P2mrSpend = {
    outputType: parsed.p2mr ? 'p2mr' : 'p2tr',
    leafVersion,
    leafType: p2mrLeafType(leafVersion),
    depth: parsed.scriptPath.merkleBranches.length,
    // with HashCover, a P2MR tree of a single leaf of version 0xc0 runs its script
    singleLeaf: !!parsed.p2mr && parsed.scriptPath.merkleBranches.length === 0 && !(hashCover && hashCoverActive),
    template: null,
    keys: [],
  };
  if (hashCover && !hashCoverSpend) {
    spend.leafType = 'tapscript';
  } else if (hashCover && !hashCoverActive && parsed.p2mr) {
    spend.leafType = 'unknown';
    return spend;
  }
  const leaf = hashCover ? decodeHashCoverLeafScript(parsed.scriptPath.script) : decodeP2mrLeafScript(parsed.scriptPath.script, leafVersion);
  if (leaf) {
    spend.template = leaf.template;
    spend.threshold = leaf.threshold;
    const stack = parsed.stack || [];
    // the signature for the first key is consumed first, so it is the last stack item
    spend.keys = leaf.keys.map((key, i) => {
      if (key.type === 'p521_tapscript' && height != null && height < P521_ACTIVATION_HEIGHT) {
        return { key: { type: 'unknown', hex: key.hex } };
      }
      return {
        key,
        signature: stack.length === leaf.keys.length ? decodeP2mrSignature(stack[stack.length - 1 - i], key) : undefined,
      };
    });
  }
  return spend;
}

/** A short name for a leaf script, for script tree views: e.g. "SHRINCS", "P-521", "2 of 3 SHRINCS". */
export function p2mrLeafScriptLabel(scriptHex: string, leafVersion: number): string | null {
  if (leafVersion === LEAF_TAPSCRIPT) {
    const leaf = decodeHashCoverLeafScript(scriptHex);
    if (!leaf) {
      return usesCheckShrincs(scriptHex) ? 'HashCover script' : null;
    }
    const names = leaf.keys.map(k => k.type === 'shrincs_tapscript' ? 'SHRINCS' : k.type === 'p521_tapscript' ? 'P-521' : p2mrKeyLabel(k.type));
    const label = leaf.template === 'multi' ? `${leaf.threshold} of ${leaf.keys.length} ${Array.from(new Set(names)).join(' / ')}` : names.join(' + ');
    return leaf.keys.some(k => k.type === 'shrincs_tapscript') ? `HashCover ${label}` : label;
  }
  const leaf = decodeP2mrLeafScript(scriptHex, leafVersion);
  if (!leaf) {
    return null;
  }
  const types = Array.from(new Set(leaf.keys.map(k => k.type)));
  const name = types.length === 1 ? p2mrKeyLabel(types[0]) : `${p2mrLeafLabel(leafVersion)} keys`;
  return leaf.template === 'pk' ? name : `${leaf.threshold} of ${leaf.keys.length} ${name}`;
}

/** The signature scheme(s) of a signature, weakest first, in a few words: e.g. "P-521 + SHRINCS stateful". */
export function p2mrSignatureScheme(signature: P2mrSignature | null | undefined): string {
  if (!signature) {
    return 'none';
  }
  const parts: string[] = [];
  if (signature.secp256k1) {
    parts.push('secp256k1');
  }
  if (signature.p521) {
    parts.push('P-521');
  }
  if (signature.shrincs) {
    parts.push(signature.shrincs.kind === 'malformed' ? 'malformed SHRINCS' : `SHRINCS ${signature.shrincs.kind}`);
  }
  return parts.length ? parts.join(' + ') : 'not a signature for this key';
}

const SIGHASH_NAMES: { [byte: number]: string } = {
  0x00: 'DEFAULT',
  0x01: 'ALL',
  0x02: 'NONE',
  0x03: 'SINGLE',
  0x81: 'ALL | ANYONECANPAY',
  0x82: 'NONE | ANYONECANPAY',
  0x83: 'SINGLE | ANYONECANPAY',
};

/** The name of a sighash type byte. */
export function p2mrSighashName(sighash: number | null): string {
  if (sighash === null || sighash === undefined) {
    return '';
  }
  return SIGHASH_NAMES[sighash] || `invalid (0x${sighash.toString(16).padStart(2, '0')})`;
}

/** A one-line description of a signature, for tooltips and detail rows. */
export function describeP2mrSignature(signature: P2mrSignature | null | undefined): string {
  if (signature === undefined) {
    return '';
  }
  if (signature === null) {
    return 'no signature';
  }
  const parts: string[] = [];
  if (signature.secp256k1) {
    parts.push(`secp256k1 BIP 340 Schnorr (${SECP256K1_SIGNATURE_SIZE} bytes)`);
  }
  if (signature.p521) {
    parts.push(`P-521 Schnorr (${P521_SIGNATURE_SIZE} bytes)`);
  }
  if (signature.shrincs) {
    const s = signature.shrincs;
    if (s.kind === 'stateful') {
      parts.push(`SHRINCS stateful, one-time key at height ${s.leafHeight}, index ${s.leafIndex} (${s.size} bytes)`);
    } else if (s.kind === 'stateless') {
      parts.push(`SHRINCS stateless (${s.size} bytes)`);
    } else {
      parts.push(`malformed SHRINCS signature (${s.size} bytes)`);
    }
  }
  if (!parts.length) {
    return `not a signature for this key (${signature.size} bytes)`;
  }
  return parts.join(' + ');
}
