/**
 * Hashstone (https://hashstone.org): Pay-to-Merkle-Root outputs and tapscript leaf version 0xc2, as the
 * reference node implements them (bitcoin-hashstone/bitcoin#7, BIP draft bitcoin-hashstone/bips#4).
 *
 * - P2MR (BIP 360): OP_2 <32-byte Merkle root>. There is no internal key and no key path. The witness is
 *   <stack items...> <script> <control block> [annex], where the control block is one byte
 *   (leaf version | 1) followed by the Merkle branch. Leaves run as tapscript at every depth, a tree of
 *   a single leaf included.
 * - Leaf version 0xc0 is BIP 342 tapscript, unchanged, in Taproot and in P2MR.
 * - Leaf version 0xc2, in Taproot and in P2MR, is BIP 342 tapscript where OP_CHECKSIG,
 *   OP_CHECKSIGVERIFY and OP_CHECKSIGADD select the scheme by the size of the key: 32 bytes BIP 340
 *   secp256k1, 48 bytes SHRINCS (BIP 363), 66 bytes P-521 Schnorr. Other sizes are upgradable key types.
 *   Stack elements and pushes may be up to 6000 bytes. Each check is charged to the validation weight
 *   by key type: 50 for secp256k1, 160 for a stateful SHRINCS signature, 750 for a stateless one and
 *   201 for P-521.
 * - SHRINCS and P-521 signatures are of a fixed size (a SHRINCS signature's first byte fixes its size),
 *   and one more byte is the hash type, as for BIP 340.
 * - Policy: stack items of up to 80 bytes in 0xc0 leaves and 5778 bytes in 0xc2 leaves; any other leaf
 *   version, an annex, an empty control block or an OP_SUCCESSx opcode is non-standard.
 *
 * And Waystone (BitcoinWaystone/bips, pull requests 1 to 3), which SHRINCSnet runs in witness version 3
 * (shrincsnet/bitcoin-dev, branch waystone-hashstone):
 *
 * - OP_3 <32-byte Merkle root>. The witness is as in P2MR, but the whole first byte of the control block
 *   is the leaf version.
 * - Leaf version 0xc2 is Wayscript, the only one defined. A key is a key type byte and then the keys of
 *   its schemes, one per bit: 0x01 BIP 340 secp256k1, 0x02 P-521 Schnorr (BIP-Schnorr-secp521r1, not
 *   Hashstone's), 0x40 SHRINCS. A signature is theirs in that order, then a mandatory hash type byte.
 * - A signature costs 50 (secp256k1), 131 (P-521) and its size (SHRINCS) of a budget of the witness size.
 * - Policy: stack items of up to 5973 bytes, and no annex, other leaf version or OP_SUCCESSx.
 */
import type { ParsedTaproot } from '@app/shared/transaction.utils';

/** BIP 342 tapscript */
export const LEAF_TAPSCRIPT = 0xc0;
/** Hashstone tapscript (bip-tapscript-c2) */
export const LEAF_TAPSCRIPT_C2 = 0xc2;
export const SECP256K1_PUBLIC_KEY_SIZE = 32;
export const SHRINCS_PUBLIC_KEY_SIZE = 48;
export const P521_PUBLIC_KEY_SIZE = 66;
export const SECP256K1_SIGNATURE_SIZE = 64;
export const P521_SIGNATURE_SIZE = 132;
export const SHRINCS_STATELESS_SIGNATURE_SIZE = 5777;
export const MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE = 80;
export const MAX_STANDARD_TAPSCRIPT_C2_STACK_ITEM_SIZE = 5778;
/** validation weight charged per signature check, and the budget's offset */
export const VALIDATION_WEIGHT_PER_SIGOP_PASSED = 50;
export const VALIDATION_WEIGHT_SHRINCS_STATEFUL = 160;
export const VALIDATION_WEIGHT_SHRINCS_STATELESS = 750;
export const VALIDATION_WEIGHT_P521 = 201;
export const VALIDATION_WEIGHT_OFFSET = 50;

const SHRINCS_N = 16;
/** WOTS+C: a 2-byte counter and 32 chains of 16 bytes */
const SHRINCS_WOTS_C_SIGNATURE_SIZE = 2 + 32 * SHRINCS_N;
const SHRINCS_STATELESS_INDICATOR = 255;
/** the leaf index of a stateful signature has at most 32 bits */
const SHRINCS_INDEX_BITS = 32;

const OP_CHECKSIG = 0xac;
const OP_CHECKSIGVERIFY = 0xad;
const OP_CHECKSIGADD = 0xba;
const OP_NUMEQUAL = 0x9c;

/** Wayscript, in Waystone outputs */
export const LEAF_WAYSCRIPT = 0xc2;
export const MAX_STANDARD_WAYSCRIPT_STACK_ITEM_SIZE = 5973;
export const WAYSCRIPT_P521_SIGNATURE_SIZE = 131;
const WAYSCRIPT_KEY_SECP256K1 = 0x01;
const WAYSCRIPT_KEY_P521 = 0x02;
const WAYSCRIPT_KEY_SHRINCS = 0x40;

export type P2mrLeafType = 'tapscript' | 'hashstone' | 'wayscript' | 'unknown';
/** The scheme a key selects: in leaf version 0xc0 only secp256k1 is defined. Wayscript keys of several schemes are 'hybrid'. */
export type P2mrKeyType = 'secp256k1' | 'shrincs' | 'p521' | 'hybrid' | 'unknown';

export interface P2mrKey {
  type: P2mrKeyType;
  /** the key as pushed in the script */
  hex: string;
  /** Wayscript: the key type byte, and a name for it */
  keyType?: number;
  label?: string;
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
  /** the P-521 Schnorr signature, if any: 132 bytes in Hashstone, 131 in Wayscript */
  p521?: string;
  /** the SHRINCS signature, if any */
  shrincs?: ShrincsSignatureInfo;
  /** whether the encoding is what the consensus rules expect for the key */
  wellFormed: boolean;
  /** Wayscript: what it takes from the signature budget */
  weight?: number;
}

export interface P2mrLeafKey {
  key: P2mrKey;
  /** null if the key did not sign (empty witness item), undefined if the witness is not available */
  signature?: P2mrSignature | null;
}

export interface TapscriptKeyChecks {
  secp256k1: number;
  shrincs: number;
  p521: number;
  /** keys of other sizes: upgradable key types, non-standard when checked with a signature */
  other: number;
}

export interface P2mrSpend {
  outputType: 'p2mr' | 'p2tr' | 'waystone';
  leafVersion: number;
  leafType: P2mrLeafType;
  /** depth of the leaf in the script tree */
  depth: number;
  /** 'pk' for <KEY> OP_CHECKSIG, 'multi' for a CHECKSIGADD threshold, 'all' for a chain of
   *  OP_CHECKSIGVERIFY checks ending in OP_CHECKSIG (every key signs), null for any other script */
  template: 'pk' | 'multi' | 'all' | null;
  threshold?: number;
  keys: P2mrLeafKey[];
  /** the keys checked by OP_CHECKSIG* anywhere in the script, by scheme */
  checks: TapscriptKeyChecks;
  /** the validation weight budget of the input (witness size + 50, or the witness size in Waystone), and what its signatures use, if known */
  validationWeight?: { budget: number, used?: number };
}

export function isP2mrScriptPubKey(scriptPubKey: string): boolean {
  return /^5220[0-9a-f]{64}$/.test(scriptPubKey || '');
}

export function p2mrLeafType(leafVersion: number): P2mrLeafType {
  switch (leafVersion) {
    case LEAF_TAPSCRIPT: return 'tapscript';
    case LEAF_TAPSCRIPT_C2: return 'hashstone';
    default: return 'unknown';
  }
}

export function p2mrLeafLabel(leafVersion: number, waystone = false): string {
  if (waystone) {
    return leafVersion === LEAF_WAYSCRIPT ? 'Wayscript' : 'undefined leaf version';
  }
  switch (leafVersion) {
    case LEAF_TAPSCRIPT: return 'tapscript';
    case LEAF_TAPSCRIPT_C2: return 'Hashstone tapscript';
    default: return 'undefined leaf version';
  }
}

export function p2mrKeyLabel(type: P2mrKeyType): string {
  switch (type) {
    case 'secp256k1': return 'secp256k1 (BIP 340)';
    case 'shrincs': return 'SHRINCS';
    case 'p521': return 'P-521 Schnorr';
    case 'hybrid': return 'hybrid';
    default: return 'unknown key type';
  }
}

/** The scheme of a key checked by OP_CHECKSIG*, by its size and the leaf version. */
export function tapscriptKeyType(hex: string, leafVersion: number): P2mrKeyType {
  const size = (hex || '').length / 2;
  if (size === SECP256K1_PUBLIC_KEY_SIZE) {
    return 'secp256k1';
  }
  if (leafVersion === LEAF_TAPSCRIPT_C2 && size === SHRINCS_PUBLIC_KEY_SIZE) {
    return 'shrincs';
  }
  if (leafVersion === LEAF_TAPSCRIPT_C2 && size === P521_PUBLIC_KEY_SIZE) {
    return 'p521';
  }
  return 'unknown';
}

/** Read a Wayscript key: a key type byte and the keys of its schemes. */
export function decodeWayscriptKey(hex: string): P2mrKey {
  const keyType = parseInt((hex || '').slice(0, 2), 16);
  const byte = `key type 0x${(keyType || 0).toString(16).padStart(2, '0')}`;
  const names: string[] = [];
  let size = 1;
  if (keyType & WAYSCRIPT_KEY_SECP256K1) {
    names.push('secp256k1');
    size += SECP256K1_PUBLIC_KEY_SIZE;
  }
  if (keyType & WAYSCRIPT_KEY_P521) {
    names.push('P-521');
    size += P521_PUBLIC_KEY_SIZE;
  }
  if (keyType & WAYSCRIPT_KEY_SHRINCS) {
    names.push('SHRINCS');
    size += SHRINCS_PUBLIC_KEY_SIZE;
  }
  if (Number.isNaN(keyType)) {
    return { type: 'unknown', hex, label: 'empty key' };
  }
  if (!names.length || keyType & ~(WAYSCRIPT_KEY_SECP256K1 | WAYSCRIPT_KEY_P521 | WAYSCRIPT_KEY_SHRINCS)) {
    return { type: 'unknown', hex, keyType, label: `unknown ${byte}` };
  }
  if (hex.length / 2 !== size) {
    return { type: 'unknown', hex, keyType, label: `invalid size for ${byte}` };
  }
  const type = names.length > 1 ? 'hybrid' : names[0] === 'P-521' ? 'p521' : names[0] === 'SHRINCS' ? 'shrincs' : 'secp256k1';
  return { type, hex, keyType, label: `${names.length > 1 ? 'hybrid ' : ''}${names.join(' + ')}, ${byte}` };
}

/** Decode a witness item as a signature for a Wayscript key. An empty item is "no signature". */
export function decodeWayscriptSignature(hex: string, key: P2mrKey): P2mrSignature | null {
  if (!hex) {
    return null;
  }
  const size = hex.length / 2;
  const signature: P2mrSignature = { hex, size, sighash: null, wellFormed: false, weight: 0 };
  if (key.type === 'unknown') {
    return signature;
  }
  let offset = 0;
  const take = (bytes: number): string => {
    const part = hex.slice(offset * 2, (offset + bytes) * 2);
    offset += bytes;
    return part;
  };
  if (key.keyType & WAYSCRIPT_KEY_SECP256K1) {
    signature.secp256k1 = take(SECP256K1_SIGNATURE_SIZE);
    signature.weight += VALIDATION_WEIGHT_PER_SIGOP_PASSED;
  }
  if (key.keyType & WAYSCRIPT_KEY_P521) {
    signature.p521 = take(WAYSCRIPT_P521_SIGNATURE_SIZE);
    signature.weight += WAYSCRIPT_P521_SIGNATURE_SIZE;
  }
  if (key.keyType & WAYSCRIPT_KEY_SHRINCS) {
    signature.weight += size - 1 - offset;
    signature.shrincs = decodeShrincsSignature(take(Math.max(0, size - 1 - offset)));
  }
  if (offset !== size - 1 || signature.shrincs?.kind === 'malformed') {
    // not a signature for this key
    return { hex, size, sighash: null, wellFormed: false, weight: signature.weight, ...(signature.shrincs ? { shrincs: signature.shrincs } : {}) };
  }
  signature.sighash = parseInt(hex.slice(-2), 16);
  signature.wellFormed = VALID_SIGHASH_BYTES.includes(signature.sighash);
  return signature;
}

/** The policy limit on the size of stack items of a script path spend, or null for a non-standard leaf version. */
export function tapscriptStackLimit(leafVersion: number, waystone = false): number | null {
  if (waystone) {
    return leafVersion === LEAF_WAYSCRIPT ? MAX_STANDARD_WAYSCRIPT_STACK_ITEM_SIZE : null;
  }
  switch (leafVersion) {
    case LEAF_TAPSCRIPT: return MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE;
    case LEAF_TAPSCRIPT_C2: return MAX_STANDARD_TAPSCRIPT_C2_STACK_ITEM_SIZE;
    default: return null;
  }
}

/** OP_SUCCESSx in tapscript (BIP 342), in leaf versions 0xc0 and 0xc2 alike */
function isOpSuccess(op: number): boolean {
  return op === 80 || op === 98 || (op >= 126 && op <= 129) || (op >= 131 && op <= 134) || (op >= 137 && op <= 138)
    || (op >= 141 && op <= 142) || (op >= 149 && op <= 153) || (op >= 187 && op <= 254);
}

/** Whether a tapscript contains an OP_SUCCESSx opcode before any undecodable push (non-standard: DISCOURAGE_OP_SUCCESS). */
export function hasOpSuccess(scriptHex: string): boolean {
  const hex = scriptHex || '';
  const byteAt = (j: number): number => parseInt(hex.slice(j * 2, j * 2 + 2), 16);
  const length = hex.length / 2;
  let i = 0;
  while (i < length) {
    const op = byteAt(i++);
    if (isOpSuccess(op)) {
      return true;
    }
    let size = 0;
    if (op >= 0x01 && op <= 0x4b) {
      size = op;
    } else if (op >= 0x4c && op <= 0x4e) {
      const width = 1 << (op - 0x4c);
      if (i + width > length) {
        return false;
      }
      for (let j = 0; j < width; j++) {
        size += byteAt(i + j) * 256 ** j;
      }
      i += width;
    }
    i += size;
  }
  return false;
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

/** The keys pushed right before OP_CHECKSIG, OP_CHECKSIGVERIFY or OP_CHECKSIGADD, counted by scheme. */
export function tapscriptKeyChecks(scriptHex: string, leafVersion: number, waystone = false): TapscriptKeyChecks {
  const checks: TapscriptKeyChecks = { secp256k1: 0, shrincs: 0, p521: 0, other: 0 };
  const ops = parseScript(scriptHex || '') || [];
  ops.forEach((op, i) => {
    const key = ops[i - 1]?.data;
    if (op.data !== undefined || ![OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD].includes(op.opcode) || key === undefined) {
      return;
    }
    if (waystone) {
      const { type, keyType } = decodeWayscriptKey(key);
      if (type === 'unknown') {
        checks.other++;
      } else {
        checks.secp256k1 += keyType & WAYSCRIPT_KEY_SECP256K1 ? 1 : 0;
        checks.p521 += keyType & WAYSCRIPT_KEY_P521 ? 1 : 0;
        checks.shrincs += keyType & WAYSCRIPT_KEY_SHRINCS ? 1 : 0;
      }
      return;
    }
    const type = tapscriptKeyType(key, leafVersion);
    checks[type === 'unknown' ? 'other' : type]++;
  });
  return checks;
}

/** Features of a script path spend: a Hashstone leaf, and whether it or a Wayscript leaf checks SHRINCS or P-521 keys. */
export function scriptPathFeatures(parsed: ParsedTaproot): { hashstone: boolean, shrincs: boolean, p521: boolean } {
  const path = parsed?.scriptPath;
  if (path?.leafVersion !== LEAF_TAPSCRIPT_C2) {
    return { hashstone: false, shrincs: false, p521: false };
  }
  const checks = tapscriptKeyChecks(path.script, path.leafVersion, parsed.waystone);
  return { hashstone: !parsed.waystone, shrincs: checks.shrincs > 0, p521: checks.p521 > 0 };
}

/**
 * Parse out the parts of a P2MR witness, in the shape of a taproot script path spend so that the
 * views of taproot witnesses can show it. There is no internal key and no parity. With `waystone` it
 * is a Waystone witness, where the whole first byte of the control block is the leaf version.
 */
export function parseP2mr(witness: string[], waystone = false): ParsedTaproot {
  const parsed: ParsedTaproot = {
    keyPath: false,
    p2mr: true,
    waystone,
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
    leafVersion: waystone ? leafVersionByte : leafVersionByte & 0xfe,
    // the lowest bit of a P2MR control byte is always set
    parity: waystone ? 0 : leafVersionByte & 0x01,
    internalKey: '',
    isNUMS: false,
    merkleBranches: [],
    p2mr: true,
    waystone,
  };
  for (let i = 2; (i + 64) <= parsed.controlBlock.length; i += 64) {
    parsed.scriptPath.merkleBranches.push(parsed.controlBlock.slice(i, i + 64));
  }
  parsed.stack = witness.slice(0, parsed.scriptIndex);
  return parsed;
}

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
 * Decode a tapscript leaf that follows one of the templates
 *   <KEY> OP_CHECKSIG                                                         (pk)
 *   <KEY_1> OP_CHECKSIGVERIFY ... <KEY_n-1> OP_CHECKSIGVERIFY <KEY_n> OP_CHECKSIG   (all: every key signs)
 *   <KEY_1> OP_CHECKSIG <KEY_2> OP_CHECKSIGADD ... <KEY_n> OP_CHECKSIGADD <k> OP_NUMEQUAL   (multi)
 * where in leaf version 0xc2 each key is secp256k1, SHRINCS or P-521 by its size, or in Wayscript by
 * its key type byte.
 * Returns null for any other script.
 */
export function decodeTapscriptLeaf(scriptHex: string, leafVersion: number, waystone = false): { template: 'pk' | 'multi' | 'all', threshold: number, keys: P2mrKey[] } | null {
  const ops = parseScript(scriptHex || '');
  if (!ops || ops.length < 2) {
    return null;
  }
  const isOp = (op: ScriptOp, code: number): boolean => op.data === undefined && op.opcode === code;
  const key = (hex: string): P2mrKey => waystone ? decodeWayscriptKey(hex) : { type: tapscriptKeyType(hex, leafVersion), hex };
  const keys: P2mrKey[] = [];
  let i = 0;
  // all: a CHECKSIGVERIFY chain, then a final CHECKSIG
  while (i + 1 < ops.length && ops[i].data !== undefined && isOp(ops[i + 1], OP_CHECKSIGVERIFY)) {
    keys.push(key(ops[i].data));
    i += 2;
  }
  if (keys.length) {
    if (i + 2 === ops.length && ops[i].data !== undefined && isOp(ops[i + 1], OP_CHECKSIG)) {
      keys.push(key(ops[i].data));
      return { template: 'all', threshold: keys.length, keys };
    }
    return null;
  }
  // pk and multi
  while (i + 1 < ops.length && ops[i].data !== undefined && isOp(ops[i + 1], keys.length ? OP_CHECKSIGADD : OP_CHECKSIG)) {
    keys.push(key(ops[i].data));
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

/** The size in bytes of a SHRINCS signature whose first byte is `indicator` (shrincs::SignatureSize). */
export function shrincsSignatureSize(indicator: number): number {
  if (indicator === SHRINCS_STATELESS_INDICATOR) {
    return SHRINCS_STATELESS_SIGNATURE_SIZE;
  }
  const depth = SHRINCS_STATELESS_INDICATOR - indicator;
  const indexSize = Math.ceil(Math.min(depth, SHRINCS_INDEX_BITS) / 8);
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
  const indexSize = Math.ceil(Math.min(depth, SHRINCS_INDEX_BITS) / 8);
  // big-endian
  const indexHex = hex.slice((1 + SHRINCS_N) * 2, (1 + SHRINCS_N + indexSize) * 2);
  return {
    kind: 'stateful',
    size,
    leafHeight: indicator,
    leafIndex: BigInt('0x' + (indexHex || '0')).toString(),
  };
}

/** A hash type byte after a signature: SIGHASH_DEFAULT (0x00) must be implicit. */
const VALID_SIGHASH_BYTES = [0x01, 0x02, 0x03, 0x81, 0x82, 0x83];

/** Decode a witness item as a signature for a key of the given scheme. An empty item is "no signature". */
export function decodeP2mrSignature(hex: string, keyType: P2mrKeyType): P2mrSignature | null {
  if (!hex) {
    return null;
  }
  const size = hex.length / 2;
  const lastByte = parseInt(hex.slice(-2), 16);
  const fixed = (sigSize: number, field: 'secp256k1' | 'p521'): P2mrSignature => {
    let signature: P2mrSignature;
    if (size === sigSize) {
      signature = { hex, size, sighash: 0, wellFormed: true };
    } else if (size === sigSize + 1) {
      signature = { hex, size, sighash: lastByte, wellFormed: VALID_SIGHASH_BYTES.includes(lastByte) };
    } else {
      return { hex, size, sighash: null, wellFormed: false };
    }
    signature[field] = hex.slice(0, sigSize * 2);
    return signature;
  };
  switch (keyType) {
    case 'secp256k1':
      return fixed(SECP256K1_SIGNATURE_SIZE, 'secp256k1');
    case 'p521':
      return fixed(P521_SIGNATURE_SIZE, 'p521');
    case 'shrincs': {
      // the indicator byte fixes the size; one more byte is the hash type
      const expected = shrincsSignatureSize(parseInt(hex.slice(0, 2), 16));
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

/** The validation weight a non-empty signature for a key of the given scheme is charged. */
export function signatureCheckWeight(signature: P2mrSignature | null | undefined, keyType: P2mrKeyType): number {
  if (!signature) {
    return 0;
  }
  if (signature.weight !== undefined) {
    return signature.weight;
  }
  switch (keyType) {
    case 'shrincs':
      // charged by the indicator byte, before verification
      return signature.hex.startsWith('ff') ? VALIDATION_WEIGHT_SHRINCS_STATELESS : VALIDATION_WEIGHT_SHRINCS_STATEFUL;
    case 'p521':
      return VALIDATION_WEIGHT_P521;
    default:
      return VALIDATION_WEIGHT_PER_SIGOP_PASSED;
  }
}

/** For non-template scripts, infer probable signatures without assigning them to keys. */
export function probableTapscriptSignatures(stack: string[], { p521, shrincs }: { p521: boolean, shrincs: boolean }): (P2mrSignature | null)[] {
  return stack.map(hex => {
    const size = hex.length / 2;
    if (size === SECP256K1_SIGNATURE_SIZE || size === SECP256K1_SIGNATURE_SIZE + 1) {
      return decodeP2mrSignature(hex, 'secp256k1');
    }
    if (p521 && (size === P521_SIGNATURE_SIZE || size === P521_SIGNATURE_SIZE + 1)) {
      return decodeP2mrSignature(hex, 'p521');
    }
    if (shrincs && size >= shrincsSignatureSize(SHRINCS_STATELESS_INDICATOR - 1)) {
      const signature = decodeP2mrSignature(hex, 'shrincs');
      return signature.wellFormed ? signature : null;
    }
    return null;
  });
}

/** The same for a Wayscript leaf: the items that have the encoding of a signature for one of its keys. */
export function probableWayscriptSignatures(stack: string[], scriptHex: string): (P2mrSignature | null)[] {
  const ops = parseScript(scriptHex || '') || [];
  const keys = ops
    .filter((op, i) => op.data !== undefined && ops[i + 1]?.data === undefined && [OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD].includes(ops[i + 1]?.opcode))
    .map(op => decodeWayscriptKey(op.data));
  return stack.map(hex => keys.map(key => decodeWayscriptSignature(hex, key)).find(signature => signature?.wellFormed) || null);
}

function compactSizeLength(n: number): number {
  return n < 0xfd ? 1 : n <= 0xffff ? 3 : n <= 0xffffffff ? 5 : 9;
}

/** The serialized size of a witness, which (plus 50) is the validation weight budget of a tapscript. */
function witnessSize(parsed: ParsedTaproot): number {
  const items = [...(parsed.stack || []), parsed.scriptPath?.script ?? '', parsed.controlBlock ?? ''];
  if (parsed.annex) {
    items.push(parsed.annex);
  }
  return items.reduce((total, item) => total + compactSizeLength(item.length / 2) + item.length / 2, compactSizeLength(items.length));
}

/**
 * Decode a script path spend: the leaf, its keys and the signature of each key. Every P2MR
 * and Waystone spend gets one; a Taproot spend only for a Hashstone leaf (0xc2).
 */
export function decodeP2mrSpend(parsed: ParsedTaproot): P2mrSpend | null {
  const path = parsed?.scriptPath;
  if (!path || (!parsed.p2mr && path.leafVersion !== LEAF_TAPSCRIPT_C2)) {
    return null;
  }
  const leafVersion = path.leafVersion;
  const waystone = !!parsed.waystone;
  const leafType = waystone ? (leafVersion === LEAF_WAYSCRIPT ? 'wayscript' : 'unknown') : p2mrLeafType(leafVersion);
  const spend: P2mrSpend = {
    outputType: waystone ? 'waystone' : parsed.p2mr ? 'p2mr' : 'p2tr',
    leafVersion,
    leafType,
    depth: path.merkleBranches.length,
    template: null,
    keys: [],
    checks: tapscriptKeyChecks(path.script, leafVersion, waystone),
  };
  if (leafType === 'unknown') {
    // an undefined leaf version is not executed
    return spend;
  }
  const stack = parsed.stack || [];
  const budget = witnessSize(parsed) + (waystone ? 0 : VALIDATION_WEIGHT_OFFSET);
  const leaf = decodeTapscriptLeaf(path.script, leafVersion, waystone);
  if (leaf) {
    spend.template = leaf.template;
    spend.threshold = leaf.threshold;
    // the signature for the first key is consumed first, so it is the last stack item
    const signed = stack.length === leaf.keys.length;
    spend.keys = leaf.keys.map((key, i) => ({
      key,
      signature: !signed ? undefined
        : waystone ? decodeWayscriptSignature(stack[stack.length - 1 - i], key)
          : decodeP2mrSignature(stack[stack.length - 1 - i], key.type),
    }));
    spend.validationWeight = { budget };
    if (signed) {
      spend.validationWeight.used = spend.keys.reduce((total, item) => total + signatureCheckWeight(item.signature, item.key.type), 0);
    }
  } else {
    spend.validationWeight = { budget };
  }
  return spend;
}

/** A short name for a leaf script, for script tree views: e.g. "Hashstone SHRINCS", "Hashstone 2 of 3 SHRINCS / P-521". */
export function p2mrLeafScriptLabel(scriptHex: string, leafVersion: number, waystone = false): string | null {
  if (leafVersion !== LEAF_TAPSCRIPT_C2) {
    return null;
  }
  const prefix = waystone ? 'Wayscript' : 'Hashstone';
  const leaf = decodeTapscriptLeaf(scriptHex, leafVersion, waystone);
  if (!leaf) {
    const checks = tapscriptKeyChecks(scriptHex, leafVersion, waystone);
    const schemes = [checks.shrincs && 'SHRINCS', checks.p521 && 'P-521', checks.secp256k1 && 'secp256k1'].filter(Boolean);
    return schemes.length ? `${prefix} script (${schemes.join(', ')})` : `${prefix} script`;
  }
  const names = leaf.keys.map(k => k.type === 'hybrid' ? k.label.split(',')[0] : k.type === 'p521' ? 'P-521' : k.type === 'secp256k1' ? 'secp256k1' : p2mrKeyLabel(k.type));
  const label = leaf.template === 'multi' ? `${leaf.threshold} of ${leaf.keys.length} ${Array.from(new Set(names)).join(' / ')}` : names.join(' + ');
  return `${prefix} ${label}`;
}

/** The signature scheme of a signature, in a few words: e.g. "SHRINCS stateful". */
export function p2mrSignatureScheme(signature: P2mrSignature | null | undefined): string {
  if (!signature) {
    return 'none';
  }
  if (signature.wellFormed && [signature.secp256k1, signature.p521, signature.shrincs].filter(Boolean).length > 1) {
    return [signature.secp256k1 && 'secp256k1', signature.p521 && 'P-521', signature.shrincs && `SHRINCS ${signature.shrincs.kind}`]
      .filter(Boolean).join(' + ');
  }
  if (signature.secp256k1) {
    return 'secp256k1 (BIP 340)';
  }
  if (signature.p521) {
    return 'P-521 Schnorr';
  }
  if (signature.shrincs) {
    return signature.shrincs.kind === 'malformed' ? 'malformed SHRINCS' : `SHRINCS ${signature.shrincs.kind}`;
  }
  return 'not a signature for this key';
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
  if (signature.secp256k1) {
    return `secp256k1 BIP 340 Schnorr (${SECP256K1_SIGNATURE_SIZE} bytes)`;
  }
  if (signature.p521) {
    return `P-521 Schnorr (${signature.p521.length / 2} bytes)`;
  }
  const s = signature.shrincs;
  if (s?.kind === 'stateful') {
    return `SHRINCS stateful, one-time key at height ${s.leafHeight}, index ${s.leafIndex} (${s.size} bytes)`;
  }
  if (s?.kind === 'stateless') {
    return `SHRINCS stateless (${s.size} bytes)`;
  }
  if (s) {
    return `malformed SHRINCS signature (${s.size} bytes)`;
  }
  return `not a signature for this key (${signature.size} bytes)`;
}
