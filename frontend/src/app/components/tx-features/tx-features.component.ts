import { Component, ChangeDetectionStrategy, OnChanges, Input } from '@angular/core';
import { calcSegwitFeeGains, isFeatureActive } from '@app/bitcoin.utils';
import { Transaction } from '@interfaces/electrs.interface';
import { StateService } from '@app/services/state.service';
import { parseP2mr, scriptPathFeatures, P2MR_LEAF_PQC, P2MR_LEAF_ECC } from '@app/shared/p2mr.utils';
import { parseTaproot } from '@app/shared/transaction.utils';

@Component({
  selector: 'app-tx-features',
  templateUrl: './tx-features.component.html',
  styleUrls: ['./tx-features.component.scss'],
  standalone: false,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class TxFeaturesComponent implements OnChanges {
  @Input() tx: Transaction;

  segwitGains = {
    realizedSegwitGains: 0,
    potentialSegwitGains: 0,
    potentialP2shSegwitGains: 0,
    potentialTaprootGains: 0,
    realizedTaprootGains: 0
  };
  isRbfTransaction: boolean;
  isTaproot: boolean;
  // Pay-to-Merkle-Root (BIP 360): whether any input spends through the PQC or the ECC leaf version
  isP2mr: boolean;
  p2mrPqc: boolean;
  p2mrEcc: boolean;
  // HashStone: an input spends a P2MR leaf of version 0xc0 or a Taproot leaf with OP_CHECKSHRINCS*
  hashStone: boolean;
  p521Tapscript: boolean;
  hashStoneP521: boolean;

  segwitEnabled: boolean;
  rbfEnabled: boolean;
  taprootEnabled: boolean;

  constructor(
    private stateService: StateService,
  ) { }

  ngOnChanges() {
    if (!this.tx) {
      return;
    }
    this.segwitEnabled = !this.tx.status.confirmed || isFeatureActive(this.stateService.network, this.tx.status.block_height, 'segwit');
    this.taprootEnabled = !this.tx.status.confirmed || isFeatureActive(this.stateService.network, this.tx.status.block_height, 'taproot');
    this.rbfEnabled = !this.tx.status.confirmed || isFeatureActive(this.stateService.network, this.tx.status.block_height, 'rbf');
    this.segwitGains = calcSegwitFeeGains(this.tx);
    this.isRbfTransaction = this.tx.vin.some((v) => v.sequence < 0xfffffffe);
    this.isTaproot = this.tx.vin.some((v) => v.prevout && v.prevout.scriptpubkey_type === 'v1_p2tr');
    const spends = this.tx.vin
      .filter(v => v.witness?.length >= 2 && ['v2_p2mr', 'v1_p2tr'].includes(v.prevout?.scriptpubkey_type))
      .map(v => v.prevout.scriptpubkey_type === 'v2_p2mr' ? parseP2mr(v.witness) : parseTaproot(v.witness));
    const p2mrLeafVersions = spends.filter(s => s.p2mr).map(s => s.scriptPath?.leafVersion);
    this.p2mrPqc = p2mrLeafVersions.includes(P2MR_LEAF_PQC);
    this.p2mrEcc = p2mrLeafVersions.includes(P2MR_LEAF_ECC);
    this.isP2mr = p2mrLeafVersions.length > 0 || this.tx.vout.some((v) => v.scriptpubkey_type === 'v2_p2mr');
    const features = spends.map(s => scriptPathFeatures(s, this.tx.status.block_height));
    this.hashStoneP521 = features.some(f => f.bareP521);
    this.hashStone = features.some(f => f.hashStone && !f.bareP521);
    this.p521Tapscript = features.some(f => f.p521 && !f.bareP521);
  }
}
