import { Component, ChangeDetectionStrategy, OnChanges, Input } from '@angular/core';
import { calcSegwitFeeGains, isFeatureActive } from '@app/bitcoin.utils';
import { Transaction } from '@interfaces/electrs.interface';
import { StateService } from '@app/services/state.service';
import { parseP2mr, scriptPathFeatures } from '@app/shared/p2mr.utils';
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
  // Pay-to-Merkle-Root (BIP 360) inputs or outputs
  isP2mr: boolean;
  // Waystone (witness v3) inputs or outputs
  isWaystone: boolean;
  // Hashstone: an input spends a leaf of version 0xc2 (Taproot or P2MR)
  hashstone: boolean;
  // a Hashstone or Wayscript leaf that an input spends checks SHRINCS or P-521 keys
  shrincs: boolean;
  p521: boolean;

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
      .filter(v => v.witness?.length >= 2 && ['v3_waystone', 'v2_p2mr', 'v1_p2tr'].includes(v.prevout?.scriptpubkey_type))
      .map(v => v.prevout.scriptpubkey_type === 'v1_p2tr' ? parseTaproot(v.witness)
        : parseP2mr(v.witness, v.prevout.scriptpubkey_type === 'v3_waystone'));
    this.isWaystone = spends.some(s => s.waystone) || this.tx.vout.some((v) => v.scriptpubkey_type === 'v3_waystone');
    this.isP2mr = spends.some(s => s.p2mr && !s.waystone) || this.tx.vout.some((v) => v.scriptpubkey_type === 'v2_p2mr');
    const features = spends.map(s => scriptPathFeatures(s));
    this.hashstone = features.some(f => f.hashstone);
    this.shrincs = features.some(f => f.shrincs);
    this.p521 = features.some(f => f.p521);
  }
}
