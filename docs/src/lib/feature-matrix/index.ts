import { APP_FEATURES } from './categories-app';
import { CORE_FEATURES } from './categories-core';
import { DATA_FEATURES } from './categories-data';
import {
  AUDIT_DATE,
  CATEGORIES,
  LIB_ORDER,
  LIBRARIES,
  STATUS_DEFINITIONS,
  STATUS_LABELS,
  type FeatureEntry,
  type LibId,
  type SupportStatus,
} from './types';

export {
  AUDIT_DATE,
  CATEGORIES,
  LIB_ORDER,
  LIBRARIES,
  STATUS_DEFINITIONS,
  STATUS_LABELS,
  type FeatureEntry,
  type LibId,
  type SupportStatus,
};

export const FEATURES: readonly FeatureEntry[] = [
  ...CORE_FEATURES,
  ...DATA_FEATURES,
  ...APP_FEATURES,
];

export interface CoverageSummary {
  libId: LibId;
  verifiedTotal: number;
  applicableTotal: number;
  supported: number;
  partial: number;
  external: number;
  unsupported: number;
  unverified: number;
  na: number;
  nativeSupported: number;
  stdlibSupported: number;
  clientSupported: number;
  clientApplicable: number;
  serverSupported: number;
  serverApplicable: number;
}

export function computeCoverageSummaries(): CoverageSummary[] {
  return LIB_ORDER.map((libId) => {
    let supported = 0;
    let partial = 0;
    let external = 0;
    let unsupported = 0;
    let unverified = 0;
    let naCount = 0;
    let nativeSupported = 0;
    let stdlibSupported = 0;
    let clientSupported = 0;
    let clientApplicable = 0;
    let serverSupported = 0;
    let serverApplicable = 0;

    for (const f of FEATURES) {
      const cell = f.libraries[libId];
      switch (cell.status) {
        case 'supported':
          supported += 1;
          if (cell.impl === 'native') nativeSupported += 1;
          if (cell.impl === 'stdlib') stdlibSupported += 1;
          break;
        case 'partial':
          partial += 1;
          break;
        case 'external':
          external += 1;
          break;
        case 'unsupported':
          unsupported += 1;
          break;
        case 'unverified':
          unverified += 1;
          break;
        case 'na':
          naCount += 1;
          break;
      }

      if (cell.status !== 'na') {
        if (f.scope === 'client' || f.scope === 'both') {
          clientApplicable += 1;
          if (cell.status === 'supported') clientSupported += 1;
        }
        if (f.scope === 'server' || f.scope === 'both') {
          serverApplicable += 1;
          if (cell.status === 'supported') serverSupported += 1;
        }
      }
    }

    return {
      libId,
      verifiedTotal: FEATURES.length,
      applicableTotal: FEATURES.length - naCount,
      supported,
      partial,
      external,
      unsupported,
      unverified,
      na: naCount,
      nativeSupported,
      stdlibSupported,
      clientSupported,
      clientApplicable,
      serverSupported,
      serverApplicable,
    };
  });
}

export function validateRegistry(): string[] {
  const errors: string[] = [];
  const seenIds = new Set<string>();
  const categoryIds = new Set(CATEGORIES.map((c) => c.id));
  const seenNamesByCat = new Map<string, Set<string>>();

  for (const c of CATEGORIES) {
    seenNamesByCat.set(c.id, new Set());
    const count = FEATURES.filter((f) => f.category === c.id).length;
    if (count === 0) errors.push(`Category ${c.code} (${c.id}) has zero features`);
  }

  for (const f of FEATURES) {
    if (!f.id || seenIds.has(f.id)) errors.push(`Duplicate or empty feature id: ${f.id}`);
    seenIds.add(f.id);

    if (!categoryIds.has(f.category)) {
      errors.push(`Feature ${f.id} references unknown category: ${f.category}`);
    } else {
      const names = seenNamesByCat.get(f.category)!;
      const lower = f.name.trim().toLowerCase();
      if (names.has(lower)) {
        errors.push(`Duplicate feature name "${f.name}" in category ${f.category}`);
      }
      names.add(lower);
    }

    for (const libId of LIB_ORDER) {
      const cell = f.libraries[libId];
      if (!cell) {
        errors.push(`Feature ${f.id} missing library entry: ${libId}`);
        continue;
      }
      if (cell.status === 'external' && cell.impl !== 'external') {
        errors.push(`Feature ${f.id}/${libId} is external but impl=${cell.impl}`);
      }
      if (cell.status === 'supported' && cell.impl === 'external') {
        errors.push(`Feature ${f.id}/${libId} has impl=external; must use status=external`);
      }
      if (
        (cell.status === 'supported' || cell.status === 'partial' || cell.status === 'external') &&
        (!cell.sourceUrl || !cell.sourceUrl.startsWith('https://github.com/'))
      ) {
        errors.push(`Feature ${f.id}/${libId} (${cell.status}) missing valid GitHub sourceUrl`);
      }
    }
  }

  return errors;
}
