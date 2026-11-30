// Watchtower alert banner view-model: picks the single alert a banner
// surfaces from a (possibly empty) set of live watchtower alerts, by
// severity first, most-recently-observed block as the tiebreak.

export type WatchtowerAlertSeverity = "info" | "warning" | "critical";

export interface WatchtowerAlert {
  readonly id: string;
  readonly severity: WatchtowerAlertSeverity;
  readonly message: string;
  readonly observedAtBlock: number;
}

export interface WatchtowerAlertBannerModel {
  readonly visible: boolean;
  readonly alert: WatchtowerAlert | null;
}

const SEVERITY_RANK: Readonly<Record<WatchtowerAlertSeverity, number>> = {
  info: 0,
  warning: 1,
  critical: 2,
};

/** Builds the banner model: the highest-severity, most-recent alert; invisible when `alerts` is empty. */
export function bannerForAlerts(alerts: readonly WatchtowerAlert[]): WatchtowerAlertBannerModel {
  if (alerts.length === 0) {
    return { visible: false, alert: null };
  }
  const top = alerts.reduce((best, candidate) => {
    const bySeverity = SEVERITY_RANK[candidate.severity] - SEVERITY_RANK[best.severity];
    if (bySeverity > 0) return candidate;
    if (bySeverity < 0) return best;
    return candidate.observedAtBlock > best.observedAtBlock ? candidate : best;
  });
  return { visible: true, alert: top };
}

/** Dismisses the banner while preserving which alert was last shown (for re-surfacing on a new, higher-severity alert). */
export function dismissBanner(model: WatchtowerAlertBannerModel): WatchtowerAlertBannerModel {
  return { visible: false, alert: model.alert };
}
