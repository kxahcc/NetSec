/**
 * How a run was started, and what a minimal profile still owes.
 *
 * The mapping board printed the platform's own signal names ("fingerprint, technology,
 * auth_wall, open_ports") and the raw depth token ("full" / "minimal") on a Chinese screen.
 * The vocabulary lives in `entry_shape.py`; this is where it becomes words.
 */

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

const SHAPE_LABELS: Record<string, string> = {
  root_domain: "recon.shape.rootDomain",
  url: "recon.shape.url",
  ip_port: "recon.shape.ipPort",
  mixed: "recon.shape.mixed",
  unknown: "recon.shape.unknown",
};

const DEPTH_LABELS: Record<string, string> = {
  full: "recon.depthLabel.full",
  minimal: "recon.depthLabel.minimal",
};

const FACT_LABELS: Record<string, string> = {
  fingerprint: "recon.fact.fingerprint",
  technology: "recon.fact.technology",
  auth_wall: "recon.fact.authWall",
  open_ports: "recon.fact.openPorts",
};

function lookup(L: Localizer, table: Record<string, string>, token: string, fallbackKey: string): string {
  const key = table[String(token || "").trim().toLowerCase()];
  return key ? L(key) : L(fallbackKey);
}

export function entryShapeLabel(shape: string, L: Localizer): string {
  return lookup(L, SHAPE_LABELS, shape, "recon.shape.unknown");
}

export function entryShapeDepthLabel(depth: string, L: Localizer): string {
  return lookup(L, DEPTH_LABELS, depth, "recon.depthLabel.unknown");
}

export function entryShapeFactLabel(fact: string, L: Localizer): string {
  return lookup(L, FACT_LABELS, fact, "recon.fact.other");
}
