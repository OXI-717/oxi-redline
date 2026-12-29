// Turns the rules of a manifest and the graph of a plan into something that can
// be run, or refuses. A rule that contradicts or repeats another is never
// resolved by guessing which one was meant.
import type { Level, TargetManifest } from "../contracts/index";

export interface GraphStep {
  provider: string;
  id?: string | undefined;
  depends_on?: string[] | undefined;
  produces_facts?: string[] | undefined;
  requires_facts?: string[] | undefined;
}

/** How a step is named in dependencies, progress and coverage. */
export const stepKey = (step: GraphStep): string => step.id ?? step.provider;

/** A module reference of one step: two steps of one provider stay apart. */
export const stepRef = (step: GraphStep): string =>
  `module:${step.provider}${step.id === undefined ? "" : `/${step.id}`}`;

const repeated = (values: readonly string[]) => new Set(values).size !== values.length;

/** `/admin/` and `/admin` name the same subtree. */
const pathKey = (path: string) => (path.length > 1 ? path.replace(/\/+$/, "") || "/" : path);
const covers = (parent: string, child: string) => parent === "/" || child === parent || child.startsWith(`${parent}/`);

const hostKey = (host: string) => host.toLowerCase().replace(/\.+$/, "");
const wildcardCovers = (pattern: string, host: string) =>
  pattern.startsWith("*.") && host !== pattern && host.endsWith(pattern.slice(1));

/** Problems of the scope rules. Each one names the field, never the value. */
export function scopeProblems(manifest: TargetManifest, level: Level): string[] {
  const problems: string[] = [];
  const excluded = manifest.excluded_paths.map(pathKey);
  if (excluded.some((path, at) => excluded.some((other, index) => index !== at && covers(other, path)))) {
    problems.push("excluded_paths repeats or nests an entry");
  }
  // L0 reads files and sends nothing, so an excluded root contradicts nothing there.
  if (level !== "L0" && excluded.includes("/")) problems.push("excluded_paths leaves nothing to test at this level");

  const hosts = manifest.allowed_hosts.map(hostKey);
  if (repeated(hosts) || hosts.some((pattern) => hosts.some((host) => wildcardCovers(pattern, host)))) {
    problems.push("allowed_hosts repeats or overlaps an entry");
  }
  if (repeated(manifest.allowed_ip_cidrs.map((cidr) => cidr.toLowerCase()))) {
    problems.push("allowed_ip_cidrs repeats an entry");
  }
  if (repeated(manifest.allowed_ports.map(String))) problems.push("allowed_ports repeats an entry");
  if (repeated(manifest.allowed_methods)) problems.push("allowed_methods repeats an entry");

  if (level !== "L0") {
    if (hosts.length === 0 && manifest.allowed_ip_cidrs.length === 0) problems.push("allowed_hosts is empty");
    if (manifest.allowed_ports.length === 0) problems.push("allowed_ports is empty");
    if (manifest.allowed_methods.length === 0) problems.push("allowed_methods is empty");
  }
  return problems;
}

/**
 * The order in which the steps run: dependencies first, and otherwise the order
 * of the plan. Null when the dependencies form a cycle.
 */
export function stepOrder(steps: readonly GraphStep[]): number[] | null {
  const keys = steps.map(stepKey);
  const order: number[] = [];
  const done = new Set<string>();
  while (order.length < steps.length) {
    const next = steps.findIndex(
      (step, index) => !order.includes(index) && (step.depends_on ?? []).every((key) => done.has(key)),
    );
    if (next === -1) return null;
    order.push(next);
    done.add(keys[next]!);
  }
  return order;
}

/** Every step a step depends on, directly or through others. */
function ancestors(steps: readonly GraphStep[], index: number): GraphStep[] {
  const byKey = new Map(steps.map((step) => [stepKey(step), step]));
  const found = new Map<string, GraphStep>();
  const queue = [...(steps[index]!.depends_on ?? [])];
  while (queue.length > 0) {
    const key = queue.pop()!;
    const step = byKey.get(key);
    if (step === undefined || found.has(key)) continue;
    found.set(key, step);
    queue.push(...(step.depends_on ?? []));
  }
  return [...found.values()];
}

/** Problems of the graph of steps. */
export function graphProblems(steps: readonly GraphStep[]): string[] {
  const keys = steps.map(stepKey);
  const problems: string[] = [];
  const providers = steps.map((step) => step.provider);
  if (steps.some((step) => step.id === undefined && providers.filter((name) => name === step.provider).length > 1)) {
    problems.push("A plan lists every provider once, unless each of its steps has an id");
  }
  if (repeated(keys)) problems.push("Every step id must be unique");
  if (steps.some((step) => repeated(step.depends_on ?? []) || (step.depends_on ?? []).some((key) => !keys.includes(key)))) {
    problems.push("depends_on must name other steps of the plan, each once");
  }
  if (steps.some((step) => repeated(step.produces_facts ?? []) || repeated(step.requires_facts ?? []))) {
    problems.push("produces_facts and requires_facts name each fact once");
  }
  if (problems.length > 0) return problems;
  if (stepOrder(steps) === null) return ["depends_on forms a cycle"];
  const unmet = steps.some((step, index) => {
    const produced = new Set(ancestors(steps, index).flatMap((ancestor) => ancestor.produces_facts ?? []));
    return (step.requires_facts ?? []).some((fact) => !produced.has(fact));
  });
  return unmet ? ["requires_facts names a fact that no step before it produces"] : [];
}

export const policyProblems = (manifest: TargetManifest, level: Level, steps: readonly GraphStep[]): string[] => [
  ...scopeProblems(manifest, level),
  ...graphProblems(steps),
];
