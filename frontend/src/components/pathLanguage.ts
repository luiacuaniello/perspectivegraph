// Plain language for attack paths: the words a reader needs in place of the engine's own.
import type { AttackPath, Node, Step } from "../api/client";

// The kill chain used to print the ontology: EXPOSES, HOSTS, DEPENDS_ON, IAM_Role. Those
// are the engine's words. A reader needs the verb between two assets and, where the jump is
// not obvious, why it holds.

const TYPE_NAMES: Record<string, string> = {
  IAM_Role: "IAM role",
  IAM_User: "IAM user",
  IAM_Policy: "IAM policy",
  LoadBalancer: "Load balancer",
  IdentityProvider: "Identity provider",
  ServiceAccount: "Service account",
  SecurityGroup: "Security group",
  VirtualMachine: "Virtual machine",
  CVE: "Vulnerability (CVE)",
  K8sRole: "Kubernetes role",
  // A role of a cluster has the label of a cloud account's role: its kind tells them apart.
  "IAM_Role ClusterRole": "Kubernetes cluster role",
  "IAM_Role Role": "Kubernetes role",
  "IAM_Role AccessPolicy": "EKS access policy",
  "LoadBalancer Service": "Kubernetes service",
  "LoadBalancer Ingress": "Kubernetes ingress",
};

export function typeName(label: string, k8sKind?: string | null): string {
  const name = TYPE_NAMES[`${label} ${k8sKind}`] ?? TYPE_NAMES[label];
  if (name) return name;
  const words = label.replace(/_/g, " ").replace(/([a-z])([A-Z])/g, "$1 $2");
  return words.charAt(0).toUpperCase() + words.slice(1).toLowerCase();
}

type Named = Pick<Node, "id" | "name" | "label" | "k8sKind" | "account" | "place">;

// whichOne is what an asset is and where: what a name alone does not say, when another asset has
// it too (namesakes).
export function whichOne(node: Named): string {
  const place = node.place ?? (node.account ? `account ${node.account}` : null);
  return typeName(node.label, node.k8sKind) + (place ? `, ${place}` : "");
}

// namesakes are the names that two of the assets have.
export function namesakes(assets: (Named | undefined)[]): Set<string> {
  const ids = new Map<string, string>();
  const shared = new Set<string>();
  for (const a of assets) {
    if (!a) continue;
    if ((ids.get(a.name) ?? a.id) !== a.id) shared.add(a.name);
    ids.set(a.name, a.id);
  }
  return shared;
}

// HOP_VERB is what one asset does to the next, read top to bottom.
const HOP_VERB: Record<string, string> = {
  EXPOSES: "exposes",
  ROUTES_TO: "routes traffic to",
  HOSTS: "runs",
  DEPENDS_ON: "ships",
  AFFECTS: "is vulnerable to",
  EXPLOITS: "exploited, gives access to",
  CONNECTS_TO: "can reach over the network",
  ASSUMES: "can assume",
  HAS_PERMISSION: "has permissions on",
  CAN_ESCALATE_TO: "can escalate to",
  AUTHENTICATES: "signs in",
  ESCAPES_TO: "can break out to",
  BUILT_FROM: "is built from",
  COMPILED_INTO: "is compiled into",
};

export function hopVerb(edgeType: string): string {
  return HOP_VERB[edgeType] ?? edgeType.toLowerCase().replace(/_/g, " ");
}

// bareName drops the qualifier the engine appends to a name - "payments-admin
// (AdministratorAccess)" - where a sentence needs the thing itself: a possessive read
// "payments-admin (AdministratorAccess)'s credentials".
export function bareName(name: string): string {
  return name.replace(/\s*\(.*\)\s*$/, "");
}

// hopReason explains the hops a reader would otherwise have to take on faith: in the engine's
// words, which name what was found, and in general ones where it has none.
export function hopReason(step: Step, from?: Node, to?: Node): string | null {
  if (step.reason) return step.reason;
  switch (step.edgeType) {
    case "EXPOSES":
    case "ROUTES_TO":
      return from?.internetExposed ? "reachable from the internet" : null;
    case "EXPLOITS": {
      const target = to ? typeName(to.label).toLowerCase() : "";
      if (/role|user|account|identity|principal/.test(target)) {
        return `code execution in the workload lets the attacker act with ${bareName(to!.name)}'s credentials`;
      }
      return "code execution in the workload lets the attacker reach it";
    }
    case "CAN_ESCALATE_TO":
      if (step.attack?.id === "T1098.006") {
        return "Kubernetes privilege escalation: its rules let it take over other accounts (run a pod as one, read its token, bind a stronger role)";
      }
      return "IAM privilege escalation: it can grant itself more (PassRole, policy attachment, a new policy version)";
    case "ESCAPES_TO":
      return "the container can reach its host: privileged, a dangerous capability, or a host namespace or path";
    case "HOSTS":
      return from?.label === "Image" ? "two names of one image: the tag had this digest when it was scanned" : null;
    case "ASSUMES":
      // Exposed is the machine, not its role. Only a role is exposed by who may assume it.
      if (/^(VirtualMachine|Container|Function)$/.test(from?.label ?? "")) {
        return `it runs ${to?.label === "ServiceAccount" ? "as this account" : "with this role"}, so code running there can use it`;
      }
      return from?.label === "IAM_Role" && from.internetExposed ? "its trust policy admits principals from outside" : null;
    default:
      return null;
  }
}

// exposureNote says what is known of an asset that the internet reaches on some ports. That its
// security groups open them is one thing; that anything arrives there takes an address, a route
// and a network ACL, and not every feed carries those (exposureBasis).
export function exposureNote(node: Node): string {
  if (!node.exposedPorts) return "Reachable from the internet.";
  const went = node.exposureBasis?.split(", ");
  if (!went) return `Open to the internet on ${node.exposedPorts}, by its firewall rules.`;
  const missing = ["address", "route", "network ACL"].filter((layer) => !went.includes(layer));
  const and = (words: string[]) => words.join(", ").replace(/, ([^,]*)$/, " and $1");
  if (!missing.length) return `Reachable from the internet on ${node.exposedPorts}, going by its ${and(went)}.`;
  return `Open to the internet on ${node.exposedPorts}, going by its ${and(went)}. The data does not have its ${and(missing)}, so check that anything arrives there.`;
}

// chance is a probability as the page prints it. A route that is open can be walked, however unlikely
// that is, and none of 2,000 simulated attacks may have taken it: no chance is printed as 0%.
export const chance = (p: number) => (p < 0.005 ? "under 1%" : `${Math.round(p * 100)}%`);

// notP1 is what a route has not that would make it P1 (p1Fact in the engine), for one below P1.
export function notP1(path: AttackPath): string {
  const lacks: string[] = [];
  if (!path.runtimeConfirmed) lacks.push("no live alert");
  if (!path.nodes.some((n) => n.kev)) lacks.push("no known-exploited weakness");
  const defaults = path.confidenceLabel === "low";
  if (path.score < 0.8 || defaults) lacks.push(`${chance(path.score)} likely${defaults ? " on default weights" : ""}`);
  else lacks.push("the asset is sensitive by its name only");
  return lacks.join(", ");
}

// pathSummary is the route in one sentence: where it starts, what it reaches, and the one
// weakness that makes it work.
export function pathSummary(path: AttackPath): string {
  const entry = path.nodes[0];
  const target = path.nodes[path.nodes.length - 1];
  if (!entry || !target) return "";
  const leaked = path.entry === "credential" && `If ${bareName(entry.name)}'s credentials leak`; // supposed, not seen
  if (path.directAccess) return leaked ? `${leaked}, an attacker has it.` : `${target.name} is open to anyone: there is nothing to exploit.`;
  const nameOf = (id: string) => bareName(path.nodes.find((n) => n.id === id)?.name ?? id);
  const n = path.steps.length;
  const from = leaked || (entry.internetExposed ? `From the internet, through ${entry.name}` : `From ${entry.name}`);
  const cve = path.nodes.find((x) => x.label === "CVE");
  const step = (t: string) => path.steps.find((s) => s.edgeType === t);
  let how = "";
  if (cve) how = `, by exploiting ${cve.name}${cve.kev ? " (known exploited)" : ""}`;
  else if (step("CAN_ESCALATE_TO")) how = `, by escalating ${nameOf(step("CAN_ESCALATE_TO")!.from)}'s privileges`;
  else if (step("ESCAPES_TO")) how = `, by breaking out of ${nameOf(step("ESCAPES_TO")!.from)}`;
  else if (step("AUTHENTICATES")) how = `, by signing in as ${nameOf(step("AUTHENTICATES")!.to)}`;
  return `${from}, an attacker reaches ${target.name} in ${n} step${n === 1 ? "" : "s"}${how}.`;
}
