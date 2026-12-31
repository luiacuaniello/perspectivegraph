import { describe, expect, it } from "vitest";
import type { AttackPath } from "../api/client";
import { bareName, chance, exposureNote, hopReason, notP1, pathSummary, typeName } from "./pathLanguage";
import { asset } from "../test/asset";

describe("pathLanguage", () => {
  it("explains a hop by what the engine found, and in general words where it says nothing", () => {
    const hop = { edgeType: "ESCAPES_TO", from: "a", to: "b", probability: 0.95 };
    expect(hopReason({ ...hop, reason: "the container can reach its host: hostNetwork" })).toBe("the container can reach its host: hostNetwork");
    expect(hopReason(hop)).toBe("the container can reach its host: privileged, a dangerous capability, or a host namespace or path");
  });

  // A dump with two security groups and an instance says that a rule opens the port. It does not
  // say that the instance has an address, and the page said that it was checked.
  it("says an asset can be reached only when what that takes was read", () => {
    const vm = { id: "vm", label: "VirtualMachine", name: "web", internetExposed: true, crownJewel: false, runtimeAlert: false };
    expect(exposureNote({ ...vm, exposedPorts: "tcp/443", exposureBasis: "security groups, address, route, network ACL" })).toBe(
      "Reachable from the internet on tcp/443, going by its security groups, address, route and network ACL.",
    );
    expect(exposureNote({ ...vm, exposedPorts: "tcp/443", exposureBasis: "security groups" })).toBe(
      "Open to the internet on tcp/443, going by its security groups. The data does not have its address, route and network ACL, so check that anything arrives there.",
    );
    expect(exposureNote({ ...vm, exposedPorts: "tcp/443" })).toBe("Open to the internet on tcp/443, by its firewall rules.");
    expect(exposureNote(vm)).toBe("Reachable from the internet.");
  });

  it("drops the engine's qualifier before a possessive", () => {
    // It read "act with payments-admin (AdministratorAccess)'s credentials".
    const reason = hopReason(
      { edgeType: "EXPLOITS", from: "cve", to: "role", probability: 0.8 },
      asset({ id: "cve", label: "CVE", name: "CVE-2021-44228" }),
      asset({ id: "role", label: "IAM_Role", name: "payments-admin (AdministratorAccess)" }),
    );
    expect(reason).toBe("code execution in the workload lets the attacker act with payments-admin's credentials");
  });

  it("explains the hop from an image's digest to its tag, and not the one from a workload", () => {
    const hop = (label: string) =>
      hopReason(
        { edgeType: "HOSTS", from: "a", to: "b", probability: 0.9 },
        asset({ id: "a", label, name: "acme/web@sha256:9f86" }),
        asset({ id: "b", label: "Image", name: "acme/web:1.4" }),
      );
    expect(hop("Image")).toBe("two names of one image: the tag had this digest when it was scanned");
    expect(hop("Container")).toBeNull();
  });

  it("does not blame a trust policy for a machine that is exposed", () => {
    const why = (label: string, internetExposed: boolean, to = "IAM_Role") =>
      hopReason({ edgeType: "ASSUMES", from: "a", to: "b", probability: 0.9 }, asset({ id: "a", label, name: "a", internetExposed }), asset({ id: "b", label: to, name: "b" }));
    for (const label of ["VirtualMachine", "Container", "Function"]) {
      expect(why(label, true)).toBe("it runs with this role, so code running there can use it");
      expect(why(label, false)).toBe(why(label, true));
    }
    expect(why("Container", false, "ServiceAccount")).toBe("it runs as this account, so code running there can use it");
    expect(why("IAM_Role", true)).toBe("its trust policy admits principals from outside");
    expect(why("IAM_Role", false)).toBeNull();
    expect(why("User", true)).toBeNull(); // the group system:unauthenticated of a cluster
  });

  it("words a role of a cluster as one, and a role of an account as the other", () => {
    expect(typeName("IAM_Role", "ClusterRole")).toBe("Kubernetes cluster role");
    expect(typeName("IAM_Role", "Role")).toBe("Kubernetes role");
    expect(typeName("IAM_Role", "AccessPolicy")).toBe("EKS access policy");
    expect(typeName("IAM_Role", null)).toBe("IAM role");
    const escalation = (id: string) =>
      hopReason({
        edgeType: "CAN_ESCALATE_TO", from: "a", to: "b", probability: 0.6,
        attack: { id, name: "", tactic: "", tacticId: "", url: "" },
      });
    expect(escalation("T1098.006")).toMatch(/^Kubernetes privilege escalation: .*read its token/);
    expect(escalation("T1098.003")).toMatch(/^IAM privilege escalation: .*PassRole/);
  });

  // An open route at "0%" reads as one that nobody can take.
  it("writes a small chance as small, not as none", () => {
    expect([0, 0.003, 0.005, 0.574, 1].map(chance)).toEqual(["under 1%", "under 1%", "1%", "57%", "100%"]);
    expect(notP1({ score: 0.003, nodes: [] } as unknown as AttackPath)).toBe("no live alert, no known-exploited weakness, under 1% likely");
  });

  it("keeps a name without a qualifier as it is", () => {
    expect(bareName("customer-db")).toBe("customer-db");
    expect(bareName("edge-alb (0.0.0.0/0)")).toBe("edge-alb");
  });

  it("says of a route that starts from leaked credentials that they have to leak first", () => {
    // It read "From ci-bot, an attacker reaches account-admin in 1 step", like any other route.
    const route = (entry?: string, internetExposed = false) =>
      pathSummary({
        entry,
        nodes: [{ id: "u", label: "IAM_User", name: "ci-bot", internetExposed }, { id: "a", label: "IAM_Role", name: "account-admin" }],
        steps: [{ edgeType: "CAN_ESCALATE_TO", from: "u", to: "a", probability: 0.9 }],
      } as unknown as AttackPath);
    const rest = ", an attacker reaches account-admin in 1 step, by escalating ci-bot's privileges.";
    expect(route("credential")).toBe("If ci-bot's credentials leak" + rest);
    expect(route("internet", true)).toBe("From the internet, through ci-bot" + rest);
    expect(route(undefined)).toBe("From ci-bot" + rest); // an engine that does not say
  });
});
