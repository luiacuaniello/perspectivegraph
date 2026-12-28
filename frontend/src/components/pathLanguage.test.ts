import { describe, expect, it } from "vitest";
import { bareName, hopReason } from "./pathLanguage";

describe("pathLanguage", () => {
  it("drops the engine's qualifier before a possessive", () => {
    // It read "act with payments-admin (AdministratorAccess)'s credentials".
    const reason = hopReason(
      { edgeType: "EXPLOITS", from: "cve", to: "role", probability: 0.8 },
      { id: "cve", label: "CVE", name: "CVE-2021-44228", properties: {} },
      { id: "role", label: "IAM_Role", name: "payments-admin (AdministratorAccess)", properties: {} },
    );
    expect(reason).toBe("code execution in the workload lets the attacker act with payments-admin's credentials");
  });

  it("explains the hop from an image's digest to its tag, and not the one from a workload", () => {
    const hop = (label: string) =>
      hopReason(
        { edgeType: "HOSTS", from: "a", to: "b", probability: 0.9 },
        { id: "a", label, name: "acme/web@sha256:9f86", properties: {} },
        { id: "b", label: "Image", name: "acme/web:1.4", properties: {} },
      );
    expect(hop("Image")).toBe("two names of one image: the tag had this digest when it was scanned");
    expect(hop("Container")).toBeNull();
  });

  it("keeps a name without a qualifier as it is", () => {
    expect(bareName("customer-db")).toBe("customer-db");
    expect(bareName("edge-alb (0.0.0.0/0)")).toBe("edge-alb");
  });
});
