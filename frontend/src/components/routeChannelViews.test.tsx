import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { namesakes } from "./pathLanguage";
import { NodeName, RouteStart } from "./routeChannelViews";

describe("NodeName", () => {
  it("cuts a very long name in the middle, with the whole of it in the tooltip", () => {
    const name = `${"a".repeat(3000)} (AdministratorAccess)`;
    render(<NodeName name={name} />);
    const shown = screen.getByTitle(name);
    expect(shown.textContent!.length).toBeLessThan(170);
    expect(shown).toHaveTextContent("(AdministratorAccess)");
  });

  it("leaves a name as it is, and keeps it from moving the words around it", () => {
    render(<NodeName name="123456789012.dkr.ecr.eu-west-1.amazonaws.com/payments/api:1.4" />);
    const shown = screen.getByText("123456789012.dkr.ecr.eu-west-1.amazonaws.com/payments/api:1.4");
    expect(shown.tagName).toBe("BDI");
    expect(shown).not.toHaveAttribute("title");
  });
});

// A cluster can have a Service and an Ingress of one name, and two clusters one name each: the
// lines read "from web" both times.
describe("RouteStart", () => {
  const web = (id: string, k8sKind: string | null, place: string | null) => ({ id, name: "web", label: "LoadBalancer", k8sKind, place });
  const start = (entry: ReturnType<typeof web>, among: Set<string>, more = {}) =>
    render(<RouteStart route={{ nodes: [entry], steps: [{ edgeType: "EXPOSES" }], ...more }} among={among} />).container.textContent;

  it("says which asset it is where two have its name, and only there", () => {
    const [a, b] = [web("a", "Ingress", "namespace shop, cluster prod"), web("b", null, "account 123456789012")];
    const both = namesakes([a, b, undefined, a]);
    expect(start(a, both)).toBe("from web (Kubernetes ingress, namespace shop, cluster prod) · 1 hop");
    expect(start(b, both)).toBe("from web (Load balancer, account 123456789012) · 1 hop");
    expect(start(a, namesakes([a, a]))).toBe("from web · 1 hop");
  });

  it("says what the start supposes, and an asset that is open to anyone", () => {
    const user = web("u", null, null);
    expect(start(user, new Set(), { entry: "credential" })).toBe("from web, if its credentials leak · 1 hop");
    expect(start(user, new Set(), { directAccess: true })).toBe("open to anyone · direct access");
    expect(start(user, new Set(), { directAccess: true, entry: "credential" })).toBe("if its credentials leak · direct access");
  });
});
