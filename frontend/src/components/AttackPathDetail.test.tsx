import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import AttackPathDetail from "./AttackPathDetail";
import type { AttackPath } from "../api/client";
import { READ_ONLY_REASON, ReadOnlyContext, roleReason } from "../auth/readOnly";
import { asset } from "../test/asset";

// The detail panel is where the engine's honesty layers become a claim a human
// reads: the headline exploit score, the epistemic credible interval, and the
// correlation ceiling. Each is shown only when it carries information - a rule
// that is easy to break silently, since a wrong threshold still renders fine.
// These tests pin the display contract rather than the markup.

const base: AttackPath = {
  id: "ap-lb-role",
  score: 0.5,
  runtimeConfirmed: false,
  nodes: [
    asset({ id: "lb", label: "LoadBalancer", name: "edge-lb" }),
    asset({ id: "role", label: "IAM_Role", name: "admin-role" }),
  ],
  steps: [
    { edgeType: "EXPOSES", from: "lb", to: "role", probability: 0.5 },
  ],
  remediations: [],
  detections: [],
};

const path = (over: Partial<AttackPath>): AttackPath => ({ ...base, ...over });

afterEach(() => vi.unstubAllGlobals());

describe("AttackPathDetail probability display", () => {
  it("shows the exploit probability as a whole percentage, labelled", () => {
    render(<AttackPathDetail path={path({ score: 0.5 })} />);
    const header = screen.getByRole("banner");
    expect(within(header).getByText("50%")).toBeInTheDocument();
    expect(within(header).getByText(/Exploit probability/)).toBeInTheDocument();
  });

  // Today wrote "under 1%", and the page it sends the reader to said 0% of the same route.
  it("gives an open route, its hops and each kind of attacker a chance, however small", () => {
    const { container } = render(
      <AttackPathDetail
        path={path({ score: 0.003, steps: [{ ...base.steps[0], probability: 0.003 }], profileScores: [{ profile: "commodity", prior: 0.5, score: 0.001 }], mixtureScore: 0.002 })}
      />,
    );
    expect(within(screen.getByRole("banner")).getByText("under 1%")).toBeInTheDocument();
    expect(container.textContent).not.toMatch(/(?<!\d)0%/);
  });

  it("leads with priority when there is one, and names both numbers", () => {
    // The list ranks by priority while the detail used to headline the exploit score, so
    // a route read as "60" in one place and "55%" in the other with nothing saying they
    // were different measures. Both are shown, each under its own name.
    render(<AttackPathDetail path={path({ score: 0.55, priority: 60, priorityLabel: "P2" })} />);
    expect(screen.getByText("Priority")).toBeInTheDocument();
    expect(screen.getByText("P2")).toBeInTheDocument();
    expect(screen.getByText("60")).toBeInTheDocument();
    expect(screen.getByText(/Exploit probability/)).toBeInTheDocument();
    expect(screen.getByText("55%")).toBeInTheDocument();
  });

  it("does not invent a priority the backend did not send", () => {
    render(<AttackPathDetail path={path({ score: 0.5, priority: null })} />);
    expect(screen.queryByText("Priority")).not.toBeInTheDocument();
  });

  it("shows the 90% credible interval when the band is wide enough to inform", () => {
    render(<AttackPathDetail path={path({ scoreCiLow: 0.38, scoreCiHigh: 0.71, confidenceLabel: "low" })} />);
    // A wide band is the whole point of the epistemic layer: surface it.
    expect(screen.getByText(/90% CI 38-71%/)).toBeInTheDocument();
  });

  it("suppresses a degenerate credible interval and falls back to the confidence label", () => {
    // A band narrower than 2 points is noise, not information: showing
    // "90% CI 50-51%" would imply precision the model does not have.
    render(<AttackPathDetail path={path({ scoreCiLow: 0.5, scoreCiHigh: 0.51, confidenceLabel: "high" })} />);
    expect(screen.queryByText(/90% CI/)).not.toBeInTheDocument();
    expect(screen.getByText("high confidence")).toBeInTheDocument();
  });

  it("shows the correlation ceiling only when hops actually share a basis", () => {
    // Same numbers, but without correlatedHops the ceiling is theoretical and
    // must stay hidden - otherwise every path grows a scary second number.
    render(<AttackPathDetail path={path({ score: 0.5, scoreUpperBound: 0.9, correlatedHops: false })} />);
    expect(screen.queryByText(/if correlated/)).not.toBeInTheDocument();
  });

  it("shows the correlation ceiling when hops are correlated and the gap is material", () => {
    render(<AttackPathDetail path={path({ score: 0.5, scoreUpperBound: 0.9, correlatedHops: true })} />);
    expect(screen.getByText(/up to 90% if correlated/)).toBeInTheDocument();
  });

  it("hides the correlation ceiling when the gap is negligible", () => {
    // correlatedHops is true, but a 2-point gap says the independence assumption
    // is barely doing any work - reporting it would be noise.
    render(<AttackPathDetail path={path({ score: 0.5, scoreUpperBound: 0.52, correlatedHops: true })} />);
    expect(screen.queryByText(/if correlated/)).not.toBeInTheDocument();
  });

  it("renders the per-profile breakdown with the blended mixture", () => {
    render(
      <AttackPathDetail
        path={path({
          profileScores: [
            { profile: "commodity", prior: 0.5, score: 0.12 },
            { profile: "apt", prior: 0.15, score: 0.72 },
          ],
          mixtureScore: 0.28,
        })}
      />,
    );
    expect(screen.getByText("Commodity")).toBeInTheDocument();
    expect(screen.getByText("12%")).toBeInTheDocument();
    // "apt" is upper-cased as an acronym, not title-cased.
    expect(screen.getByText("APT")).toBeInTheDocument();
    expect(screen.getByText("72%")).toBeInTheDocument();
    expect(screen.getByText(/blended 28%/)).toBeInTheDocument();
  });

  it("stays coherent when the attacker-marginal exceeds the correlation ceiling", () => {
    // Documented model interaction: scoreUpperBound is the Fréchet ceiling for a
    // FIXED attacker, while mixtureScore marginalizes over attacker capability -
    // a different axis. Under APT-heavy ATTACKER_PROFILE_PRIORS the blended value
    // can legitimately exceed the ceiling, so the two must not be read as one
    // scale. This pins that both are still rendered (no crash, no suppression);
    // if the UI later reconciles them, this test is the place to state the rule.
    render(
      <AttackPathDetail
        path={path({
          score: 0.3,
          scoreUpperBound: 0.5,
          correlatedHops: true,
          mixtureScore: 0.65,
          profileScores: [{ profile: "apt", prior: 0.9, score: 0.7 }],
        })}
      />,
    );
    expect(screen.getByText(/up to 50% if correlated/)).toBeInTheDocument();
    expect(screen.getByText(/blended 65%/)).toBeInTheDocument();
  });

  it("omits the profile row entirely when the backend sends no breakdown", () => {
    render(<AttackPathDetail path={path({ profileScores: null, mixtureScore: null })} />);
    expect(screen.queryByText(/by attacker profile/)).not.toBeInTheDocument();
    expect(screen.queryByText(/blended/)).not.toBeInTheDocument();
  });

  it("flags a runtime-confirmed path by what was observed: an alert", () => {
    // "ACTIVELY EXPLOITED" claimed more than a runtime alert shows - the alert may be the
    // team's own test - and the Today page then had to walk the claim back.
    render(<AttackPathDetail path={path({ runtimeConfirmed: true })} />);
    expect(screen.getByText("Runtime alert on this route")).toBeInTheDocument();
    expect(screen.queryByText(/ACTIVELY EXPLOITED/)).not.toBeInTheDocument();
  });

  it("says when the evidence conflicts instead of showing both claims side by side", () => {
    render(
      <AttackPathDetail
        path={path({ runtimeConfirmed: true, validation: { outcome: "refuted", source: "caldera" } })}
      />,
    );
    expect(screen.getByText("Evidence conflicts")).toBeInTheDocument();
    expect(screen.getByText(/Refuted by/)).toBeInTheDocument();
  });

  it("reads a refuted test on an asset open to anyone as a conflict too", () => {
    // The engine keeps such a path in P1; the header must not show a plain refutation
    // beside a P1 it cannot explain.
    render(
      <AttackPathDetail
        path={path({ runtimeConfirmed: false, directAccess: true, validation: { outcome: "refuted", source: "caldera" } })}
      />,
    );
    expect(screen.getByText("Evidence conflicts")).toBeInTheDocument();
  });
});

// On an instance published read-only every write answers 403. The actions stay on screen -
// they are how a visitor learns what the product does - but disabled, with the reason, so
// pressing one no longer produces an error that makes a working demo look broken.
describe("AttackPathDetail on what was decided before", () => {
  it("says who accepted the risk, until when, and why", () => {
    const at = "2026-12-28T09:00:00Z";
    render(<AttackPathDetail path={path({ lapsedSuppression: { reason: "accept-risk", owner: "secops@acme", note: "see RISK-12", createdAt: at, expiresAt: at } })} />);
    const line = screen.getByText(/^Suppression expired/);
    expect(line).toHaveTextContent(`Suppression expired ${new Date(at).toLocaleDateString()} (accept risk, secops@acme): “see RISK-12”`);
  });
});

// jsdom has no clipboard, and neither has a browser on a page that is served without https.
describe("AttackPathDetail without a clipboard", () => {
  const press = (name: string) => act(async () => fireEvent.click(screen.getByRole("button", { name })));

  it("says that a fix was not copied, and when it was", async () => {
    const fix = { title: "Deny it", kind: "Terraform", filename: "fix.tf", rationale: "", content: "resource {}" };
    render(<AttackPathDetail path={path({ remediations: [fix] })} />);
    await press("copy");
    expect(screen.getByRole("button", { name: "not copied: use download" })).toBeInTheDocument();

    const writeText = vi.fn(async () => {});
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    await press("not copied: use download");
    expect(writeText).toHaveBeenCalledWith("resource {}");
    expect(screen.getByRole("button", { name: "copied" })).toBeInTheDocument();
  });

  it("puts the link in the address bar before it sends the reader there", async () => {
    window.location.hash = "#paths";
    render(<AttackPathDetail path={path({ id: "ap-1" })} />);
    await press("Copy link");
    expect(screen.getByRole("button", { name: "Copy it from the address bar" })).toBeInTheDocument();
    expect(window.location.hash).toBe("#paths/ap-1");
    window.location.hash = "";
  });
});

describe("AttackPathDetail's what-if", () => {
  const cut = async (body: unknown, status = 200) => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status })));
    render(<AttackPathDetail path={path({})} />);
    await act(async () => fireEvent.click(screen.getByRole("button", { name: "what-if" })));
  };
  const result = (over: object) => ({
    data: { whatIf: { removedEdges: 1, riskReduction: 0, expectedReduction: 0, beforeRisk: { anyCompromiseProbability: 0.7 },
      afterRisk: { anyCompromiseProbability: 0.7 }, after: [{ id: "other" }], ...over } },
  });

  it("says that the engine could not answer", async () => {
    await cut({ error: "not ready" }, 503);
    expect(screen.getByRole("alert")).toHaveTextContent("Could not simulate this cut:");
  });

  it("does not speak of other paths when there was nothing to cut", async () => {
    await cut(result({ removedEdges: 0 }));
    expect(screen.getByText("This hop is not in the graph any more, so there was nothing to cut.")).toBeInTheDocument();
    expect(screen.queryByText(/other paths still reach/)).not.toBeInTheDocument();
  });

  it("names the figure for what it is, and prints no gain of 0.00", async () => {
    await cut(result({ expectedReduction: 0.003 }));
    expect(screen.getByText(/^Any sensitive asset reached/)).toHaveTextContent("Any sensitive asset reached 70.0% → 70.0%");
    expect(screen.getByText(/hardly any drop/)).toBeInTheDocument();
    expect(screen.queryByText(/0\.00/)).not.toBeInTheDocument();
  });

  it("counts the paths that stay open, and not the suppressed ones", async () => {
    await cut(result({ after: [{ id: "other", suppressed: false }, { id: "decided", suppressed: true }] }));
    expect(screen.getByText("1 open attack path remains")).toBeInTheDocument();
  });
});

describe("AttackPathDetail and why a hop is there", () => {
  it("names what gives the hop, and says when it could not be settled", () => {
    const step = { edgeType: "CAN_ESCALATE_TO", from: "lb", to: "role", probability: 0.5,
      reason: "its policies allow a way to become an administrator: iam:PutRolePolicy" };
    const { rerender } = render(<AttackPathDetail path={path({ steps: [{ ...step, unverified: "its permissions boundary was not in the input" }] })} />);
    expect(screen.getByText("because its policies allow a way to become an administrator: iam:PutRolePolicy")).toBeInTheDocument();
    expect(screen.getByText("Unverified: its permissions boundary was not in the input.")).toBeInTheDocument();
    rerender(<AttackPathDetail path={path({ steps: [{ ...step, unverified: null }] })} />);
    expect(screen.queryByText(/^Unverified/)).not.toBeInTheDocument();
  });
});

describe("AttackPathDetail and the fix pull request", () => {
  const button = () => screen.getByRole("button", { name: "Open fix PR" });

  it("says before the click that there can be none, and why", () => {
    render(<AttackPathDetail path={path({ fixPullRequest: { repository: "acme/web", blocked: "this path's repository (acme/web) is not in REPO_ALLOWLIST" } })} />);
    expect(button()).toBeDisabled();
    expect(screen.getByText("No fix PR here: this path's repository (acme/web) is not in REPO_ALLOWLIST.")).toBeInTheDocument();
  });

  it("says where it goes when there can be one, and leaves the click to an older engine", () => {
    const { rerender } = render(<AttackPathDetail path={path({ fixPullRequest: { repository: "acme/web", blocked: null } })} />);
    expect(button()).toBeEnabled();
    expect(button()).toHaveAttribute("title", "Open a pull request with the generated fix for this path, in acme/web");
    rerender(<AttackPathDetail path={path({})} />);
    expect(button()).toBeEnabled();
    expect(screen.queryByText(/No fix PR/)).not.toBeInTheDocument();
  });
});

describe("AttackPathDetail on a read-only instance", () => {
  const writes = [/Validate/, /Open fix PR/, /Suppress \/ triage/, /Create ticket/];

  it("disables every write and says why", () => {
    render(
      <ReadOnlyContext.Provider value={READ_ONLY_REASON}>
        <AttackPathDetail path={base} />
      </ReadOnlyContext.Provider>,
    );
    for (const name of writes) {
      expect(screen.getByRole("button", { name })).toBeDisabled();
    }
    expect(screen.getByText(READ_ONLY_REASON)).toBeInTheDocument();
  });

  it("names the role when it is the role that cannot write", () => {
    // A viewer on a working instance is not on a read-only one: telling them so would send
    // them looking for a setting instead of a different role.
    const reason = roleReason("viewer");
    render(
      <ReadOnlyContext.Provider value={reason}>
        <AttackPathDetail path={base} />
      </ReadOnlyContext.Provider>,
    );
    for (const name of writes) {
      const button = screen.getByRole("button", { name });
      expect(button).toBeDisabled();
      expect(button).toHaveAttribute("title", reason);
    }
    expect(screen.getByText(reason)).toBeInTheDocument();
    expect(screen.queryByText(READ_ONLY_REASON)).not.toBeInTheDocument();
  });

  it("leaves them enabled everywhere else", () => {
    render(<AttackPathDetail path={base} />);
    for (const name of writes) {
      expect(screen.getByRole("button", { name })).toBeEnabled();
    }
    expect(screen.queryByText(READ_ONLY_REASON)).not.toBeInTheDocument();
  });
});

// Multi-account estates. The account is not decoration: `i-…` and `sg-…` are unique
// only within an account, so on an estate that ingests several, "which account" is
// what tells two same-named assets apart - and a route that leaves the account it
// started in is the finding, not a detail. Neither may cost a single-account user
// screen space, which is the half that breaks silently.
describe("AttackPathDetail account display", () => {
  const crossAccount = path({
    nodes: [
      asset({ id: "lb", label: "LoadBalancer", name: "edge-lb", account: "111111111111" }),
      asset({ id: "role", label: "IAM_Role", name: "admin-role", account: "222222222222" }),
    ],
  });

  it("names the accounts a route runs through", () => {
    render(<AttackPathDetail path={crossAccount} />);
    expect(screen.getByText("111111111111")).toBeInTheDocument();
    expect(screen.getByText("222222222222")).toBeInTheDocument();
  });

  it("says where an asset is beside what it is, and the account once", () => {
    render(<AttackPathDetail path={path({ nodes: crossAccount.nodes.map((n) => ({ ...n, place: `account ${n.account}, eu-west-1` })) })} />);
    expect(screen.getByText("IAM role, account 222222222222, eu-west-1")).toBeInTheDocument();
    expect(screen.queryByText("222222222222")).not.toBeInTheDocument();
  });

  it("calls out a route that crosses an account boundary", () => {
    render(<AttackPathDetail path={crossAccount} />);
    expect(screen.getByText(/crosses 2 accounts/)).toBeInTheDocument();
  });

  it("says nothing about accounts when the whole route is in one", () => {
    const single = path({
      nodes: [
        asset({ id: "lb", label: "LoadBalancer", name: "edge-lb", account: "111111111111" }),
        asset({ id: "role", label: "IAM_Role", name: "admin-role", account: "111111111111" }),
      ],
    });
    render(<AttackPathDetail path={single} />);
    expect(screen.queryByText(/crosses/)).not.toBeInTheDocument();
  });

  it("shows nothing at all on a single-account estate", () => {
    render(<AttackPathDetail path={base} />);
    expect(screen.queryByText(/crosses/)).not.toBeInTheDocument();
    expect(screen.queryByText(/^\d{12}$/)).not.toBeInTheDocument();
  });
});

// The page reads as an explanation, not a dump of the ontology: one sentence for the
// route, a reason for the band, verbs between assets, and the place the fix cuts.
describe("AttackPathDetail in plain language", () => {
  const log4shell = path({
    score: 0.55,
    priority: 70,
    priorityLabel: "P1",
    priorityReason: "a runtime alert fired on this route: it is happening, not predicted",
    nodes: [
      { id: "lb", label: "LoadBalancer", name: "edge-alb", internetExposed: true, crownJewel: false, runtimeAlert: false },
      { id: "lib", label: "Library", name: "log4j-core@2.14.1", internetExposed: false, crownJewel: false, runtimeAlert: false },
      { id: "cve", label: "CVE", name: "CVE-2021-44228", internetExposed: false, crownJewel: false, runtimeAlert: false },
      { id: "role", label: "IAM_Role", name: "payments-admin", internetExposed: false, crownJewel: true, runtimeAlert: false },
    ],
    steps: [
      { edgeType: "EXPOSES", from: "lb", to: "lib", probability: 0.9 },
      { edgeType: "AFFECTS", from: "lib", to: "cve", probability: 0.9 },
      { edgeType: "EXPLOITS", from: "cve", to: "role", probability: 0.8 },
    ],
    remediations: [
      {
        title: "Deny ingress", kind: "k8s-networkpolicy", filename: "np.yaml", rationale: "cuts the entry",
        content: "a", cut: { from: "lb", to: "lib", type: "EXPOSES" },
      },
    ],
  });

  it("sums the route up in one sentence", () => {
    render(<AttackPathDetail path={log4shell} />);
    expect(
      screen.getByText(
        "From the internet, through edge-alb, an attacker reaches payments-admin in 3 steps, by exploiting CVE-2021-44228.",
      ),
    ).toBeInTheDocument();
  });

  it("says why the path is in its band", () => {
    render(<AttackPathDetail path={log4shell} />);
    expect(screen.getByText(/Why P1:/)).toBeInTheDocument();
    expect(screen.getByText(/a runtime alert fired on this route/)).toBeInTheDocument();
  });

  // Both factors of this one push it up. A reader who asks why it is P3 wants the others.
  it("says what keeps a route out of P1, and tells nobody to fix a P3 first", () => {
    const low = path({ priority: 39, priorityLabel: "P3", score: 0.57, confidenceLabel: "low", priorityFactors: ["classified PII target"] });
    const { rerender } = render(<AttackPathDetail path={low} />);
    expect(screen.getByText(/^Why P3/).parentElement).toHaveTextContent(
      "Why P3: classified PII target. What keeps it out of P1: no live alert, no known-exploited weakness, 57% likely on default weights.",
    );
    expect(screen.queryByText(/fix first/)).not.toBeInTheDocument();
    rerender(<AttackPathDetail path={{ ...low, priorityFactors: [], score: 0.9, confidenceLabel: "medium" }} />);
    expect(screen.getByText(/^Why P3/).parentElement).toHaveTextContent(
      "Why P3: no live alert, no known-exploited weakness, the asset is sensitive by its name only.",
    );
    rerender(<AttackPathDetail path={{ ...low, priorityReason: "a test could not walk this route" }} />);
    expect(screen.getByText(/^Why P3/).parentElement).toHaveTextContent("Why P3: a test could not walk this route.");
    rerender(<AttackPathDetail path={{ ...low, priority: 80, priorityLabel: "P1" }} />);
    expect(screen.getByText(/of 100 · fix first/)).toBeInTheDocument();
    expect(screen.queryByText(/keeps it out of P1/)).not.toBeInTheDocument();
  });

  it("reads the hops as verbs with percentages, not edge types and decimals", () => {
    render(<AttackPathDetail path={log4shell} />);
    expect(screen.getByText("exposes")).toBeInTheDocument();
    expect(screen.getByText("is vulnerable to")).toBeInTheDocument();
    expect(screen.getByText("80%")).toBeInTheDocument();
    expect(screen.queryByText("EXPOSES")).not.toBeInTheDocument();
    expect(screen.queryByText(/p = 0\./)).not.toBeInTheDocument();
    expect(screen.getByText("IAM role")).toBeInTheDocument();
    // The jump from a CVE to a cloud role is the one a reader would not take on faith.
    expect(screen.getByText(/act with payments-admin's credentials/)).toBeInTheDocument();
  });

  it("marks the hop the generated fix cuts", () => {
    render(<AttackPathDetail path={log4shell} />);
    expect(screen.getByText("the fix cuts here")).toBeInTheDocument();
  });

  it("makes applying the fix the primary action when there is one", () => {
    render(<AttackPathDetail path={log4shell} />);
    expect(screen.getByRole("button", { name: /Open fix PR/ }).className).toMatch(/bg-accent/);
  });

  it("links to the pull request, and says when it was open before or why there is none", async () => {
    const answer = (status: number, body: object) =>
      vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status })));
    const press = () => fireEvent.click(screen.getByRole("button", { name: /Open fix PR/ }));
    const url = "https://github.com/acme/web/pull/7";
    render(<AttackPathDetail path={log4shell} />);

    answer(502, { error: "the token may not open pull requests in acme/web" });
    press();
    expect(await screen.findByText(/the token may not open pull requests in acme\/web/)).toBeInTheDocument();
    answer(200, { url, files: 0, existing: true });
    press();
    expect(await screen.findByRole("link", { name: /Fix PR already open/ })).toHaveAttribute("href", url);
  });

  it("keeps fix, detection and evidence in tabs, and switches between them", () => {
    render(<AttackPathDetail path={log4shell} />);
    expect(screen.getByRole("tab", { name: /Fix/ })).toHaveAttribute("aria-selected", "true");
    const tab = screen.getByRole("tab", { name: /Evidence/ });
    const evidence = document.getElementById(tab.getAttribute("aria-controls")!)!;
    expect(evidence).not.toBeVisible();
    fireEvent.click(tab);
    expect(evidence).toBeVisible();
    expect(tab).toHaveAttribute("aria-selected", "true");
  });

  it("holds only tabs in its tablist, and moves between them with the arrow keys", () => {
    // The graph button sat inside the tablist, which axe fails as aria-required-children.
    render(<AttackPathDetail path={log4shell} onShowInGraph={() => {}} />);
    const list = screen.getByRole("tablist", { name: "Path details" });
    expect([...list.children].every((c) => c.getAttribute("role") === "tab")).toBe(true);
    expect(within(list).queryByRole("button", { name: /Show in graph/ })).toBeNull();

    const fix = within(list).getByRole("tab", { name: /Fix/ });
    const tabs = within(list).getAllByRole("tab");
    expect(tabs.map((t) => t.tabIndex)).toEqual([0, -1, -1]);
    fix.focus();
    fireEvent.keyDown(fix, { key: "ArrowLeft" }); // wraps to the last tab
    const evidence = within(list).getByRole("tab", { name: /Evidence/ });
    expect(evidence).toHaveAttribute("aria-selected", "true");
    expect(evidence).toHaveFocus();
    fireEvent.keyDown(evidence, { key: "Home" });
    expect(fix).toHaveAttribute("aria-selected", "true");
    expect(fix).toHaveFocus();
  });

  it("says whether a fix can be applied as it is, and what a draft misses", () => {
    const fix = { kind: "k8s-networkpolicy", filename: "np.yaml", rationale: "r", content: "c" };
    render(
      <AttackPathDetail
        path={path({
          remediations: [
            { ...fix, title: "Deny ingress to web", complete: true, toFill: [] },
            { ...fix, title: "Deny ingress to vpn", complete: false, toFill: ["the namespace of the pods", "the labels of the pods"] },
            { ...fix, title: "From an engine that does not say" },
          ],
        })}
      />,
    );
    const card = (title: string) => screen.getByText(title).closest(".rounded-xl")!;
    expect(card("Deny ingress to web")).toHaveTextContent("complete");
    expect(card("Deny ingress to vpn")).toHaveTextContent(
      /draft.*Fill in before you apply it: the namespace of the pods; the labels of the pods\./,
    );
    expect(card("From an engine that does not say")).not.toHaveTextContent(/complete|draft|Fill in/);
  });

  it("collapses a long generated file behind 'Show all'", () => {
    const long = Array.from({ length: 40 }, (_, i) => `line ${i}`).join("\n");
    render(
      <AttackPathDetail
        path={path({ remediations: [{ title: "t", kind: "terraform", filename: "f.tf", rationale: "r", content: long }] })}
      />,
    );
    expect(screen.queryByText(/line 39/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Show all 40 lines" }));
    expect(screen.getByText(/line 39/)).toBeInTheDocument();
  });
});

// Which ports the internet reaches is the first question about an exposed machine, and a
// shell or a database answering it is a finding of its own.
describe("AttackPathDetail exposure by port", () => {
  const route = (exposedPorts: string | null, exposedManagementPorts: string | null) =>
    path({
      nodes: [
        { id: "vm", label: "VirtualMachine", name: "bastion", internetExposed: true, exposedPorts, exposedManagementPorts,
          crownJewel: false, runtimeAlert: false },
        { id: "role", label: "IAM_Role", name: "admin-role", internetExposed: false, crownJewel: true, runtimeAlert: false },
      ],
      steps: [{ edgeType: "ASSUMES", from: "vm", to: "role", probability: 0.9 }],
    });

  it("names the ports the internet reaches", () => {
    render(<AttackPathDetail path={route("tcp/22, tcp/443", "tcp/22")} />);
    expect(screen.getByText("internet-exposed · tcp/22, tcp/443")).toBeInTheDocument();
    expect(screen.getByText("management port open · tcp/22")).toBeInTheDocument();
  });

  it("keeps a long port list in the tooltip, and says nothing of management ports that are not open", () => {
    render(<AttackPathDetail path={route("tcp/0-21, tcp/23-65535, udp/all", null)} />);
    const badge = screen.getByText("internet-exposed");
    expect(badge.closest("[title]")?.getAttribute("title")).toContain("tcp/0-21, tcp/23-65535, udp/all");
    expect(screen.queryByText(/management port open/)).not.toBeInTheDocument();
  });
});

// One page is drawn for whichever route is chosen. Kept from one to the next, the first
// route's pull request read as the second's, and its form recorded a decision on the second.
describe("AttackPathDetail from one route to the next", () => {
  it("leaves nothing of the first on the page of the second, and keeps the tab", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ url: "https://git.example/pull/7", files: 1 }), { status: 200 })));
    const { rerender } = render(<AttackPathDetail path={path({ id: "first" })} />);
    fireEvent.click(screen.getByRole("button", { name: "Open fix PR" }));
    expect(await screen.findByRole("link", { name: /Fix PR opened/ })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Suppress/ }));
    fireEvent.change(screen.getByLabelText("Owner (accountable)"), { target: { value: "ana" } });
    fireEvent.click(screen.getByRole("tab", { name: "Evidence" }));

    rerender(<AttackPathDetail path={path({ id: "second" })} />);
    expect(screen.queryByRole("link", { name: /Fix PR opened/ })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Open fix PR" })).toBeInTheDocument();
    expect(screen.queryByLabelText("Owner (accountable)")).not.toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Evidence" })).toHaveAttribute("aria-selected", "true");
  });
});
