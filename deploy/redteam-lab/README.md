# Red-team calibration lab (specification)

This directory is a **specification, not runnable Terraform**. It describes the
randomized AWS environment that would settle the last calibration question the project
cannot answer for free. There is no `main.tf`, and `variables.tf.example` provisions
nothing - it is named that way so nobody mistakes it for infrastructure. Nothing in this
repository touches AWS on its own.

## Read this first: most of it is already free

When this was written, the premise was that refuting the engine required standing up
deliberately vulnerable environments. That turned out to be mostly wrong. AWS's own
policy evaluator, `iam:SimulatePrincipalPolicy`, is a **dry run**: it answers "would this
be allowed" while applying the SCPs and permission boundaries, and naming the condition
keys, that the engine's own reader skips - for free, creating nothing, with no exploitable
infrastructure anywhere. Two of the axes below already have working labs that cost
nothing, and one of them found a real bug.

So the honest status of the seven randomization axes is:

| Axis | Status | How |
|---|---|---|
| Subnet placement (public/private) | **covered, free** | `make reachability-lab-aws` - two instances behind the *same* open security group, only the routed one is flagged. Its first form passed on a real account. |
| Permission boundary | **covered, free** | `make boundary-lab-aws` - this is the one that produced the engine's first genuine false positive; the engine now evaluates boundaries and the lab is its regression test. |
| Real privesc primitive | **covered, free** | `make redteam-aws` - the oracle answers both ways, so precision over escalation claims is an uncensored measurement. |
| Resource scoping (`*` / single) | **covered, free** | `perspectivegraph redteam -principal <arn> -resource <arn>` puts the question to AWS over one resource instead of `*`. Without it a resource-scoped grant answers `implicitDeny` and is indistinguishable from no grant, so `-compare` reports the engine's `resource_scoped` claim as *unsettled* rather than refuting a question nobody asked. |
| Condition keys | **half covered, free** | The oracle no longer mistakes them for refusals: an `implicitDeny` carrying `MissingContextValues` is reported as unsettled, names the keys, and is excluded from the calibration set. *Settling* one - passing `--context-entries` - is deliberately not built: whether an `aws:SourceIp` or MFA condition holds is a fact about the attacker, not a judgement the oracle should make for you. The one exception is `iam:PassedToService`, whose value the technique decides: there the oracle asks again with it. |
| SCP on the OU | **blocked on cost, not on code** | Requires AWS Organizations. Enabling it on a free-tier account forfeits the credits immediately, so this waits for an account where that does not matter. |
| IMDS posture (v1/v2) | **genuinely needs this lab** | Distinguishing p≈0.9 from p≈0.6 on the ASSUMES hop needs a real instance and a real SSRF. No API can settle "did the attacker get code execution". |

That last row is the whole remaining justification for building this. It is also the hop
that makes path *scores* uncalibratable by the oracle alone: most internet-origin paths
contain it, so those paths can be refuted but never confirmed, and a calibration set
built from them is censored. See the guard in
[`internal/redteam`](../../backend/internal/redteam) (`CalibrationGrade`).

## What the lab would do

Stand up one labelled environment per apply, randomized on the axes above, whose ground
truth the engine cannot see. The engine scores the paths, the attempt is made for real,
and the outcome pairs a prediction with reality:

![One turn of the lab, a loop of six steps: a randomized lab is set up; the engine scores its paths; the scores are registered; some of the paths are attempted; the outcomes are recorded; the calibration is reported. Fixes then go into the engine, and a new lab is set up. The engine does the scoring, the recording and the report today; the lab, the registration and the attempts are only specified.](../../docs/diagrams/calibration-lab.svg)

`variables.tf.example` declares the knobs. A real build would add `main.tf` (the VPC,
EC2 and IAM they parameterize) and `outputs.tf` (the ground-truth manifest: which paths
*should* be exploitable given the randomized reality, plus the ingest bundle, so a run
is self-describing).

## The measurement protocol

A lab that only confirms what the engine already believes measures nothing. These rules
are fixed before the first apply, so that neither the sample nor the predictions can be
bent to the result afterwards.

**Predictions are registered before any attempt.** For each apply, the engine's output is
committed - signed and timestamped - before anyone touches the environment: every path with
its score and its 90% interval, and alongside it the routes the ground-truth manifest knows
of that the engine did not report. Outcomes are recorded against that frozen file. (The
engine stores an outcome with the score its path has at that moment; matching it to the
file is not built.) A prediction is never edited after an attempt; a bug found during the
attempts is fixed in the engine and scored on the next apply, not on this one.

**Paths are drawn from every score band, not the likeliest.** The attempts are a stratified
sample over the five bands of the reliability diagram, including low-scored paths and the
routes the engine missed. Testing only the confident predictions would make a self-assured
model look calibrated, because its confident predictions would be the only ones checked. The
Accuracy page's *test first* marker already picks one route per band, the one with the
widest interval.

**What counts as an outcome.** A path is *confirmed* only if every hop is achieved in order,
from the entry to the asset. It is *refuted* if a hop is attempted the way the path describes
and fails. It is *unsettled* if a hop cannot be attempted at all - an exploit the lab does not
contain. Only confirmed and refuted outcomes enter the calibration; unsettled ones are counted
and reported, because a set that silently drops the hard cases flatters the model. The verdict
of each hop is recorded too, so a bias can be traced to the kind of evidence behind a hop.

**How many.** At least 40 settled outcomes, at least 10 of them confirmed and 10 refuted. The
engine's own floors are lower, and are floors against fitting noise rather than targets: it
gives no calibration verdict below 8 settled outcomes, no discrimination (AUC) verdict below
10 per class, no advice to correct the scores per provenance below 30, and below 20 it tests
both recalibrations, the isotonic one and the one per provenance, by leaving out one outcome at
a time. If a lab yields fewer outcomes than planned, the report says so rather than stretching
them.

**Corrections are graded out of sample.** A correction fitted on outcomes - per provenance,
isotonic or Platt - is evaluated only on outcomes it was not fitted to.

**What is reported.** Brier score, ECE and AUC, each with its interval, and the reliability
diagram, together with the scenarios, the registered predictions and the outcomes, published
as a benchmark any attack-path tool can be graded against. The report also says which attacker
the outcomes are evidence for: a lab attempt is one operator with full knowledge of the
environment, not the commodity, criminal or APT profile mix the engine scores.

**How the hops are attempted.** Entry hops directly - an SSRF against the instance metadata
service, under IMDSv1 and under IMDSv2, a service with a known exploit. IAM stages with Pacu,
whose modules perform the escalation the engine names. Anything a dry run can settle is
settled by `iam:SimulatePrincipalPolicy` instead, as the free labs do.

## Safety rails (non-negotiable, if it is ever built)

- **Dedicated, disposable account only.** This lab exists to stand up genuinely
  exploitable infrastructure. It must never run near anything real. Use an account with
  a hard budget alarm and nothing else in it.
- **Only what you own, within AWS's rules.** Attempts target only the lab's own account,
  within AWS's penetration-testing policy for the services involved. Denial of service,
  real or simulated, is never attempted, and command-and-control is out of scope.
- **Destroy immediately.** Labs are ephemeral; leaving one running is both cost and
  exposure. Note that unlike the free labs, this one runs compute and is **not** free.
- **Prefer the dry run.** Anything settleable with `iam:SimulatePrincipalPolicy` should
  be settled that way, as the existing labs do. Real exploitation is the last resort,
  reserved for the one axis that requires it.
- **Distribution shift is a known limitation.** A calibration fitted on synthetic labs
  may not transfer to a real estate. Read the *per-score-bucket* reliability (does "0.8"
  fire ~80% of the time?), not the marginal base rate, which is the least transferable
  part.

## Meanwhile

Every axis a dry run can reach is now covered by
[`internal/redteam`](../../backend/internal/redteam), and one of them found a real bug.
Exposure has its own referees since October 2026: `make entrypoints-lab-aws` and
`make public-access-lab-aws` put bucket policies, Block Public Access, function URLs, load
balancers and API routes to AWS's own answers - S3's verdict on a policy, and what a stranger's
request actually gets. They found four errors in released code and stopped a fifth before it
shipped. They settle whether the first hop is open, not whether an attacker who reaches it gets
code execution - which is still this lab's question.
What is left needs something no API provides: an Organization for the SCP row, and real
exploitable compute for the IMDS row - the one axis that justifies building this lab at
all. Anything a future axis *can* settle with a simulation should still be settled that
way first, the way `make boundary-lab-aws` does it: engine and AWS side by side, non-zero
exit on disagreement.
