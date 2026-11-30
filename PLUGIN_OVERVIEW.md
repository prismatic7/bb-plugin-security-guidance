# Security warnings with a verdict, not a red underline

Pattern matching catches the mistakes that get repeated: `shell=True`, `pickle.load`, `yaml.load`, TLS verification turned off, a crypto mode that should not be used. This plugin runs 25 such rules and puts a verdict in front of the agent before the code is written.

A port of the Hermes `security-guidance` plugin to BB's model.

## Tools

- `gate_check` — judge content before writing it. Returns **STOP**, **REVISE**, **PROCEED** or **PROCEED_DOCUMENTED**, with a certainty, the evidence, and the counterfactual: what would change the verdict. High-tier findings stop, exploitable sinks ask for a revision, advisory findings pass with a note. Supplying a justification turns a STOP into PROCEED_DOCUMENTED without hiding the finding.
- `security_scan` — the raw scan, one warning block per match.

## How verdicts are earned

Each rule carries a tier and a fix. Certainty is per rule: a literal match is high, while a rule that has to read a call's arguments reports medium, because its danger depends on those arguments. An unranked rule fails closed, and a test proves every rule is ranked.

## An honest limit

BB gives plugins no pre-tool-call hook, so `gate_check` is a decision the agent is asked to obtain and honour — not enforcement. Every verdict says so. The plugin warns by default, and says plainly where the seam is.
