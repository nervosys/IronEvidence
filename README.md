# IronEvidence

Compliance evidence for the IronSecurity stack: each project's control mappings
written as [OSCAL](https://pages.nist.gov/OSCAL/), so an assessor's tooling can
read them.

**Status: early, 0.1.0.** IronEvidence models a component's control
statements and writes them as an OSCAL component definition. It reads
IronCrypto's control mappings and those of IronPrivacyGuard, IronKeys and
IronSocketLayer. IronPKI has no mappings yet. Its output validates against
NIST's OSCAL 1.1.2 component-definition JSON schema.

The IronSecurity stack is IronCrypto, IronProof, IronEvidence, IronKeys, IronPKI,
IronPrivacyGuard and IronSocketLayer. IronWall and IronFortress consume the
stack; they are not members of it.

```text
cargo install ironevidence --version 0.1.0 --locked
```

## What is here

| Item | Purpose |
| --- | --- |
| `ComponentDefinition`, `Component` | A document and the software components it describes |
| `ControlImplementation` | A component's statements against one catalog or profile |
| `Requirement` | One statement: a control, a status, a description and where the evidence is |
| `Status` | OSCAL's vocabulary (implemented, partial, planned, alternative, not-applicable) plus `Unmet`, written as `not-implemented` |
| `to_oscal_json` | Deterministic OSCAL 1.1.2 component-definition JSON |
| `ironcrypto::Controls` | Reads `ic ontology controls --json` (schema `ironcrypto-controls/1`) and turns it into a component |
| `uuid5` | Name-based identifiers, so a statement keeps its UUID across runs |

The crate forbids unsafe code and depends only on IronCrypto's `ic-json`. The
last-modified time is supplied by the caller and identifiers are derived from
names, so output is reproducible. `uuid5` contains a SHA-1, as RFC 4122
version 5 requires; it derives identifiers from public names and is not a
security function.

## IronCrypto's mappings

```text
ic ontology controls --json > controls.json
ironevidence component --ironcrypto controls.json --last-modified 2026-10-10T00:00:00Z --output ironcrypto.json
ironevidence summary --ironcrypto controls.json
```

`component` writes the OSCAL component definition; `--framework sp800-53` or
`--framework cmmc` limits it to one catalog. `summary` prints how many
statements carry each status, per catalog, as JSON. The tool fetches nothing
and does not read the clock: the timestamp is an argument, so the same input
gives the same bytes. It exits with status 2 for wrong arguments and 1 for
input it cannot read or refuses. From a checkout, run it as
`cargo run --locked -- component ...`.

### Post-quantum migration evidence

Use the `ic` binary from the build under review to record its available
algorithms, hardness assumptions, control mappings and software bill of
materials together.

```sh
ic ontology list --available --json > algorithms.json
ic ontology assumptions --json > assumptions.json
ic ontology controls --json > controls.json
ic sbom > sbom.cdx.json
ironevidence component --ironcrypto controls.json --last-modified 2026-12-02T00:00:00Z --output ironcrypto.json
```

Retain the original JSON exports with the OSCAL document. Record the source
revision, build configuration and snapshot time so the evidence can be
reproduced. Keep the deployed algorithms, affected systems, owners and
migration priorities in the system's inventory: IronEvidence describes the
library, not the system built on it.

What the OSCAL document says about the cryptographic inventory, for IronCrypto
0.4.0 (`tests/data/ironcrypto-controls-0.4.0.json` is that export):

- SC-8(1), SC-12 and CM-3(6) are `partial`, and SC-13 is `not-implemented`.
  Each keeps IronCrypto's own gap or reason. The gap in SC-8(1), SC-12 and
  SC-13 is a validation gap: IronCrypto has no CMVP certificate, and the
  control is not met in a federal system on the strength of its algorithms.
  That gap is separate from the control status, which says only what the
  library contributes.
- CM-3(6) is the library's contribution to an inventory of cryptography: the
  registry export and the CycloneDX bill of materials. IronCrypto does not
  map CM-8, so IronEvidence writes no CM-8 statement. A system's inventory of
  its own components is the operator's.
- Runtime assumption agility (`ic_fips::disable_assumption`) is not in IronCrypto
  0.4.0. IronEvidence adds a sentence to the CM-3(6) statement of any export
  that does not describe it: agility is available from the next IronCrypto
  release. The sentence is not in the export and is dropped once an export
  describes the feature itself.

The NSA press release of 2026-12-02,
["NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems"](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/),
tells National Security System owners, operators and vendors to "inventory
cryptographic dependencies, including public-key algorithms, digital
signatures, and firmware validation mechanisms". This output is not that
inventory and does not show that any system meets the release. The companion
NSA Cybersecurity Advisory, "Immediate Actions to Push Toward Post-Quantum",
is not mapped here.

<!-- TODO(advisory-csa): map the specific actions of the NSA Cybersecurity
Advisory "Immediate Actions to Push Toward Post-Quantum" (2026-12-01) once the
owner supplies the PDF. Nothing is attributed to it until then. -->

## Other projects' mappings

Every other project states its mappings in one JSON file of schema
`ironsecurity-controls/1`, described in [docs/FORMAT.md](docs/FORMAT.md), and
`--source <file>` reads it. Sources can be combined, giving one document with
a component for each:

```text
ironevidence component --ironcrypto controls.json --source ipg-controls.json     --last-modified 2026-10-10T00:00:00Z --output stack.json
```

IronPrivacyGuard ships one, `docs/controls.json` in its repository: 17 CMMC
2.0 statements (7 implemented, 9 partial, 1 not-implemented). IronKeys ships
one too: SP 800-53 SC-12 and SC-13 and CMMC SC.L2-3.13.10 and SC.L2-3.13.11,
each partial or not-implemented. IronSocketLayer ships one: SP 800-53 SC-8,
SC-8(1), SC-13 and SC-23 and CMMC SC.L2-3.13.8, 3.13.11 and 3.13.15, with
session authenticity implemented, transmission protection partial and
FIPS-validated cryptography not-implemented. IronPKI is the one project in
the stack without mappings so far. The reader is tested against IPG's file at 0.2.0, IronKeys' at
0.1.2, IronSocketLayer's at 0.5.0 and a fictional example. Writing each file is that project's maintainers'
work, because every entry is a claim the project makes about itself.

From IronCrypto 0.2.23, and unchanged in 0.3.1, this gives 12 NIST SP 800-53 statements (8 partial, 2
not-implemented, 2 not-applicable) and 7 CMMC 2.0 statements (5 partial, 1
not-implemented, 1 not-applicable). None is `implemented`. Each statement
opens with how the control bears on a library, keeps IronCrypto's gap or
reason, and names the IronCrypto version it was read from. An export that
claims FIPS validation, or is of another schema, is refused. IronCrypto's CWE
and ATT&CK mappings are not controls and are left out.

## What evidence is not

A statement is a claim by a project about itself, with the status the project
gives it. It is not an assessment. IronEvidence never upgrades a status: a
control that needs a FIPS 140-3 validated module stays unmet until a
certificate exists. IronCrypto is not CMVP validated; a validation is planned,
with no date.

## Plan

See [docs/DESIGN.md](docs/DESIGN.md) for the sources to read and the open
questions.

## Checks

```text
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
python scripts/check-first-party-only.py --all-features
```

To check output against NIST's schema (needs Python's `jsonschema`; the schema
is downloaded, not bundled):

```text
curl -sfLO https://github.com/usnistgov/OSCAL/releases/download/v1.1.2/oscal_component_schema.json
cargo run --locked --example component > component.json
python scripts/check-oscal-schema.py oscal_component_schema.json component.json
cargo run --locked -- component --ironcrypto tests/data/ironcrypto-controls-0.2.23.json --last-modified 2026-10-10T00:00:00Z --output ironcrypto.json
python scripts/check-oscal-schema.py oscal_component_schema.json ironcrypto.json
```

## Licence

AGPL-3.0-or-later; see [LICENSE](LICENSE). A commercial licence is available
from NERVOSYS: see [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).
Contributions require agreement to the [CLA](CLA.md); see
[CONTRIBUTING.md](CONTRIBUTING.md).
