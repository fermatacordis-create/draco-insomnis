# ADR 0016 — Guardia is renamed Vigía (naming only)

- **Status:** accepted by the owner, 2026-12-09. The editorial notes of 2.3 are added; the rename in code and screens is not implemented.
- **Scope:** the name of Draco Insomnis's integrity module, in every edition that has it. Nothing else.
- **Inputs:** the owner's plan «Draco PQC readiness» of 2026-12-09: two modules, two verbs. Post-Quantum Readiness (ADR 0015) only observes. The integrity module observes and, for some findings, contains. The new name must not blur that difference.

## 1. Context

The integrity module is called Guardia since ADR 0001. ADR 0002 gave it containment (block, quarantine, restore, delete with a copy) for some kinds of findings, and ADR 0004, 0005 and 0011 extended what it watches and how it cleans up. ADR 0006, 0008 and 0013 also refer to it. The owner wants it to be called **Vigía**.

This ADR changes **only the name**. It does not change the module's scope, permissions, capabilities or behaviour, nor the containment table of ADR 0002.

## 2. Decision

### 2.1 Definition

Vigía is the watch and integrity module of Draco Insomnis. It observes the site, detects changes, classifies findings, records evidence and alerts the operator. When the classification of a finding and the containment rules allow it, it can prevent access or execution, through quarantine or a block. Its effective behaviour is defined by ADR 0001 and ADR 0002, and by the ADRs that extended them.

«Audit only» describes Post-Quantum Readiness (ADR 0015). It describes neither Vigía nor Draco as a whole.

### 2.2 Containment

The containment capabilities remain governed by ADR 0002. This ADR neither widens nor narrows what Guardia/Vigía may act on.

### 2.3 ADR 0001 to 0015

Their original text stays as it is: the same decisions, dates and statuses. The body is not rewritten as if Vigía had existed from the start.

When this ADR is accepted, each earlier ADR that names Guardia gets an editorial note at the top, for example in ADR 0001:

> Editorial note: this module was approved under the name «Guardia». Since ADR 0016 its current name is «Vigía».

Adding the notes does not reopen the earlier ADRs.

### 2.4 Code and data

This ADR runs no migration:
- The options `draco_guardia_*` stay.
- The namespace `DracoInsomnis\Guardia` and its classes may keep their names until an implementation of the rename is approved.
- This ADR fixes the current name of the module. It does not say when the code is migrated.

### 2.5 Map

| Module | State |
|---|---|
| Vigía | exists today; its code is still called Guardia |
| ClamAV | exists today |
| Quantum Readiness | defined by ADR 0015, not implemented |
| Software inventory | a roadmap line, not a module this ADR creates |
| CVE | a roadmap line, not a module this ADR creates |

### 2.6 Interface text, when the rename is implemented

- Card title: «Vigía».
- Line under it: «Vigilancia e integridad del sitio».
- In English the proper name stays Vigía, and the short line is «Watches the site and isolates dangerous files when possible.»

These texts are not part of writing this ADR.

## 3. Consequences

- Nothing changes for users until an implementation is approved: same options, same screens, same behaviour.
- When the rename is implemented, the change covers:
  - the interface texts and translations (`languages/draco-insomnis.pot`, OPNV's copy through `scripts/sync-draco.sh`);
  - the readme and changelog, which say from that version on that Guardia is now Vigía.
- Renaming the options or the namespace, if it is ever wanted, needs its own migration with a way back. That is not decided here.

## 4. Order

1. ADR 0015 and this ADR were written and merged on 2026-12-09 (#204); this ADR was accepted the same day.
2. Quantum Readiness is not implemented, and no namespace, class or option is renamed, in this step.
3. The editorial notes in ADR 0001–0015 are added on acceptance. The interface change waits until its implementation is asked for.
