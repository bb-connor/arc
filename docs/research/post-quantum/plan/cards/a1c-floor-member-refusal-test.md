# a1c: a configuration that names a deleted crypto floor is refused at load

Size XS. Steward card, 2026-12-12. Security-properties row 5.

## 1. Goal

Prove that a policy or configuration document carrying a crypto-floor member, which a1a deletes, is refused at load. It must not be ignored.

## 2. Branch

`pq/a1c`, from arc `main` right after a1a (#2064) merges. a1a is not reopened for this (lead ruling 2026-12-12).

## 3. Files

- A new test file in `crates/guards/chio-policy/tests/`, for example `retired_floor_member.rs`, holding `policy_with_a_retired_floor_member_is_refused_at_load`. A policy document that carries the deleted floor member is refused at load with an unknown-member error. The test names the member plainly.
- The a1a acceptance grep for the old floor identifiers (the section 8 grep, or a1a's script in `scripts/`) gains a path allowlist for exactly this one test file. A comment at that line gives the reason: the file proves the name is refused.

## 4. Must not change

- No loader change unless the test fails.
- If the loader accepts unknown members, the worker stops and reports. The test is not loosened. A loader that drops unknown members silently is a finding for the steward.

## 5. Acceptance

- The test passes.
- The grep stays empty everywhere except the one allowlisted file.
- A probe copy of the identifier in another file still fails the grep.

## Review bar

The property is fail-closed refusal of a downgrade knob (bar points 5 and 9), with its negative test (point 6). The allowlist is one exact path, never a directory (point 7: no illegal state is representable by accident).
