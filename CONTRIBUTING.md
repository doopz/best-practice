# Contributing & House Style

This document defines the conventions that keep every guide consistent and useful. Following it is what separates this repository from a pile of bookmarks.

> **Golden rule:** every item must be *actionable* and *justified*. If a reader can't do something with it, or doesn't understand why it matters, it doesn't belong.

---

## Adding a new guide

1. **Pick the right place.** Guides live at `area/topic/guide-name.md`. If the area doesn't exist yet, create a new top-level folder (e.g. `personal-finance/`).
2. **Copy the template.** Start from [`_meta/guide-template.md`](_meta/guide-template.md) so structure and legend are consistent.
3. **Name the file specifically.** Use lowercase kebab-case that names the *scope*, not just the category: `php-laravel-mysql-security.md`, not `security.md`. This lets an area hold several sibling guides (e.g. a security guide *and* a performance guide).
4. **Register it.** Add a row to the **Available guides** table in [`README.md`](README.md).

---

## Structure of a guide

Every guide should have:

1. **A title** (`# ...`) naming the exact scope.
2. **A short preamble** stating the frameworks/standards covered, the stack or context it assumes, and the severity legend.
3. **A table of contents** if the guide has more than a handful of sections.
4. **Sections** (`## ...`) grouping related items — "Phases", "Areas", or whatever fits the domain.
5. **Items** in the standard shape (below).
6. **An optional summary table** mapping items back to standards.
7. **A footer** with last-updated date and maintainer/contact (or `—` if not applicable).

---

## The standard item shape

Each item follows this pattern. Keep it tight; prose is the enemy of a checklist.

```markdown
### 4.1 🔴 Use parameterised queries — never string concatenation

**Why:** One-sentence (or short) explanation of the threat, cost, or benefit.
Say what goes wrong without this.

**References:** OWASP A03 · CWE-89 · (whatever standards apply)

` ` `php
// ❌ WRONG — what the mistake looks like
// ✅ CORRECT — the right way
` ` `

- [ ] A concrete, verifiable check
- [ ] Another concrete check — ideally something you can grep, run, or observe
```

### Rules for items

- **Number them** within a section (`4.1`, `4.2`) so they're easy to reference.
- **Rate severity** with exactly one icon: 🔴 Critical · 🟠 High · 🟡 Medium · 🟢 Low.
- **Always include a `Why`.** No exceptions. This is the most valuable part.
- **Cite references** when a recognised standard exists. Skip the line entirely in domains where none apply, rather than inventing one.
- **Show, don't just tell.** Where a code/config/command example clarifies the point, include a *wrong* and a *right* version.
- **Make checkboxes verifiable.** Prefer "X returns zero results" or "Y header present" over "be careful about X".

---

## Severity guidance

Rate by **impact if ignored**, not by effort:

| Icon | Level | Use when… |
|------|-------|-----------|
| 🔴 | Critical | Ignoring it causes direct, serious harm (breach, data loss, injury, major financial loss). |
| 🟠 | High | Significant risk or cost; should be done in any serious effort. |
| 🟡 | Medium | Meaningful improvement; do it once criticals/highs are handled. |
| 🟢 | Low | Polish, nice-to-have, or marginal gains. |

Order items within a section by severity where practical, so a reader working top-down handles the most important things first.

---

## Writing style

- **Second person, imperative.** "Validate all input", not "Input should be validated".
- **Concrete over abstract.** Name the tool, the command, the header, the number.
- **No filler.** Cut "it is important to note that". Just say the thing.
- **Consistent terminology** within a guide.
- **Examples should be copy-pasteable** and correct — people *will* paste them.

---

## Quality bar

Before adding or editing, ask:

- Is every item something a reader can **act on and verify**?
- Does every item explain **why**?
- Is it **specific to a real context** rather than vague generalities?
- Would someone working through it top-down end up meaningfully better off?

If yes to all four, it belongs here.
