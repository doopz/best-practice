# Best Practice

A growing, opinionated knowledge base of **best-practice guides and checklists** — starting with software development and expanding into other areas of work and life over time.

Each guide is self-contained, actionable, and anchored to recognised standards where they exist. The goal is not to be a link farm of articles, but a set of **practical, checkable references** you can actually work through.

---

## Why this exists

Most "best practice" advice lives scattered across blog posts, docs, and half-remembered habits. This repository collects it into one place, in a **consistent, scannable format**:

- **Actionable** — every item is something you can do, check off, or verify.
- **Justified** — each item explains *why* it matters, not just *what* to do.
- **Standards-anchored** — where an established framework exists (OWASP, NIST, CIS, etc.), guides cite it.
- **Severity-rated** — items are prioritised so you know what to do first.

---

## How it's organised

The repository is organised by **area**, then by **topic**:

```
best-practice/
├── README.md                  ← you are here
├── CONTRIBUTING.md            ← house style & how to add a guide
├── _meta/
│   └── guide-template.md      ← copy this to start a new guide
└── software-development/
    └── web-development/
        ├── php-laravel-mysql-security.md
        ├── go-postgres-security.md
        └── typescript-nextjs-security.md
```

As the project grows, new top-level areas sit alongside `software-development/` — for example `personal-finance/`, `health-and-fitness/`, `home/`, `writing/`, and so on. Each area is just a folder of guides.

### Available guides

| Area | Guide | Scope | Status |
|------|-------|-------|--------|
| Software Development → Web | [PHP, Laravel & MySQL Security](software-development/web-development/php-laravel-mysql-security.md) | 17-phase security checklist (OWASP, MITRE ATT&CK/D3FEND, Essential Eight, CIS, NIST) | ✅ Mature |
| Software Development → Web | [Go & PostgreSQL Security](software-development/web-development/go-postgres-security.md) | 15-phase security + code-quality checklist (OWASP, MITRE ATT&CK/D3FEND, Essential Eight, ASD ISM, Effective Go); simplicity-first | ✅ Mature |
| Software Development → Web | [TypeScript & Next.js Security + UX](software-development/web-development/typescript-nextjs-security.md) | 11-phase frontend security checklist plus the UX/accessibility baseline every app must have (OWASP, WCAG 2.2 AA) | ✅ Mature |

### Planned areas

These are candidate areas, not commitments — they show the intended breadth:

- **Software development** — testing, performance, API design, observability, accessibility (beyond the current security guide)
- **Personal finance** — budgeting, saving, investing fundamentals
- **Health & fitness** — sleep, nutrition, exercise basics
- **Home & maintenance** — recurring tasks, safety checks
- **Writing & communication** — clear writing, documentation, email

---

## How to use a guide

Most guides are **checklists**. Each item follows the same shape:

> **Severity icon** — short title
>
> **Why:** the reason this matters (the threat, cost, or benefit).
>
> **References:** the standards or frameworks it maps to.
>
> *(code / config examples where relevant)*
>
> - `[ ]` checkable, verifiable items

Severity legend used across guides:

`[ ]` not done · `[x]` complete · 🔴 Critical · 🟠 High · 🟡 Medium · 🟢 Low

Work top-down by severity: clear the 🔴 items first, then 🟠, and so on. You can copy a guide into your own project and tick items off as you go.

---

## Contributing

This is currently a personal project. The format and conventions that keep it consistent are documented in **[CONTRIBUTING.md](CONTRIBUTING.md)**, and there's a ready-to-copy starting point in **[_meta/guide-template.md](_meta/guide-template.md)**.

If/when this becomes public, those documents are the entry point for anyone who wants to add a guide.

---

## Status & licence

- **Visibility:** private for now; intended to be made public later.
- **Licence:** to be decided before the repository is made public.

---

*Quality over quantity. A guide is only worth adding if it's specific enough to act on.*
