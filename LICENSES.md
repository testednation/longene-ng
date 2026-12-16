# Licensing (to be finalised before first public release)

Planned, per `docs/DESIGN.md` section 11:

- Libraries and shims: LGPL-2.1-or-later (Wine-compatible).
- Kernel module (`kernel/`): GPL-2.0.
- Tools: LGPL-2.1-or-later, or Apache-2.0/MIT if decided.

No vendor driver code, Microsoft WDK headers, or other proprietary
material may be committed to this repository. ABI headers under
`headers/` are clean-room definitions from public documentation.
