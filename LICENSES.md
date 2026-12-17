# Licensing

Longene-ng is free software, finalised 2026-12-17 (2.3.0):

- Libraries, shims, tools, broker, host and Wine client:
  **LGPL-2.1-or-later** (Wine-compatible). Full text:
  `COPYING.LGPL-2.1`.
- Kernel module (`kernel/`): **GPL-2.0**. Full text:
  `COPYING.GPL-2.0`.
- Documentation: same terms as the code it describes.

SPDX identifiers: `LGPL-2.1-or-later` and `GPL-2.0-only` for the
kernel module.

No vendor driver code, Microsoft WDK headers, or other proprietary
material may be committed to this repository. ABI headers under
`headers/` are clean-room definitions from public documentation.
Vendor `.sys` files you install stay yours/your vendor's; Longene-ng
only hosts them, it does not relicense them.
