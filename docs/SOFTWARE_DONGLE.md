# Trying Longene-ng with a software dongle (no hardware)

No dongle handy? You can still try the whole path with Longene's
own **software dongle** — a pretend device that lives in a process
instead of on your USB bus.

```sh
longenectl software-dongle          # plug the pretend dongle in
# in another terminal:
longenectl software-dongle --selftest   # prove the path works
```

What it proves, end to end, with zero hardware:

1. The Wine-side client connects over the broker socket.
2. A program opens `\\.\SyntheticDongle` by its friendly name.
3. Requests (IOCTLs) travel IPC → IRP engine → driver and back:
   "which dongle is this?" answers a serial, an echo check
   round-trips intact.
4. Unplugging mid-work fails cleanly with a plain-language
   message, never a crash.

## What it is not

The software dongle speaks **only Longene's own synthetic
protocol**. It is not an emulation of any vendor licence product
(HASP/Sentinel, CodeMeter, FlexNet, …), it holds no vendor keys,
and it cannot satisfy a real program's licence check. That is by
design: Longene-ng never emulates dongles or synthesises licence
responses.

For a real program whose dongle you don't have at hand, the
legitimate options are:

- Plug the physical dongle in when you have it — that is the
  Tier 2 path Longene-ng is built for.
- Ask the vendor about a **software licence** or network licence
  server; many dongle vendors offer one, and it usually runs
  under Wine with no driver work at all.
- Use the vendor's trial/demo mode, if one exists.

When you do have the dongle and its vendor driver folder:
`longenectl install <folder>`, then `longenectl plan`, then
`longenectl run <program.exe>`.
