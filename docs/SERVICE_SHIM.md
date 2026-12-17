# Service shim: Sentinel/CodeMeter-style dongles

Some dongle families are not just a driver. The application talks
to a Windows licence **service**, and the service talks to the
dongle:

| Family | Service | Default port |
|---|---|---|
| Thales Sentinel/HASP/LDK | `hasplms` (Sentinel LDK License Manager) | TCP 1947 |
| WIBU CodeMeter | CodeMeter License Server | TCP 22350 |
| KEYLOK network mode | `klserver` | (network mode only) |
| SenseShield Virbox | Virbox License Service | — |

## What the shim provides

`longenectl service-shim` is the plumbing layer for that shape:

- an SCM-like registry of known licence services
  (`longenectl service-shim --list`),
- a localhost-only TCP endpoint per service,
- stream forwarding to a handler: hosted driver, vendor service
  binary under Wine, or the Tier 4 micro-VM,
- plain-language status and errors for beginners.

```sh
longenectl service-shim --list
longenectl service-shim --selftest
```

The self-test runs a synthetic licence service backed by the
software dongle: a TCP client asks `SERIAL`, the shim forwards
through the dongle path, and the serial comes back. That proves
the plumbing end to end with no hardware.

## What it deliberately does not do

- It does not implement vendor licence protocols.
- It does not synthesise or replay licence responses.
- It does not replace the vendor service: a real Sentinel or
  CodeMeter setup still needs the vendor's own service answering,
  with the real dongle plugged in — hosted under Wine where that
  works, or in the Tier 4 micro-VM where it does not.

The shim exists so that when a vendor service *can* run (Wine or
VM), applications find it at the expected place, and so Longene-ng
can supervise it like Windows SCM would: start, stop, status,
restart on crash, and a clear message when the dongle is missing.
