# longened — the broker daemon

`longened` is the part that stays running. Plug a dongle or
industrial device in and it says, in plain language, what will
happen with it; unplug it and it lets go cleanly. Your Windows
program under Wine talks to it over a local socket
(`/tmp/longene-broker.sock`, or `$LONGENE_BROKER_SOCKET`) — the same
socket `longenectl run` hands to Wine.

```bash
./build/longened                    # watch devices + serve the socket
./build/longened --once             # just check what's plugged in now
./build/longened --software-dongle  # no hardware? pretend dongle answers
```

What it does today:

- Watches USB devices (polls sysfs once a second; `--poll-ms` to
  change) and logs every plug/unplug with the broker's plan:
  use Linux directly, use the built-in shim, use the installed
  vendor driver, install a driver first, micro-VM, or honestly
  unsupported — never a bare error code.
- Claims each device whose vendor driver is installed, so nothing
  else grabs it, heartbeats the claim while the device is present,
  and releases it the moment the device is unplugged. Two identical
  dongles on different ports are tracked as distinct devices.
- Serves the Wine-client IPC socket (mode 0600, one program at a
  time). With `--software-dongle`, the synthetic dongle answers
  (`\\.\SyntheticDongle`, serial + echo) so the whole path can be
  tried with no hardware. It is Longene's own test device only —
  it cannot satisfy any real program's licence check.
- Without a hosted driver answering yet, a program that opens a
  device gets a plain-language explanation of what the daemon can
  see and what to do next, instead of silence or a hang.
- Ctrl-C / SIGTERM stops it cleanly and removes the socket.

Honest limits: starting a sandboxed vendor-driver process per
claimed device (host supervision) is the next step, so a real
dongle is watched, planned, and claimed today but not yet answered
for. Device polling pauses while one program is connected.
