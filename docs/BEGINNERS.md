# Longene-ng for beginners

No jargon assumed. If a word here is unfamiliar, it is explained the
first time it appears.

## What is this, in one sentence?

Some Windows programs only work when a special USB stick (a **dongle**)
or a piece of industrial equipment is plugged in, and they refuse to
run on Linux. Longene-ng's goal is: **plug the device into your Linux
computer, open the program, and have it work** -- without restarting
into Windows.

## The three steps (the whole product, eventually)

1. **Plug in** your dongle or device.
2. **Open** your Windows program the normal way.
3. **Work.** If something is wrong, you get a message in plain
   language that says what happened and what to try -- never just an
   error code.

That is the design goal for every feature. If a step ever needs a
manual, the step is not finished yet.

## Try it today (2 minutes, no hardware needed)

```bash
./scripts/start.sh
```

That builds everything, runs the tests, shows a pretend dongle working
step by step, and checks whether your computer is ready. Or, after
building:

```bash
./build/longenectl start   # friendly setup check + what to do next
./build/longenectl demo    # pretend dongle, explained as it goes
./build/longenectl probe   # what USB devices are plugged in?
./build/longenectl doctor  # is this computer ready? what is missing?
```

Running `longenectl` with no command at all also starts the friendly
setup -- you cannot really use it "wrong".

## Words you might see

- **Dongle** -- a USB stick that proves you own a licence for a program.
  The program asks it questions; only the real stick can answer.
  Longene-ng always uses your real dongle. It never fakes one.
- **Driver** -- the small piece of software that talks to a device.
  Your device came with a Windows driver; Longene-ng runs that same
  driver safely on Linux.
- **Wine** -- software that runs Windows programs on Linux. Longene-ng
  works with Wine and adds the missing device/driver part.
- **Tier** -- our word for "how hard is this device?" Tier 0 already
  works, Tier 2 is the normal dongle case, Tier 4 means we quietly use
  a small hidden Windows system for that one device. You do not need
  to choose; the program decides and tells you.
- **VM (virtual machine)** -- a pretend computer inside your computer.
  Only used for the hardest devices, and it opens as a normal window.

## If something goes wrong

| Message you see | What it means | What to try |
|---|---|---|
| "the device was unplugged or removed" | The dongle is not connected | Plug it in, wait a few seconds, retry |
| "the device did not answer in time" | Cable/hub problem, or device busy | Try a different USB port, avoid unpowered hubs |
| "this device does not support that request" | Program and driver disagree | Check you installed the driver that came with the device |
| A `[--]` line in `doctor` | Something optional is missing | The same line says how to fix it; most are optional |

Still stuck? Run `longenectl doctor` and include its output when you
ask for help -- it contains no personal data.

## Honest status

Longene-ng is being built now (milestones M1-M2). Today: device
detection, readiness checks, driver-folder scanning, the demo, and
(0.3.0) all the behind-the-scenes building blocks drivers rely on --
named devices, waiting safely, timers, and safe memory handling.
That completed milestone M1. Now (0.4.0) you can also install
a vendor driver folder with `longenectl install <folder>` and
see it matched to your device in `longenectl probe`. And
`longene-host load <driver.sys>` now loads a real driver file
into memory and tells you, in plain words, which Windows
functions it needs and which ones we already provide. And
`longenectl plan` tells you, for each plugged-in device,
exactly what will happen and what (if anything) you need
to do -- in plain words. You never see these
directly; they are what lets a real driver feel at home.
Running real vendor drivers is the next milestone. Nothing here can
damage your dongle or your files: devices are only ever talked to,
never reprogrammed, unless your own program asks them to.
