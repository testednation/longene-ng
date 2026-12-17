# Tier 4 micro-VM

For drivers that truly need a real Windows kernel (licence
services, co-installers, storage filters), Longene-ng can run a
minimal Windows guest under KVM with the device passed through.

You provide the licensed Windows ISO; Longene-ng never downloads
or activates Windows.

```sh
longenectl vm plan   --iso ~/windows.iso --disk ~/.local/share/longene-ng/vm.qcow2
longenectl vm create --iso ~/windows.iso --disk ~/.local/share/longene-ng/vm.qcow2
```

`plan` is a dry run: it shows every step and the exact commands.
`create` makes the qcow2 disk (never overwriting an existing one)
and writes `autounattend.xml` beside it, which skips setup
questions — you set the password and activate your own licence.

Then run the printed install command once. After Windows is
installed, enable Tier 4 in policy (`allow_tier4=true`) and the
daemon routes devices that need it to the micro-VM.

Still to come: automatic routing and RemoteApp presentation.
