#pragma once
// Software dongle: Longene's own synthetic test device, served over
// the Wine-client IPC socket. It exists so the whole path -- Wine
// client -> IPC -> broker routing -> IRP engine -> driver -- can be
// tried and tested with no hardware at all.
//
// It is NOT an emulation of any vendor licence product: it speaks
// only Longene's own synthetic protocol (serial + echo), answers
// only for itself, and cannot satisfy any real program's licence
// check. Real dongles must still be physically present.
#include "longene/ipc.hpp"
#include "longene/irp.hpp"
#include "longene/synthetic.hpp"
#include <filesystem>
#include <memory>
#include <string>

namespace longene {

class SoftwareDongle {
  public:
    explicit SoftwareDongle(std::string serial = "SOFT-0001");

    // Plug it in / pull it out (PnP lifecycle, like real hardware).
    NtStatus plug_in();
    NtStatus unplug();
    bool plugged_in() const { return plugged_in_; }
    const std::string& serial() const { return serial_; }
    int ioctls_seen() const { return driver_->ioctls_seen(); }

    // One IPC request in, one response out. Accepts the friendly
    // names a Windows program would use: \\.\SyntheticDongle,
    // \\.\DNG0, \Device\SyntheticDongle0.
    ipc::Response handle(const ipc::Message& message);

  private:
    std::string serial_;
    std::shared_ptr<synthetic::DongleDriver> driver_;
    IrpEngine engine_;
    bool plugged_in_ = false;
    bool open_ = false;
    std::vector<uint8_t> last_hid_report_;
};

// Serve a software dongle on a Unix socket. Blocks until
// `max_messages` requests have been answered (0 = serve forever,
// Ctrl-C to stop). Socket is created mode 0600; a stale socket file
// at the path is replaced. Returns a plain-language error, or ""
// on clean completion.
std::string serve_software_dongle(const std::filesystem::path& socket_path,
                                  SoftwareDongle& dongle,
                                  int max_messages = 0);

// Default socket path: $LONGENE_BROKER_SOCKET or /tmp/longene-broker.sock
// (the same path `longenectl run` hands to Wine).
std::filesystem::path default_broker_socket();

}  // namespace longene
