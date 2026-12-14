// cryptop's Zeek FFI shim: the only C++ in the tree.
//
// Runs Zeek's core (setup + run_loop + cleanup) on a dedicated thread with
// its built-in AF_PACKET packet source, and intercepts ssl.log records
// through the plugin log-write hook before any writer sees them. Records
// cross to Rust as flat binary blobs through a bounded queue; nothing is
// ever written to disk.
//
// C ABI (declared in ../ffi.rs):
//   int32_t  cryptop_zeek_start(const CryptopZeekConfig*)
//   int32_t  cryptop_zeek_drain(uint8_t* buf, int32_t cap)  -> bytes copied
//   void     cryptop_zeek_stop(void)
//   int32_t  cryptop_zeek_status(void)                      -> Status code
//   void     cryptop_zeek_error(char* buf, int32_t cap)
//   uint64_t cryptop_zeek_dropped(void)
//   uint64_t cryptop_zeek_records_total(void)  (stats feature)
//
// Thread contract: only the zeek thread may touch zeek globals after start.
// stop() is a flag; a registered no-count IOSource on the zeek thread sees
// it and empties the source list, which ends run_loop() without calling
// zeek_terminate_loop() (that one would exit() the whole process).

#include <array>
#include <atomic>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/eventfd.h>
#endif
#ifdef __APPLE__
#include <mach-o/dyld.h>
#else
#include <net/ethernet.h> // ETH_P_ALL
#endif

#include "zeek/DNS_Mgr.h"
#include "zeek/RunState.h"
#include "zeek/iosource/Manager.h"
#include "zeek/logging/WriterBackend.h"
#include "zeek/plugin/Plugin.h"
#include "zeek/zeek-setup.h"

namespace cryptop {

// Record queue: serialized ssl.log records, drop-oldest under load.
struct RecordQueue {
    std::mutex mutex;
    std::deque<std::vector<uint8_t>> records;
    // Zeek flushes ssl.log lines in bursts far larger than a poll gap at
    // high load; 64k records (~7 MB at ~100 B each) absorbs the burst.
    size_t capacity = 65536;
    std::atomic<uint64_t> dropped{0};
    // Records that ever entered the queue; the stats feature
    // (cryptop_zeek_records_total) reads its delta as ingest throughput.
    std::atomic<uint64_t> total{0};

    void push(std::vector<uint8_t> record) {
        std::lock_guard<std::mutex> lock(mutex);
        if (records.size() >= capacity) {
            records.pop_front();
            dropped.fetch_add(1, std::memory_order_relaxed);
        }
        records.push_back(std::move(record));
        total.fetch_add(1, std::memory_order_relaxed);
    }

    bool pop(uint8_t* buf, int32_t cap, int32_t* len) {
        std::lock_guard<std::mutex> lock(mutex);
        if (records.empty())
            return false;
        auto record = std::move(records.front());
        records.pop_front();
        if (static_cast<size_t>(cap) < record.size()) {
            // Cannot happen in practice (records are ~100 bytes); drop it.
            dropped.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        std::memcpy(buf, record.data(), record.size());
        *len = static_cast<int32_t>(record.size());
        return true;
    }
};

// Lifecycle status.
enum Status : int32_t {
    STARTING = 0,
    RUNNING = 1,
    FAILED = 2,
    STOPPED = 3,
};

struct Globals {
    RecordQueue queue;
    std::atomic<int32_t> status{STARTING};
    std::atomic<bool> stop{false};
    // Eventfd that makes the kevent loop wake on stop, linux only. The
    // flag alone is not enough: the control source is only processed
    // when the iosource poll TIMES OUT QUIETLY, and on a busy interface
    // the packet fd keeps waking it first — stop() then never runs and
    // the join in cryptop_zeek_stop hangs forever.
    std::atomic<int> stop_efd{-1};
    std::mutex error_mutex;
    std::string error;
    std::optional<std::thread> thread;

    void set_error(std::string message) {
        std::lock_guard<std::mutex> lock(error_mutex);
        error = std::move(message);
    }
};

Globals& globals() {
    static Globals g;
    return g;
}

// Bounded control source: sees stop requests from the zeek thread,
// either via its eventfd (data-ready in the poll, instant) or via the
// 0.1 s timeout (quiet interface fallback).
class ControlSource : public zeek::iosource::IOSource {
public:
    ControlSource() : zeek::iosource::IOSource(true) {}

    const char* Tag() override { return "CryptopControlSource"; }

    double GetNextTimeout() override { return 0.1; }
    void Process() override { check_stop(); }
    void ProcessFd(int fd, int flags) override {
#ifdef __linux__
        // Drain the eventfd so the next stop() can write to it again.
        uint64_t n = 0;
        ssize_t r;
        do {
            r = ::read(globals().stop_efd.load(std::memory_order_relaxed), &n, sizeof n);
        } while (r == (ssize_t) sizeof n);
#else
        (void) fd;
        (void) flags;
#endif
        check_stop();
    }

private:
    void check_stop() {
        if (globals().stop.load(std::memory_order_relaxed))
            zeek::iosource_mgr->Terminate();
    }
};

std::vector<uint8_t> serialize(const zeek::threading::Field* const* fields,
                               zeek::threading::Value** vals, int num_fields) {
    // v2 layout, little-endian:
    //   u8 magic 0xC1 | u8 flags (bit0 resumed, bit1 established) | f64 ts
    //   | u16+bytes orig_h | u16+bytes server_name | u16+bytes version
    //   | u16+bytes cipher | u16+bytes curve
    struct StrOut {
        bool set = false;
        std::string text;
    };
    double ts = 0.0;
    bool have_ts = false;
    uint8_t flags = 0;
    StrOut orig_h, server_name, version, cipher, curve;

    auto store_string = [](StrOut& out, zeek::threading::Value* v) {
        out.set = true;
        if (v && v->present && v->val.string_val.data && v->val.string_val.length > 0)
            out.text.assign(v->val.string_val.data,
                            static_cast<size_t>(v->val.string_val.length));
    };

    for (int i = 0; i < num_fields; ++i) {
        const auto* field = fields[i];
        auto* v = vals[i];
        if (! field)
            continue;
        const char* name = field->name;
        if (! name)
            continue;
        if (std::strcmp(name, "ts") == 0) {
            if (v && v->present && v->type == zeek::TYPE_TIME) {
                ts = v->val.double_val;
                have_ts = true;
            }
        } else if (std::strcmp(name, "id.orig_h") == 0) {
            // Addresses arrive as TYPE_ADDR (addr_val), not rendered
            // text; render with inet_ntop like the SSH path.
            if (v && v->present && v->type == zeek::TYPE_ADDR) {
                const auto& addr = v->val.addr_val;
                char buf[INET6_ADDRSTRLEN];
                if (addr.family == ::IPv4)
                    inet_ntop(AF_INET, &addr.in.in4, buf, sizeof(buf));
                else
                    inet_ntop(AF_INET6, &addr.in.in6, buf, sizeof(buf));
                orig_h.set = true;
                orig_h.text.assign(buf);
            } else {
                store_string(orig_h, v);
            }
        } else if (std::strcmp(name, "server_name") == 0) {
            store_string(server_name, v);
        } else if (std::strcmp(name, "version") == 0) {
            store_string(version, v);
        } else if (std::strcmp(name, "cipher") == 0) {
            store_string(cipher, v);
        } else if (std::strcmp(name, "curve") == 0) {
            store_string(curve, v);
        } else if (std::strcmp(name, "resumed") == 0) {
            if (v && v->present && v->val.int_val)
                flags |= 0x01;
        } else if (std::strcmp(name, "established") == 0) {
            if (v && v->present && v->val.int_val)
                flags |= 0x02;
        }
    }

    if (! have_ts)
        return {};

    std::vector<uint8_t> out;
    out.reserve(19 + orig_h.text.size() + server_name.text.size() +
                version.text.size() + cipher.text.size() + curve.text.size());
    auto push_u16 = [&out](uint16_t value) {
        out.push_back(static_cast<uint8_t>(value & 0xFF));
        out.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
    };
    auto push_str = [&out, &push_u16](const StrOut& s) {
        push_u16(static_cast<uint16_t>(s.text.size()));
        out.insert(out.end(), s.text.begin(), s.text.end());
    };

    out.push_back(0xC1);
    out.push_back(flags);
    const auto* ts_bytes = reinterpret_cast<const uint8_t*>(&ts);
    out.insert(out.end(), ts_bytes, ts_bytes + sizeof(ts));
    push_str(orig_h);
    push_str(server_name);
    push_str(version);
    push_str(cipher);
    push_str(curve);
    return out;
}

// v2 ssh record, little-endian:
//   u8 magic 0xC2 | u8 flags (bit0 auth_success) | f64 ts
//   | u16 auth_attempts
//   | u16+bytes orig_h | u16+bytes host | u16+bytes kex
//   | u16+bytes cipher | u16+bytes mac
//   | u16+bytes compression | u16+bytes direction | u16+bytes client
//   | u16+bytes server | u16+bytes host_key_alg
//   | u16+bytes host_key_fingerprint
std::vector<uint8_t> serialize_ssh(const zeek::threading::Field* const* fields,
                                   zeek::threading::Value** vals, int num_fields) {
    struct StrOut {
        bool set = false;
        std::string text;
    };
    double ts = 0.0;
    bool have_ts = false;
    uint8_t flags = 0;
    uint16_t attempts = 0;
    StrOut orig_h, host, kex, cipher, mac, compression, direction, client,
        server, host_key_alg, host_key_fp;

    auto store_string = [](StrOut& out, zeek::threading::Value* v) {
        out.set = true;
        if (v && v->present && v->val.string_val.data && v->val.string_val.length > 0)
            out.text.assign(v->val.string_val.data,
                            static_cast<size_t>(v->val.string_val.length));
    };

    for (int i = 0; i < num_fields; ++i) {
        const auto* field = fields[i];
        auto* v = vals[i];
        if (! field || ! field->name)
            continue;
        const char* name = field->name;
        if (std::strcmp(name, "ts") == 0) {
            if (v && v->present && v->type == zeek::TYPE_TIME) {
                ts = v->val.double_val;
                have_ts = true;
            }
        } else if (std::strcmp(name, "id.orig_h") == 0) {
            if (v && v->present && v->type == zeek::TYPE_ADDR) {
                const auto& addr = v->val.addr_val;
                char buf[INET6_ADDRSTRLEN];
                if (addr.family == ::IPv4)
                    inet_ntop(AF_INET, &addr.in.in4, buf, sizeof(buf));
                else
                    inet_ntop(AF_INET6, &addr.in.in6, buf, sizeof(buf));
                orig_h.set = true;
                orig_h.text.assign(buf);
            } else {
                store_string(orig_h, v);
            }
        } else if (std::strcmp(name, "id.resp_h") == 0) {
            // Addresses arrive as TYPE_ADDR (addr_val), not rendered text.
            if (v && v->present && v->type == zeek::TYPE_ADDR) {
                const auto& addr = v->val.addr_val;
                char buf[INET6_ADDRSTRLEN];
                // IPFamily lives in the global namespace (net_util.h).
                if (addr.family == ::IPv4)
                    inet_ntop(AF_INET, &addr.in.in4, buf, sizeof(buf));
                else
                    inet_ntop(AF_INET6, &addr.in.in6, buf, sizeof(buf));
                host.set = true;
                host.text.assign(buf);
            } else {
                store_string(host, v);
            }
        } else if (std::strcmp(name, "kex_alg") == 0) {
            store_string(kex, v);
        } else if (std::strcmp(name, "cipher_alg") == 0) {
            store_string(cipher, v);
        } else if (std::strcmp(name, "mac_alg") == 0) {
            store_string(mac, v);
        } else if (std::strcmp(name, "compression_alg") == 0) {
            store_string(compression, v);
        } else if (std::strcmp(name, "direction") == 0) {
            store_string(direction, v);
        } else if (std::strcmp(name, "client") == 0) {
            store_string(client, v);
        } else if (std::strcmp(name, "server") == 0) {
            store_string(server, v);
        } else if (std::strcmp(name, "host_key_alg") == 0) {
            store_string(host_key_alg, v);
        } else if (std::strcmp(name, "host_key_fingerprint") == 0) {
            store_string(host_key_fp, v);
        } else if (std::strcmp(name, "auth_success") == 0) {
            if (v && v->present && v->val.int_val)
                flags |= 0x01;
        } else if (std::strcmp(name, "auth_attempts") == 0) {
            if (v && v->present && v->type == zeek::TYPE_COUNT)
                attempts = static_cast<uint16_t>(v->val.uint_val);
        }
    }

    if (! have_ts)
        return {};

    std::vector<uint8_t> out;
    out.reserve(34 + 2 * (orig_h.text.size() + host.text.size() + kex.text.size() +
                          cipher.text.size() + mac.text.size() + compression.text.size() +
                          direction.text.size() + client.text.size() + server.text.size() +
                          host_key_alg.text.size() + host_key_fp.text.size()));
    auto push_u16 = [&out](uint16_t value) {
        out.push_back(static_cast<uint8_t>(value & 0xFF));
        out.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
    };
    auto push_str = [&out, &push_u16](const StrOut& s) {
        push_u16(static_cast<uint16_t>(s.text.size()));
        out.insert(out.end(), s.text.begin(), s.text.end());
    };

    out.push_back(0xC2);
    out.push_back(flags);
    const auto* ts_bytes = reinterpret_cast<const uint8_t*>(&ts);
    out.insert(out.end(), ts_bytes, ts_bytes + sizeof(ts));
    push_u16(attempts);
    push_str(orig_h);
    push_str(host);
    push_str(kex);
    push_str(cipher);
    push_str(mac);
    push_str(compression);
    push_str(direction);
    push_str(client);
    push_str(server);
    push_str(host_key_alg);
    push_str(host_key_fp);
    return out;
}

class ZkShimPlugin : public zeek::plugin::Plugin {
public:
    zeek::plugin::Configuration Configure() override {
        zeek::plugin::Configuration config;
        config.name = "Cryptop::Shim";
        config.description = "In-process ssl.log record interception for cryptop";
        return config;
    }

    void InitPostScript() override {
        // Runs on the zeek thread during setup(); safe to touch globals here.
        static ControlSource* control = new ControlSource();
        zeek::iosource_mgr->Register(control, true /* dont_count */, false /* not managed */);
#ifdef __linux__
        // A real fd in the kevent set: stop() writes to it and the poll
        // wakes immediately, whatever the packet traffic is doing.
        int efd = ::eventfd(0, EFD_NONBLOCK);
        if (efd >= 0) {
            globals().stop_efd.store(efd, std::memory_order_relaxed);
            if (! zeek::iosource_mgr->RegisterFd(efd, control, zeek::iosource::IOSource::READ))
                zeek::reporter->InternalWarning("cryptop: control eventfd registration failed");
        }
#endif
        EnableHook(zeek::plugin::HOOK_LOG_WRITE);
    }

    bool HookLogWrite(const std::string& writer, const std::string& filter,
                      const zeek::logging::WriterBackend::WriterInfo& info, int num_fields,
                      const zeek::threading::Field* const* fields,
                      zeek::threading::Value** vals) override {
        // CRYPTOPI_TRACE keeps the pty clean while CRYPTOPI_DEBUG only
        // switches the capture source and leaves the default writers on.
        if (getenv("CRYPTOPI_TRACE"))
            fprintf(stderr, "[dbg] HookLogWrite writer=%s path=%s fields=%d\n",
                    writer.c_str(), info.path ? info.path : "(null)", num_fields);
        if (! info.path)
            return true; // fall through (default writer discards it)
        const bool ssl = std::strcmp(info.path, "ssl") == 0;
        const bool ssh = std::strcmp(info.path, "ssh") == 0;
        if (! ssl && ! ssh)
            return true; // other streams: fall through (default writer discards them)
        auto record = ssl ? serialize(fields, vals, num_fields)
                          : serialize_ssh(fields, vals, num_fields);
        if (! record.empty())
            globals().queue.push(std::move(record));
        // Debug mode keeps the default writers so ssl.log/ssh.log land on
        // disk for inspection; release mode suppresses them entirely.
        return getenv("CRYPTOPI_DEBUG") != nullptr;
    }
};

// Static plugin: the Plugin base constructor self-registers with the
// plugin manager at process start.
ZkShimPlugin g_plugin;

void thread_main(const std::string& iface, const std::optional<std::string>& bpf_filter,
                 const std::string& scripts_dir) {
    std::string zeek_path = scripts_dir + ":" + scripts_dir + "/policy:" + scripts_dir +
                            "/site:" + scripts_dir + "/builtin-plugins";
    setenv("ZEEKPATH", zeek_path.c_str(), 1);

    // Zeek resolves argv[0] (via PATH) to find its own installation; a bare
    // name fails whenever the binary is not on PATH.
    std::array<char, PATH_MAX> exe_buf{};
    std::string arg0 = "cryptop";
#ifdef __APPLE__
    uint32_t len = sizeof exe_buf;
    if (_NSGetExecutablePath(exe_buf.data(), &len) == 0)
        arg0 = exe_buf.data();
#else
    ssize_t len = readlink("/proc/self/exe", exe_buf.data(), exe_buf.size() - 1);
    if (len > 0)
        arg0.assign(exe_buf.data(), len);
#endif
    char* argv[2] = {arg0.data(), nullptr};

    zeek::Options options;
    // AF_PACKET is zeek's Linux packet source; other platforms use the
    // libpcap source (macOS: BPF behind it). Diagnostics default to the
    // plain libpcap source to compare against af_packet.
    options.interface = getenv("CRYPTOPI_DEBUG")
        ? iface
#if defined(__linux__)
        : "af_packet::" + iface;
#else
        : iface;
#endif
    if (bpf_filter)
        options.pcap_filter = bpf_filter;
    options.scripts_to_load = {"local.zeek"};
    // With CRYPTOPI_DEBUG set, leave the default writer in place so zeek
    // writes real log files into the working directory (diagnostics only).
    if (! getenv("CRYPTOPI_DEBUG"))
        options.script_options_to_set.emplace_back("Log::default_writer=Log::WRITER_NONE");
    for (const char* option : {"Reporter::info_to_stderr=F", "Reporter::warnings_to_stderr=F",
                               "Reporter::errors_to_stderr=T"})
        options.script_options_to_set.emplace_back(option);
    options.dns_mode = zeek::detail::DNS_MgrMode::DNS_FAKE;
    options.ignore_checksums = true;

    auto result = zeek::detail::setup(1, argv, &options);
    if (result.code != 0) {
        globals().status.store(FAILED, std::memory_order_relaxed);
        globals().set_error("zeek setup failed");
        return;
    }

    globals().status.store(RUNNING, std::memory_order_relaxed);
    zeek::run_state::detail::run_loop();
    zeek::detail::cleanup(true);
    globals().status.store(STOPPED, std::memory_order_relaxed);
}

} // namespace cryptop

extern "C" {

struct CryptopZeekConfig {
    const char* interface;
    const char* bpf_filter;  // optional, may be null
    const char* scripts_dir; // Zeek's share/zeek tree
};

int32_t cryptop_zeek_start(const CryptopZeekConfig* cfg) {
    if (! cfg || ! cfg->interface || ! cfg->scripts_dir)
        return -1;
    if (cryptop::globals().thread.has_value())
        return -2; // one sensor per process: zeek globals do not survive cleanup
    cryptop::globals().stop.store(false, std::memory_order_relaxed);
    cryptop::globals().status.store(cryptop::STARTING, std::memory_order_relaxed);
    std::string iface = cfg->interface;
    std::string scripts = cfg->scripts_dir;
    std::optional<std::string> bpf;
    if (cfg->bpf_filter)
        bpf = cfg->bpf_filter;
    cryptop::globals().thread.emplace([iface, bpf, scripts]() {
        cryptop::thread_main(iface, bpf, scripts);
    });
    return 0;
}

int32_t cryptop_zeek_drain(uint8_t* buf, int32_t cap) {
    int32_t offset = 0;
    while (offset < cap) {
        int32_t len = 0;
        if (! cryptop::globals().queue.pop(buf + offset, cap - offset, &len))
            break;
        offset += len;
    }
    return offset;
}

void cryptop_zeek_stop(void) {
    cryptop::globals().stop.store(true, std::memory_order_relaxed);
#ifdef __linux__
    // Wake the kevent loop even while packet data keeps arriving.
    int efd = cryptop::globals().stop_efd.load(std::memory_order_relaxed);
    if (efd >= 0) {
        uint64_t one = 1;
        ssize_t r;
        do {
            r = ::write(efd, &one, sizeof one);
        } while (r == -1 && errno == EINTR);
    }
#endif
    if (cryptop::globals().thread.has_value()) {
        cryptop::globals().thread->join();
        cryptop::globals().thread.reset();
    }
#ifdef __linux__
    efd = cryptop::globals().stop_efd.load(std::memory_order_relaxed);
    if (efd >= 0) {
        ::close(efd);
        cryptop::globals().stop_efd.store(-1, std::memory_order_relaxed);
    }
#endif
}

int32_t cryptop_zeek_status(void) {
    return cryptop::globals().status.load(std::memory_order_relaxed);
}

void cryptop_zeek_error(char* buf, int32_t cap) {
    if (! buf || cap <= 0)
        return;
    std::lock_guard<std::mutex> lock(cryptop::globals().error_mutex);
    std::strncpy(buf, cryptop::globals().error.c_str(), static_cast<size_t>(cap - 1));
    buf[cap - 1] = '\0';
}

uint64_t cryptop_zeek_dropped(void) {
    return cryptop::globals().queue.dropped.load(std::memory_order_relaxed);
}
uint64_t cryptop_zeek_records_total(void) {
    return cryptop::globals().queue.total.load(std::memory_order_relaxed);
}

// Privilege probe: open a raw capture device, closed immediately. Called
// from Rust before start() so a missing capability is a clean error instead
// of Zeek's process-exiting FatalError inside the sensor thread.
int32_t cryptop_probe_socket(void) {
#if defined(__linux__)
    // AF_PACKET raw socket; a missing CAP_NET_RAW shows up as EPERM.
    int fd = ::socket(AF_PACKET, SOCK_RAW, ::htons(ETH_P_ALL));
    return fd;
#elif defined(__APPLE__)
    // BPF devices back libpcap on macOS; opening one needs root or access
    // to /dev/bpf* (Dev Tools Security membership).
    for (int i = 0; i < 32; ++i) {
        char dev[16];
        std::snprintf(dev, sizeof dev, "/dev/bpf%d", i);
        int fd = ::open(dev, O_RDWR);
        if (fd >= 0)
            return fd;
    }
    return -1;
#else
    return -1;
#endif
}

int32_t cryptop_probe_close(int32_t fd) {
    return ::close(fd);
}

} // extern "C"
