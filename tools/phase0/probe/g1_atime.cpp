#include "phase0/probe/g1_atime.hpp"

#include <fcntl.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <print>
#include <span>
#include <string_view>
#include <vector>

#include "core/byte_cursor.hpp"
#include "core/unique_fd.hpp"
#include "phase0/attr_decoder.hpp"
#include "phase0/probe/common.hpp"

namespace {

using apfsdu::ByteCursor;
using apfsdu::UniqueFd;
using apfsdu::phase0::decode_attr_record;
using apfsdu::phase0::DecodeOptions;
using apfsdu::phase0::probe::errno_message;
using apfsdu::phase0::probe::kAttrBufSize;

bool set_and_verify_single_iopol(
    int iotype,
    int scope,
    int expected_value,
    const char* policy_name,
    const char* scope_name
) {
    errno = 0;
    if (::setiopolicy_np(iotype, scope, expected_value) != 0) {
        const int err = errno;
        std::println(
            stderr,
            "G1_ATIME_WORKER FAIL: setiopolicy_np({}, {}, {}) failed: errno={} ({})",
            policy_name,
            scope_name,
            expected_value,
            err,
            errno_message(err)
        );
        return false;
    }
    errno              = 0;
    const int readback = ::getiopolicy_np(iotype, scope);
    if (readback != expected_value) {
        const int err = errno;
        std::println(
            stderr,
            "G1_ATIME_WORKER FAIL: getiopolicy_np({}, {}) returned {} (expected {}, errno={})",
            policy_name,
            scope_name,
            readback,
            expected_value,
            err
        );
        return false;
    }
    return true;
}

bool verify_disposable_atime_target(int fd, const char* path) {
    struct statfs sfs{};
    errno = 0;
    if (::fstatfs(fd, &sfs) != 0) {
        const int err = errno;
        std::println(
            stderr,
            "G1_ATIME_WORKER FAIL: fstatfs({}) failed: errno={} ({})",
            path,
            err,
            errno_message(err)
        );
        return false;
    }
    const std::string_view mnt(static_cast<const char*>(sfs.f_mntonname));
    const bool is_nobrowse = (sfs.f_flags & MNT_DONTBROWSE) != 0;
    if (!is_nobrowse || mnt == "/" || mnt.starts_with("/System/Volumes/")) {
        std::println(
            stderr,
            "G1_ATIME_WORKER FAIL: refusing atime-default read on non-disposable mount '{}'"
            " (f_flags=0x{:08x})",
            mnt,
            sfs.f_flags
        );
        return false;
    }
    return true;
}

}  // namespace

namespace apfsdu::phase0::probe {

int run_g1_atime_worker(std::string_view mode, const char* file_path, const char* dir_path) {
    int atime_policy = 0;
    if (mode == "atime-off") {
        atime_policy = IOPOL_ATIME_UPDATES_OFF;
    } else if (mode == "atime-default") {
        atime_policy = IOPOL_ATIME_UPDATES_DEFAULT;
    } else {
        std::println(
            stderr,
            "usage: phase0_probe g1-atime-worker <atime-off|atime-default> <file_path> <dir_path>"
        );
        return 64;
    }

    // Hold materialization policy constant (OFF) across both treatments so
    // IOPOL_TYPE_VFS_ATIME_UPDATES is the sole independent variable, and set
    // both policies explicitly before any path lookup.
    if (!set_and_verify_single_iopol(
            IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
            IOPOL_SCOPE_PROCESS,
            IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
            "VFS_MATERIALIZE_DATALESS_FILES",
            "PROCESS"
        )) {
        return 1;
    }
    if (!set_and_verify_single_iopol(
            IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
            IOPOL_SCOPE_THREAD,
            IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
            "VFS_MATERIALIZE_DATALESS_FILES",
            "THREAD"
        )) {
        return 1;
    }
    if (!set_and_verify_single_iopol(
            IOPOL_TYPE_VFS_ATIME_UPDATES,
            IOPOL_SCOPE_PROCESS,
            atime_policy,
            "VFS_ATIME_UPDATES",
            "PROCESS"
        )) {
        return 1;
    }
    if (!set_and_verify_single_iopol(
            IOPOL_TYPE_VFS_ATIME_UPDATES,
            IOPOL_SCOPE_THREAD,
            atime_policy,
            "VFS_ATIME_UPDATES",
            "THREAD"
        )) {
        return 1;
    }

    // 1. Read-only file payload read (4096 bytes)
    errno = 0;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
    const UniqueFd file_fd(::open(file_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!file_fd.valid()) {
        const int err = errno;
        std::println(
            stderr,
            "G1_ATIME_WORKER FAIL: open({}) failed: errno={} ({})",
            file_path,
            err,
            errno_message(err)
        );
        return 1;
    }
    if (atime_policy == IOPOL_ATIME_UPDATES_DEFAULT
        && !verify_disposable_atime_target(file_fd.get(), file_path)) {
        return 1;
    }
    std::array<std::byte, 4096> file_buf{};
    std::size_t total_read = 0;
    while (total_read < file_buf.size()) {
        errno               = 0;
        const auto dst_span = std::span{file_buf}.subspan(total_read);
        const ssize_t n     = ::read(file_fd.get(), dst_span.data(), dst_span.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            const int err = errno;
            std::println(
                stderr,
                "G1_ATIME_WORKER FAIL: read({}) failed: errno={} ({})",
                file_path,
                err,
                errno_message(err)
            );
            return 1;
        }
        if (n == 0) {
            break;
        }
        total_read += static_cast<std::size_t>(n);
    }

    // 2. Read-only directory enumeration via getattrlistbulk to EOF
    errno = 0;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg) -- POSIX open(2)
    const UniqueFd dir_fd(::open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!dir_fd.valid()) {
        const int err = errno;
        std::println(
            stderr,
            "G1_ATIME_WORKER FAIL: open({}) failed: errno={} ({})",
            dir_path,
            err,
            errno_message(err)
        );
        return 1;
    }
    if (atime_policy == IOPOL_ATIME_UPDATES_DEFAULT
        && !verify_disposable_atime_target(dir_fd.get(), dir_path)) {
        return 1;
    }
    struct attrlist req{};
    req.bitmapcount = ATTR_BIT_MAP_COUNT;
    req.reserved    = 0;
    req.commonattr  = ATTR_BULK_REQUIRED | ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID | ATTR_CMN_ERROR;

    alignas(8) std::vector<std::byte> bulk_buf(kAttrBufSize);
    std::size_t dir_entries = 0;
    std::size_t dir_batches = 0;
    for (;;) {
        errno       = 0;
        const int n = ::getattrlistbulk(
            dir_fd.get(),
            &req,
            bulk_buf.data(),
            bulk_buf.size(),
            FSOPT_ATTR_CMN_EXTENDED
        );
        if (n < 0) {
            const int err = errno;
            std::println(
                stderr,
                "G1_ATIME_WORKER FAIL: getattrlistbulk({}) failed: errno={} ({})",
                dir_path,
                err,
                errno_message(err)
            );
            return 1;
        }
        if (n == 0) {
            break;
        }
        ++dir_batches;
        ByteCursor cur(std::span<const std::byte>{bulk_buf});
        for (int i = 0; i < n; ++i) {
            const auto rec = decode_attr_record(
                cur,
                req,
                DecodeOptions{.pack_inval = false, .is_bulk = true, .report_fullsize = false}
            );
            if (!rec.has_value()) {
                std::println(
                    stderr,
                    "G1_ATIME_WORKER FAIL: decode_attr_record({}) failed: {}",
                    dir_path,
                    rec.error().message
                );
                return 1;
            }
            ++dir_entries;
        }
    }

    std::println(
        "G1_ATIME_WORKER mode={} mat_proc={} mat_thr={} atime_proc={} atime_thr={}"
        " file_bytes={} dir_entries={} dir_batches={} status=OK",
        mode,
        IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
        IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
        atime_policy,
        atime_policy,
        total_read,
        dir_entries,
        dir_batches
    );
    return 0;
}

}  // namespace apfsdu::phase0::probe
