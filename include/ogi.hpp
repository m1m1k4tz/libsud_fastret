/*
 * include/ogi.hpp
 * SPDX-License-Identifier: MIT
 *
 * Header-only C++17 RAII wrapper around libogi_client and libogi_verify
 * for commercial anti-cheat clients and C++ game backends.
 */
#ifndef OGI_HPP
#define OGI_HPP

#include <array>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "ogi_client.h"
#include "ogi_verify.h"

namespace ogi {

class Session {
public:
    Session() = default;
    ~Session() { close(); }

    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    Session(Session &&other) noexcept : sess_(other.sess_) { other.sess_ = nullptr; }
    Session &operator=(Session &&other) noexcept {
        if (this != &other) {
            close();
            sess_ = other.sess_;
            other.sess_ = nullptr;
        }
        return *this;
    }

    static Session open(const std::string &sock_path = SUD_ATTEST_DEFAULT_SOCK,
                        uint32_t target_pid = 0,
                        int target_pidfd = -1,
                        uint32_t sub_flags = SUD_ATTEST_FLAG_SUB_DENIALS |
                                             SUD_ATTEST_FLAG_SUB_MAPPED |
                                             SUD_ATTEST_FLAG_SUB_DROPS) {
        ogi_session_t *raw = nullptr;
        if (ogi_session_open(sock_path.c_str(), target_pid, target_pidfd, sub_flags, &raw) != 0 ||
            !raw) {
            throw std::runtime_error("ogi_session_open failed on " + sock_path);
        }
        Session s;
        s.sess_ = raw;
        return s;
    }

    void close() noexcept {
        if (sess_) {
            ogi_session_close(sess_);
            sess_ = nullptr;
        }
    }

    bool valid() const noexcept { return sess_ != nullptr; }
    uint64_t cookie() const noexcept { return ogi_session_cookie(sess_); }
    uint32_t posture_mask() const noexcept { return ogi_session_posture_mask(sess_); }
    bool ebpf_active() const noexcept { return ogi_session_ebpf_active(sess_); }
    int event_fd() const noexcept { return ogi_session_event_fd(sess_); }

    bool lock_path(const std::string &path) {
        return sess_ && ogi_session_lock_path(sess_, path.c_str()) == 0;
    }

    bool lock_fd(int fd) {
        return sess_ && ogi_session_lock_fd(sess_, fd) == 0;
    }

    std::vector<uint8_t> request_quote(const std::array<uint8_t, 32> &nonce,
                                       bool include_event_log = true) {
        uint8_t *raw = nullptr;
        size_t len = 0;
        if (!sess_ || ogi_session_quote(sess_, nonce.data(), include_event_log,
                                        &raw, &len, nullptr) != 0 || !raw) {
            throw std::runtime_error("ogi_session_quote failed");
        }
        std::vector<uint8_t> out(raw, raw + len);
        std::free(raw);
        return out;
    }

    int poll_event(int timeout_ms, sud_event_hdr &hdr_out, std::vector<uint8_t> &payload_buf) {
        if (!sess_) return -1;
        if (payload_buf.empty()) payload_buf.resize(8192);
        return ogi_session_poll_event(sess_, timeout_ms, &hdr_out,
                                      payload_buf.data(), payload_buf.size());
    }

private:
    ogi_session_t *sess_ = nullptr;
};

struct CredentialChallenge {
    std::vector<uint8_t> cred_blob;
    std::vector<uint8_t> enc_secret;
};

inline ogi_verify_result verify_quote(const std::vector<uint8_t> &bundle,
                                      const std::optional<std::array<uint8_t, 32>> &expected_nonce = std::nullopt,
                                      bool require_tpm2 = true) {
    ogi_verify_result res{};
    (void)ogi_verify_quote_bundle(bundle.data(), bundle.size(),
                                  expected_nonce ? expected_nonce->data() : nullptr,
                                  require_tpm2, &res);
    return res;
}

inline CredentialChallenge make_credential(const uint8_t *ek_pub, size_t ek_pub_len,
                                           const uint8_t *ak_name, size_t ak_name_len,
                                           const std::vector<uint8_t> &secret) {
    CredentialChallenge out;
    out.cred_blob.resize(128);
    out.enc_secret.resize(256);
    size_t clen = out.cred_blob.size();
    size_t slen = out.enc_secret.size();
    char err[192] = {0};
    if (ogi_make_credential(ek_pub, ek_pub_len, ak_name, ak_name_len,
                            secret.data(), secret.size(),
                            out.cred_blob.data(), &clen,
                            out.enc_secret.data(), &slen,
                            err, sizeof(err)) != 0) {
        throw std::runtime_error(std::string("ogi_make_credential failed: ") + err);
    }
    out.cred_blob.resize(clen);
    out.enc_secret.resize(slen);
    return out;
}

} // namespace ogi

#endif /* OGI_HPP */
