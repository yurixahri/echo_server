#ifndef UDP_CRYPTO_H
#define UDP_CRYPTO_H

#include <QByteArray>
#include <cstdint>
#include <cstring>
#include <array>
#include "common/types.h"

// RFC 8439 ChaCha20-Poly1305 AEAD for Echo UDP voice & live stream packets.
// Enabled automatically when the TCP control connection uses SSL/TLS:
// the server generates a random 32-byte session key and delivers it over TLS.

constexpr uint8_t VOICE_FLAG_ENCRYPTED = 0x80;
constexpr int UDP_CRYPTO_KEY_SIZE = 32;
constexpr int UDP_CRYPTO_NONCE_WIRE_SIZE = 8;  // 64-bit monotonic counter
constexpr int UDP_CRYPTO_TAG_SIZE = 16;        // 128-bit Poly1305 MAC
constexpr int UDP_CRYPTO_OVERHEAD = UDP_CRYPTO_NONCE_WIRE_SIZE + UDP_CRYPTO_TAG_SIZE; // 24 bytes
constexpr uint64_t UDP_SERVER_NONCE_FLAG = 0x8000000000000000ULL;

namespace udp_crypto_detail {

inline uint32_t load32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

inline void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

inline void store64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)((v >> (8 * i)) & 0xFF);
}

inline uint32_t rotl32(uint32_t v, int c) {
    return (v << c) | (v >> (32 - c));
}

inline void quarter_round(uint32_t &a, uint32_t &b, uint32_t &c, uint32_t &d) {
    a += b; d ^= a; d = rotl32(d, 16);
    c += d; b ^= c; b = rotl32(b, 12);
    a += b; d ^= a; d = rotl32(d, 8);
    c += d; b ^= c; b = rotl32(b, 7);
}

inline void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t state[16] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
        load32_le(key + 0),  load32_le(key + 4),  load32_le(key + 8),  load32_le(key + 12),
        load32_le(key + 16), load32_le(key + 20), load32_le(key + 24), load32_le(key + 28),
        counter,
        load32_le(nonce + 0), load32_le(nonce + 4), load32_le(nonce + 8)
    };
    uint32_t w[16];
    std::memcpy(w, state, sizeof(w));
    for (int i = 0; i < 10; ++i) {
        quarter_round(w[0], w[4], w[8],  w[12]);
        quarter_round(w[1], w[5], w[9],  w[13]);
        quarter_round(w[2], w[6], w[10], w[14]);
        quarter_round(w[3], w[7], w[11], w[15]);
        quarter_round(w[0], w[5], w[10], w[15]);
        quarter_round(w[1], w[6], w[11], w[12]);
        quarter_round(w[2], w[7], w[8],  w[13]);
        quarter_round(w[3], w[4], w[9],  w[14]);
    }
    for (int i = 0; i < 16; ++i) {
        store32_le(out + i * 4, w[i] + state[i]);
    }
}

inline void chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                         const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t block[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(key, counter++, nonce, block);
        size_t n = (len - off < 64) ? (len - off) : 64;
        for (size_t i = 0; i < n; ++i) {
            out[off + i] = in[off + i] ^ block[i];
        }
        off += n;
    }
}

// Poly1305 (RFC 8439, Donna 26-bit limb arithmetic — portable 64-bit math, zero __int128 dependency)
struct poly1305_ctx {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t buf[16];
    size_t leftover = 0;

    void init(const uint8_t key[32]) {
        r[0] = (load32_le(key + 0)) & 0x3ffffffu;
        r[1] = (load32_le(key + 3) >> 2) & 0x3ffff03u;
        r[2] = (load32_le(key + 6) >> 4) & 0x3ffc0ffu;
        r[3] = (load32_le(key + 9) >> 6) & 0x3f03fffu;
        r[4] = (load32_le(key + 12) >> 8) & 0x00fffffu;
        h[0] = h[1] = h[2] = h[3] = h[4] = 0;
        pad[0] = load32_le(key + 16);
        pad[1] = load32_le(key + 20);
        pad[2] = load32_le(key + 24);
        pad[3] = load32_le(key + 28);
        leftover = 0;
    }

    void blocks(const uint8_t *m, size_t bytes, bool final_block = false) {
        const uint32_t hibit = final_block ? 0u : (1u << 24);
        uint32_t r0 = r[0], r1 = r[1], r2 = r[2], r3 = r[3], r4 = r[4];
        uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
        uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];

        while (bytes >= 16) {
            h0 += (load32_le(m + 0)) & 0x3ffffffu;
            h1 += (load32_le(m + 3) >> 2) & 0x3ffffffu;
            h2 += (load32_le(m + 6) >> 4) & 0x3ffffffu;
            h3 += (load32_le(m + 9) >> 6) & 0x3ffffffu;
            h4 += (load32_le(m + 12) >> 8) | hibit;

            uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
            uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
            uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
            uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
            uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

            uint32_t c;
            c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu;
            d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu;
            d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu;
            d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu;
            d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu;
            h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu;
            h1 += c;

            m += 16;
            bytes -= 16;
        }
        h[0] = h0; h[1] = h1; h[2] = h2; h[3] = h3; h[4] = h4;
    }

    void update(const uint8_t *m, size_t bytes) {
        if (leftover) {
            size_t want = 16 - leftover;
            if (want > bytes) want = bytes;
            std::memcpy(buf + leftover, m, want);
            bytes -= want;
            m += want;
            leftover += want;
            if (leftover < 16) return;
            blocks(buf, 16, false);
            leftover = 0;
        }
        if (bytes >= 16) {
            size_t want = bytes & ~(size_t)15;
            blocks(m, want, false);
            m += want;
            bytes -= want;
        }
        if (bytes) {
            std::memcpy(buf, m, bytes);
            leftover = bytes;
        }
    }

    void pad16(size_t len) {
        static const uint8_t zeros[16] = {};
        size_t rem = len & 15;
        if (rem) update(zeros, 16 - rem);
    }

    void finish(uint8_t mac[16]) {
        if (leftover) {
            buf[leftover++] = 1;
            while (leftover < 16) buf[leftover++] = 0;
            blocks(buf, 16, true);
        }
        uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];
        uint32_t c;
        c = h1 >> 26; h1 &= 0x3ffffffu;
        h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
        h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
        h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu;
        h1 += c;

        uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffffu;
        uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
        uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
        uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
        uint32_t g4 = h4 + c - (1u << 26);

        uint32_t mask = (g4 >> 31) - 1u;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;

        h0 = (h0) | (h1 << 26);
        h1 = (h1 >> 6) | (h2 << 20);
        h2 = (h2 >> 12) | (h3 << 14);
        h3 = (h3 >> 18) | (h4 << 8);

        uint64_t f;
        f = (uint64_t)h0 + pad[0]; h0 = (uint32_t)f;
        f = (uint64_t)h1 + pad[1] + (f >> 32); h1 = (uint32_t)f;
        f = (uint64_t)h2 + pad[2] + (f >> 32); h2 = (uint32_t)f;
        f = (uint64_t)h3 + pad[3] + (f >> 32); h3 = (uint32_t)f;

        store32_le(mac + 0, h0);
        store32_le(mac + 4, h1);
        store32_le(mac + 8, h2);
        store32_le(mac + 12, h3);
    }
};

inline void build_nonce(uint8_t nonce[12], uint64_t sender_user_id, const uint8_t wire_ctr[8]) {
    store32_le(nonce, static_cast<uint32_t>(sender_user_id & 0xFFFFFFFFu));
    std::memcpy(nonce + 4, wire_ctr, 8);
}

inline void compute_aead_tag(const uint8_t key[32], const uint8_t nonce[12],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *ct, size_t ct_len,
                             uint8_t tag[16]) {
    uint8_t otk[64];
    chacha20_block(key, 0, nonce, otk);
    poly1305_ctx poly;
    poly.init(otk);
    if (aad_len > 0) {
        poly.update(aad, aad_len);
        poly.pad16(aad_len);
    }
    if (ct_len > 0) {
        poly.update(ct, ct_len);
        poly.pad16(ct_len);
    }
    uint8_t lens[16];
    store64_le(lens, (uint64_t)aad_len);
    store64_le(lens + 8, (uint64_t)ct_len);
    poly.update(lens, 16);
    poly.finish(tag);
}

inline bool ct_equal16(const uint8_t a[16], const uint8_t b[16]) {
    uint8_t diff = 0;
    for (int i = 0; i < 16; ++i) diff |= (a[i] ^ b[i]);
    return diff == 0;
}

} // namespace udp_crypto_detail

inline QByteArray udp_seal_packet(const voice_packet_header_t &plain_hdr,
                                  const QByteArray &plaintext,
                                  const QByteArray &key,
                                  uint64_t nonce_counter) {
    if (key.size() != UDP_CRYPTO_KEY_SIZE) return QByteArray();

    voice_packet_header_t enc_hdr = plain_hdr;
    enc_hdr.packet_type = static_cast<uint8_t>(plain_hdr.packet_type | VOICE_FLAG_ENCRYPTED);
    enc_hdr.payload_size = static_cast<uint16_t>(plaintext.size() + UDP_CRYPTO_OVERHEAD);

    uint8_t wire_ctr[8];
    udp_crypto_detail::store64_le(wire_ctr, nonce_counter);
    uint8_t nonce[12];
    udp_crypto_detail::build_nonce(nonce, enc_hdr.user_id, wire_ctr);

    const uint8_t *key_ptr = reinterpret_cast<const uint8_t *>(key.constData());
    QByteArray out;
    out.resize(static_cast<int>(sizeof(voice_packet_header_t)) + UDP_CRYPTO_NONCE_WIRE_SIZE +
               plaintext.size() + UDP_CRYPTO_TAG_SIZE);
    uint8_t *dst = reinterpret_cast<uint8_t *>(out.data());

    std::memcpy(dst, &enc_hdr, sizeof(voice_packet_header_t));
    std::memcpy(dst + sizeof(voice_packet_header_t), wire_ctr, UDP_CRYPTO_NONCE_WIRE_SIZE);

    uint8_t *ct_ptr = dst + sizeof(voice_packet_header_t) + UDP_CRYPTO_NONCE_WIRE_SIZE;
    if (!plaintext.isEmpty()) {
        udp_crypto_detail::chacha20_xor(
            key_ptr, 1, nonce,
            reinterpret_cast<const uint8_t *>(plaintext.constData()),
            ct_ptr, static_cast<size_t>(plaintext.size()));
    }

    uint8_t *tag_ptr = ct_ptr + plaintext.size();
    udp_crypto_detail::compute_aead_tag(
        key_ptr, nonce,
        reinterpret_cast<const uint8_t *>(&enc_hdr), sizeof(voice_packet_header_t),
        ct_ptr, static_cast<size_t>(plaintext.size()),
        tag_ptr);

    return out;
}

// Authenticates Poly1305 tag + header AAD ONLY (zero decryption — for zero-copy server relay).
inline bool udp_verify_packet(const QByteArray &datagram,
                              const QByteArray &key,
                              voice_packet_header_t &out_plain_hdr) {
    if (key.size() != UDP_CRYPTO_KEY_SIZE) return false;
    constexpr int min_len = static_cast<int>(sizeof(voice_packet_header_t)) + UDP_CRYPTO_OVERHEAD;
    if (datagram.size() < min_len) return false;

    voice_packet_header_t enc_hdr;
    std::memcpy(&enc_hdr, datagram.constData(), sizeof(voice_packet_header_t));
    if (enc_hdr.magic != 0x4543484F) return false;
    if ((enc_hdr.packet_type & VOICE_FLAG_ENCRYPTED) == 0) return false;

    int wire_payload_size = datagram.size() - static_cast<int>(sizeof(voice_packet_header_t));
    if (enc_hdr.payload_size != wire_payload_size) return false;

    int ct_len = wire_payload_size - UDP_CRYPTO_OVERHEAD;
    if (ct_len < 0) return false;

    const uint8_t *src = reinterpret_cast<const uint8_t *>(datagram.constData());
    const uint8_t *wire_ctr = src + sizeof(voice_packet_header_t);
    const uint8_t *ct_ptr = wire_ctr + UDP_CRYPTO_NONCE_WIRE_SIZE;
    const uint8_t *tag_ptr = ct_ptr + ct_len;

    uint8_t nonce[12];
    udp_crypto_detail::build_nonce(nonce, enc_hdr.user_id, wire_ctr);

    const uint8_t *key_ptr = reinterpret_cast<const uint8_t *>(key.constData());
    uint8_t expected_tag[16];
    udp_crypto_detail::compute_aead_tag(
        key_ptr, nonce,
        reinterpret_cast<const uint8_t *>(&enc_hdr), sizeof(voice_packet_header_t),
        ct_ptr, static_cast<size_t>(ct_len),
        expected_tag);

    if (!udp_crypto_detail::ct_equal16(expected_tag, tag_ptr)) {
        return false;
    }

    out_plain_hdr = enc_hdr;
    out_plain_hdr.packet_type = static_cast<uint8_t>(enc_hdr.packet_type & ~VOICE_FLAG_ENCRYPTED);
    out_plain_hdr.payload_size = static_cast<uint16_t>(ct_len);
    return true;
}

inline bool udp_open_packet(const QByteArray &datagram,
                            const QByteArray &key,
                            voice_packet_header_t &out_plain_hdr,
                            QByteArray &out_plaintext) {
    if (!udp_verify_packet(datagram, key, out_plain_hdr)) {
        return false;
    }
    int ct_len = out_plain_hdr.payload_size;
    const uint8_t *src = reinterpret_cast<const uint8_t *>(datagram.constData());
    const uint8_t *wire_ctr = src + sizeof(voice_packet_header_t);
    const uint8_t *ct_ptr = wire_ctr + UDP_CRYPTO_NONCE_WIRE_SIZE;

    uint8_t nonce[12];
    udp_crypto_detail::build_nonce(nonce, out_plain_hdr.user_id, wire_ctr);

    out_plaintext.resize(ct_len);
    if (ct_len > 0) {
        udp_crypto_detail::chacha20_xor(
            reinterpret_cast<const uint8_t *>(key.constData()), 1, nonce,
            ct_ptr, reinterpret_cast<uint8_t *>(out_plaintext.data()),
            static_cast<size_t>(ct_len));
    }
    return true;
}

#endif // UDP_CRYPTO_H
