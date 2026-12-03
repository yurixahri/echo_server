#ifndef SERVER_STREAM_H
#define SERVER_STREAM_H

#include "utils/asn1_parser.h"
#include "common/types.h"
#include "functions/voice.h"
#include "functions/room.h"
#include <QTcpSocket>

inline stream_info_t build_stream_info_snapshot(uint64_t streamer_id) {
    stream_info_t info;
    info.streamer_id = streamer_id;
    QMutexLocker locker(&voice_auth_mutex);
    auto it = stream_sessions.find(streamer_id);
    if (it != stream_sessions.end() && it.value().is_streaming) {
        const stream_session_t &sess = it.value();
        info.room_id = sess.room_id;
        info.is_streaming = true;
        info.source_type = sess.source_type;
        info.width = sess.width;
        info.height = sess.height;
        info.fps = sess.fps;
        info.bitrate_kbps = sess.measured_bitrate_kbps > 0
            ? sess.measured_bitrate_kbps
            : sess.target_bitrate_kbps;
        info.viewer_count = static_cast<uint32_t>(sess.viewers.size());
        info.title = sess.title;
    }
    return info;
}

inline void send_stream_info_packet(QTcpSocket *client_socket, const stream_info_t &info) {
    if (!client_socket || !client_socket->isOpen()) return;
    asn1_node element = nullptr;
    if (asn1_create_element(def.definitions, "ChatProtocol.ProtocolMessage", &element) != ASN1_SUCCESS) {
        return;
    }
    asn1_write_value(element, "", "stream-info", 1);
    asn1_write_unsigned64(element, "stream-info.streamer-id", info.streamer_id);
    asn1_write_unsigned64(element, "stream-info.room-id", info.room_id);
    asn1_write_bool(element, "stream-info.is-streaming", info.is_streaming);
    asn1_write_unsigned64(element, "stream-info.source-type", info.source_type);
    asn1_write_unsigned64(element, "stream-info.width", info.width);
    asn1_write_unsigned64(element, "stream-info.height", info.height);
    asn1_write_unsigned64(element, "stream-info.fps", info.fps);
    asn1_write_unsigned64(element, "stream-info.bitrate-kbps", info.bitrate_kbps);
    asn1_write_unsigned64(element, "stream-info.viewer-count", info.viewer_count);
    if (info.title.isEmpty()) {
        asn1_write_value(element, "stream-info.title", nullptr, 0);
    } else {
        asn1_write_string(element, "stream-info.title", info.title);
    }
    asn1_server_send_packet(client_socket, element);
    asn1_delete_structure(&element);
}

inline void notify_stream_info_changed(uint64_t streamer_id) {
    stream_info_t info = build_stream_info_snapshot(streamer_id);
    QSet<uint64_t> target_users;
    target_users.insert(streamer_id);
    {
        QMutexLocker locker(&voice_auth_mutex);
        auto it = stream_sessions.find(streamer_id);
        if (it != stream_sessions.end()) {
            target_users.unite(it.value().viewers);
        }
    }

    for (auto it = client_state_map.begin(); it != client_state_map.end(); ++it) {
        if (it.value().state != SUCCESS || !it.key() || !it.key()->isOpen()) continue;
        // If stream stopped, notify everyone in room (or anyone who might be watching); otherwise notify streamer + viewers
        if (!info.is_streaming || target_users.contains(it.value().id)) {
            send_stream_info_packet(it.key(), info);
        }
    }
}

inline void handle_stream_state_update(QTcpSocket *client_socket, asn1_node element) {
    client_state_t &st = client_state_map[client_socket];
    if (st.state != SUCCESS || st.id == 0) return;

    bool is_streaming = asn1_read_bool(element, "stream-state-update.is-streaming");
    uint8_t source_type = static_cast<uint8_t>(asn1_read_int(element, "stream-state-update.source-type"));
    uint32_t width = static_cast<uint32_t>(asn1_read_int(element, "stream-state-update.width"));
    uint32_t height = static_cast<uint32_t>(asn1_read_int(element, "stream-state-update.height"));
    uint32_t fps = static_cast<uint32_t>(asn1_read_int(element, "stream-state-update.fps"));
    uint32_t target_bitrate_kbps = static_cast<uint32_t>(asn1_read_int(element, "stream-state-update.target-bitrate-kbps"));
    QString title = asn1_read_string(element, "stream-state-update.title").trimmed();

    {
        QMutexLocker locker(&voice_auth_mutex);
        if (is_streaming) {
            uint64_t rid = st.current_voice_room_id;
            if (rid == 0 || voice_authorized_users.value(st.id) != rid) {
                return;
            }
            stream_session_t &sess = stream_sessions[st.id];
            sess.streamer_id = st.id;
            sess.room_id = rid;
            sess.is_streaming = true;
            sess.source_type = source_type;
            sess.width = width;
            sess.height = height;
            sess.fps = fps;
            sess.target_bitrate_kbps = target_bitrate_kbps;
            sess.title = title;
            sess.window_start_ms = QDateTime::currentMSecsSinceEpoch();
            sess.bytes_in_window = 0;
        } else {
            stream_sessions.remove(st.id);
        }
    }

    broadcast_room_list();
    notify_stream_info_changed(st.id);
}

inline void handle_stream_watch_req(QTcpSocket *client_socket, asn1_node element) {
    client_state_t &st = client_state_map[client_socket];
    if (st.state != SUCCESS || st.id == 0) return;

    uint64_t streamer_id = asn1_read_int(element, "stream-watch-req.streamer-id");
    bool watch = asn1_read_bool(element, "stream-watch-req.watch");
    uint64_t room_id = 0;
    bool should_req_keyframe = false;

    {
        QMutexLocker locker(&voice_auth_mutex);
        if (watch) {
            auto it = stream_sessions.find(streamer_id);
            if (it != stream_sessions.end() && it.value().is_streaming &&
                st.current_voice_room_id == it.value().room_id &&
                st.id != streamer_id) {
                it.value().viewers.insert(st.id);
                room_id = it.value().room_id;
                should_req_keyframe = true;
            }
        } else {
            if (streamer_id == 0) {
                for (auto it = stream_sessions.begin(); it != stream_sessions.end(); ++it) {
                    it.value().viewers.remove(st.id);
                }
            } else {
                auto it = stream_sessions.find(streamer_id);
                if (it != stream_sessions.end()) {
                    it.value().viewers.remove(st.id);
                }
            }
        }
    }

    if (should_req_keyframe && room_id > 0) {
        stream_request_keyframe_from_streamer(streamer_id, st.id, room_id);
    }

    if (streamer_id > 0) {
        // Send updated stream info (including new viewer count & bitrate) to requester and all viewers
        stream_info_t info = build_stream_info_snapshot(streamer_id);
        send_stream_info_packet(client_socket, info);
        notify_stream_info_changed(streamer_id);
    }
}

inline void handle_get_stream_info_req(QTcpSocket *client_socket, asn1_node element) {
    client_state_t &st = client_state_map[client_socket];
    if (st.state != SUCCESS || st.id == 0) return;

    uint64_t streamer_id = asn1_read_int(element, "get-stream-info-req.streamer-id");
    stream_info_t info = build_stream_info_snapshot(streamer_id);
    send_stream_info_packet(client_socket, info);
}

#endif // SERVER_STREAM_H
