#ifndef SERVER_VOICE_H
#define SERVER_VOICE_H

#include <QUdpSocket>
#include <QHostAddress>
#include <QNetworkDatagram>
#include <QDateTime>
#include <QMap>
#include <QSet>
#include <QThread>
#include <QMutex>
#include <QMutexLocker>
#include <QMetaObject>
#include <QCoreApplication>
#include <QTimer>
#include <QDebug>
#include <cstring>
#include "common/types.h"

extern QMap<QTcpSocket*, client_state_t> client_state_map;

struct voice_peer_t {
    QHostAddress address;
    quint16 port = 0;
    uint64_t user_id = 0;
    uint64_t room_id = 0;
    qint64 last_active = 0;
    bool is_mute = false;
    bool is_deaf = false;
};

struct stream_session_t {
    uint64_t streamer_id = 0;
    uint64_t room_id = 0;
    bool is_streaming = false;
    uint8_t source_type = STREAM_SOURCE_SCREEN;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t fps = 0;
    uint32_t target_bitrate_kbps = 0;
    uint32_t measured_bitrate_kbps = 0;
    QString title;
    QSet<uint64_t> viewers;
    qint64 window_start_ms = 0;
    uint64_t bytes_in_window = 0;
};

inline QUdpSocket* voice_udp_server = nullptr;
inline QMap<uint64_t, voice_peer_t> voice_peers;
inline QMap<uint64_t, QSet<uint64_t>> voice_room;
inline QMap<uint64_t, uint64_t> voice_authorized_users;
inline QMap<uint64_t, bool> voice_user_can_speak;
inline QMap<uint64_t, stream_session_t> stream_sessions;
inline QMutex voice_auth_mutex;
constexpr int VOICE_MAX_AUDIO_PAYLOAD = 1200;
constexpr int STREAM_MAX_UDP_PAYLOAD = 1400;

void broadcast_room_list();
void notify_stream_info_changed(uint64_t streamer_id);

inline void stream_trigger_info_broadcast(uint64_t streamer_id) {
    QCoreApplication *app = QCoreApplication::instance();
    if (app) {
        QMetaObject::invokeMethod(app, [streamer_id]() {
            notify_stream_info_changed(streamer_id);
        }, Qt::QueuedConnection);
    }
}

inline void stream_cleanup_user_locked(uint64_t user_id) {
    if (stream_sessions.contains(user_id)) {
        stream_sessions.remove(user_id);
        stream_trigger_info_broadcast(user_id);
    }
    for (auto it = stream_sessions.begin(); it != stream_sessions.end(); ++it) {
        if (it.value().viewers.remove(user_id)) {
            stream_trigger_info_broadcast(it.key());
        }
    }
}

inline void voice_trigger_room_list_broadcast() {
    QCoreApplication *app = QCoreApplication::instance();
    if (app) {
        QMetaObject::invokeMethod(app, []() {
            broadcast_room_list();
        }, Qt::QueuedConnection);
    }
}

inline void voice_room_add_user(uint64_t room_id, uint64_t user_id, bool can_speak = true) {
    if (room_id == 0 || user_id == 0) return;
    QMutexLocker locker(&voice_auth_mutex);

    for (auto it = voice_room.begin(); it != voice_room.end(); ) {
        if (it.key() != room_id) {
            it.value().remove(user_id);
            if (it.value().isEmpty()) {
                it = voice_room.erase(it);
                continue;
            }
        }
        ++it;
    }
    voice_room[room_id].insert(user_id);
    voice_authorized_users[user_id] = room_id;
    voice_user_can_speak[user_id] = can_speak;
}

inline void voice_room_remove_user(uint64_t room_id, uint64_t user_id) {
    QMutexLocker locker(&voice_auth_mutex);
    if (voice_room.contains(room_id)) {
        voice_room[room_id].remove(user_id);
        if (voice_room[room_id].isEmpty()) voice_room.remove(room_id);
    }
    if (voice_peers.contains(user_id) && voice_peers[user_id].room_id == room_id) {
        voice_peers.remove(user_id);
    }
    if (voice_authorized_users.value(user_id) == room_id) {
        voice_authorized_users.remove(user_id);
    }
    voice_user_can_speak.remove(user_id);
    stream_cleanup_user_locked(user_id);
}

inline void voice_room_remove_user(uint64_t user_id) {
    QMutexLocker locker(&voice_auth_mutex);
    for (auto it = voice_room.begin(); it != voice_room.end(); ) {
        it.value().remove(user_id);
        if (it.value().isEmpty()) {
            it = voice_room.erase(it);
        } else {
            ++it;
        }
    }
    voice_peers.remove(user_id);
    voice_authorized_users.remove(user_id);
    voice_user_can_speak.remove(user_id);
    stream_cleanup_user_locked(user_id);
}

inline void handle_voice_datagrams() {
    if (!voice_udp_server) return;

    while (voice_udp_server->hasPendingDatagrams()) {
        QNetworkDatagram datagram = voice_udp_server->receiveDatagram();
        QByteArray data = datagram.data();
        if (data.size() < (int)sizeof(voice_packet_header_t)) continue;
        if (data.size() > (int)sizeof(voice_packet_header_t) + STREAM_MAX_UDP_PAYLOAD) continue;

        const voice_packet_header_t *hdr = reinterpret_cast<const voice_packet_header_t*>(data.constData());
        if (hdr->magic != 0x4543484F) continue;

        uint64_t uid = hdr->user_id;
        uint64_t rid = hdr->room_id;
        int payload_size = data.size() - sizeof(voice_packet_header_t);
        if (hdr->payload_size != payload_size) continue;
        if (hdr->packet_type == VOICE_DATA &&
            (payload_size == 0 || payload_size > VOICE_MAX_AUDIO_PAYLOAD)) continue;
        if (hdr->packet_type == STREAM_VIDEO_DATA &&
            (payload_size <= (int)sizeof(stream_chunk_header_t) || payload_size > STREAM_MAX_UDP_PAYLOAD)) continue;
        if (hdr->packet_type == STREAM_AUDIO_DATA &&
            (payload_size == 0 || payload_size > VOICE_MAX_AUDIO_PAYLOAD)) continue;
        if (hdr->packet_type == STREAM_KEYFRAME_REQ &&
            payload_size != (int)sizeof(uint64_t)) continue;
        if (hdr->packet_type != VOICE_PING && hdr->packet_type != VOICE_STATE &&
            hdr->packet_type != VOICE_LEAVE && hdr->packet_type != VOICE_DATA &&
            hdr->packet_type != STREAM_VIDEO_DATA && hdr->packet_type != STREAM_KEYFRAME_REQ &&
            hdr->packet_type != STREAM_AUDIO_DATA) continue;

        QMutexLocker locker(&voice_auth_mutex);
        if (voice_authorized_users.value(uid) != rid ||
            !voice_room.contains(rid) || !voice_room[rid].contains(uid)) {
            continue;
        }

        // Update peer record
        bool is_new_peer = !voice_peers.contains(uid);
        voice_peer_t &peer = voice_peers[uid];
        peer.address = datagram.senderAddress();
        peer.port = datagram.senderPort();
        peer.user_id = uid;
        peer.room_id = rid;
        peer.last_active = QDateTime::currentSecsSinceEpoch();
        bool prev_mute = peer.is_mute;
        bool prev_deaf = peer.is_deaf;
        bool is_voice_pkt = (hdr->packet_type == VOICE_PING ||
                             hdr->packet_type == VOICE_DATA ||
                             hdr->packet_type == VOICE_STATE);
        if (is_voice_pkt) {
            peer.is_mute = (hdr->is_mute != 0);
            peer.is_deaf = (hdr->is_deaf != 0);
        }

        if (is_new_peer || hdr->packet_type == VOICE_STATE) {
            if (is_new_peer || (is_voice_pkt && (prev_mute != peer.is_mute || prev_deaf != peer.is_deaf))) {
                voice_trigger_room_list_broadcast();
            }
            if (hdr->packet_type == VOICE_STATE) continue;
        }

        if (hdr->packet_type == VOICE_LEAVE) {
            if (voice_room.contains(rid)) {
                voice_room[rid].remove(uid);
                if (voice_room[rid].isEmpty()) voice_room.remove(rid);
            }
            voice_peers.remove(uid);
            voice_authorized_users.remove(uid);
            stream_cleanup_user_locked(uid);
            voice_trigger_room_list_broadcast();
            continue;
        }

        if (hdr->packet_type == VOICE_DATA) {
            if (peer.is_mute || !voice_user_can_speak.value(uid, true)) continue;

            qint64 now_sec = QDateTime::currentSecsSinceEpoch();
            const QSet<uint64_t> room_users = voice_room.value(rid);
            for (uint64_t dest_uid : room_users) {
                if (!voice_peers.contains(dest_uid)) continue;
                const voice_peer_t &dest = voice_peers[dest_uid];
                if (dest.user_id != uid && dest.room_id == rid && !dest.is_deaf && dest.port > 0 &&
                    (now_sec - dest.last_active <= 15)) {
                    voice_udp_server->writeDatagram(data, dest.address, dest.port);
                }
            }
        } else if (hdr->packet_type == STREAM_VIDEO_DATA || hdr->packet_type == STREAM_AUDIO_DATA) {
            auto s_it = stream_sessions.find(uid);
            if (s_it == stream_sessions.end() || !s_it.value().is_streaming || s_it.value().room_id != rid) {
                continue;
            }
            stream_session_t &sess = s_it.value();
            qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
            if (sess.window_start_ms == 0) {
                sess.window_start_ms = now_ms;
                sess.bytes_in_window = 0;
            }
            sess.bytes_in_window += static_cast<uint64_t>(data.size());
            qint64 elapsed_ms = now_ms - sess.window_start_ms;
            if (elapsed_ms >= 1000) {
                sess.measured_bitrate_kbps = static_cast<uint32_t>((sess.bytes_in_window * 8ULL) / static_cast<uint64_t>(elapsed_ms));
                sess.bytes_in_window = 0;
                sess.window_start_ms = now_ms;
            }

            qint64 now_sec = now_ms / 1000;
            for (uint64_t dest_uid : sess.viewers) {
                if (dest_uid == uid || !voice_peers.contains(dest_uid)) continue;
                const voice_peer_t &dest = voice_peers[dest_uid];
                if (dest.room_id == rid && dest.port > 0 && (now_sec - dest.last_active <= 15)) {
                    voice_udp_server->writeDatagram(data, dest.address, dest.port);
                }
            }
        } else if (hdr->packet_type == STREAM_KEYFRAME_REQ) {
            uint64_t target_streamer_id = 0;
            std::memcpy(&target_streamer_id, data.constData() + sizeof(voice_packet_header_t), sizeof(uint64_t));
            auto s_it = stream_sessions.find(target_streamer_id);
            if (s_it != stream_sessions.end() && s_it.value().is_streaming &&
                s_it.value().viewers.contains(uid) && voice_peers.contains(target_streamer_id)) {
                const voice_peer_t &streamer_peer = voice_peers[target_streamer_id];
                if (streamer_peer.port > 0) {
                    voice_udp_server->writeDatagram(data, streamer_peer.address, streamer_peer.port);
                }
            }
        }
    }
}

struct voice_server_worker_t {
    QThread thread;
    QObject *context = nullptr;

    voice_server_worker_t() {
        context = new QObject();
        context->moveToThread(&thread);
        QObject::connect(&thread, &QThread::finished, context, &QObject::deleteLater);
        thread.start(QThread::HighPriority);
    }

    ~voice_server_worker_t() {
        if (thread.isRunning()) {
            QMetaObject::invokeMethod(context, []() {
                if (voice_udp_server) {
                    voice_udp_server->close();
                    delete voice_udp_server;
                    voice_udp_server = nullptr;
                }
            }, Qt::BlockingQueuedConnection);
            thread.quit();
            thread.wait();
        }
    }
};

inline voice_server_worker_t& voice_server_worker() {
    static voice_server_worker_t worker;
    return worker;
}

inline bool init_voice_server(quint16 port = 5555) {
    voice_server_worker_t &worker = voice_server_worker();
    bool bound = false;

    QMetaObject::invokeMethod(worker.context, [port, &bound]() {
        if (voice_udp_server) {
            voice_udp_server->close();
            delete voice_udp_server;
            voice_udp_server = nullptr;
        }

        voice_udp_server = new QUdpSocket();
        if (!voice_udp_server->bind(QHostAddress::Any, port, QUdpSocket::ShareAddress | QUdpSocket::ReuseAddressHint)) {
            qDebug() << "Failed to bind Voice UDP server on port" << port << ":" << voice_udp_server->errorString();
            delete voice_udp_server;
            voice_udp_server = nullptr;
            bound = false;
            return;
        }
        // Must be set AFTER bind() so the native OS socket descriptor exists!
        voice_udp_server->setSocketOption(QAbstractSocket::ReceiveBufferSizeSocketOption, 4 * 1024 * 1024);
        voice_udp_server->setSocketOption(QAbstractSocket::SendBufferSizeSocketOption, 4 * 1024 * 1024);

        QObject::connect(voice_udp_server, &QUdpSocket::readyRead, handle_voice_datagrams);

        // Sweep stale voice/stream peers whose UDP pings stopped (e.g. VPN toggle / sudden internet drop)
        QTimer *sweep_timer = new QTimer(voice_udp_server);
        QObject::connect(sweep_timer, &QTimer::timeout, []() {
            qint64 now_sec = QDateTime::currentSecsSinceEpoch();
            QList<uint64_t> timed_out_uids;
            {
                QMutexLocker locker(&voice_auth_mutex);
                for (auto it = voice_peers.begin(); it != voice_peers.end(); ) {
                    if (now_sec - it.value().last_active > 15) {
                        uint64_t uid = it.key();
                        uint64_t rid = it.value().room_id;
                        timed_out_uids.append(uid);
                        if (voice_room.contains(rid)) {
                            voice_room[rid].remove(uid);
                            if (voice_room[rid].isEmpty()) voice_room.remove(rid);
                        }
                        voice_authorized_users.remove(uid);
                        voice_user_can_speak.remove(uid);
                        stream_cleanup_user_locked(uid);
                        it = voice_peers.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
            if (!timed_out_uids.isEmpty()) {
                QCoreApplication *app = QCoreApplication::instance();
                if (app) {
                    QMetaObject::invokeMethod(app, [timed_out_uids]() {
                        for (auto it = client_state_map.begin(); it != client_state_map.end(); ++it) {
                            if (timed_out_uids.contains(it.value().id)) {
                                it.value().current_voice_room_id = 0;
                            }
                        }
                        broadcast_room_list();
                    }, Qt::QueuedConnection);
                }
            }
        });
        sweep_timer->start(5000);

        qDebug() << "Voice UDP server listening on dedicated thread at port" << port << "...";
        bound = true;
    }, Qt::BlockingQueuedConnection);

    return bound;
}

inline void stream_request_keyframe_from_streamer(uint64_t streamer_id, uint64_t requester_id, uint64_t room_id) {
    voice_server_worker_t &worker = voice_server_worker();
    QMetaObject::invokeMethod(worker.context, [streamer_id, requester_id, room_id]() {
        if (!voice_udp_server) return;
        QHostAddress addr;
        quint16 port = 0;
        {
            QMutexLocker locker(&voice_auth_mutex);
            if (!voice_peers.contains(streamer_id)) return;
            const voice_peer_t &peer = voice_peers[streamer_id];
            if (peer.room_id != room_id || peer.port == 0) return;
            addr = peer.address;
            port = peer.port;
        }
        voice_packet_header_t hdr;
        hdr.magic = 0x4543484F;
        hdr.packet_type = STREAM_KEYFRAME_REQ;
        hdr.user_id = requester_id;
        hdr.room_id = room_id;
        hdr.seq = 0;
        hdr.is_mute = 0;
        hdr.is_deaf = 0;
        hdr.payload_size = static_cast<uint16_t>(sizeof(uint64_t));

        QByteArray pkt;
        pkt.append(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
        pkt.append(reinterpret_cast<const char*>(&streamer_id), sizeof(streamer_id));
        voice_udp_server->writeDatagram(pkt, addr, port);
    }, Qt::QueuedConnection);
}

#endif // SERVER_VOICE_H
