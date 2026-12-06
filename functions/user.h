#ifndef USER_H
#define USER_H

#include "db/db.h"
#include "utils/asn1_parser.h"
#include "common/functions.h"
#include "common/types.h"
#include "functions/room.h"
#include <QCryptographicHash>
#include <QHostAddress>
#include <QMutex>
#include <QMutexLocker>
#include <QRandomGenerator>
#include <QTimer>

inline QString get_client_ip_str(QTcpSocket* socket) {
    if (!socket) return "";
    QHostAddress peer_addr = socket->peerAddress();
    bool is_v4 = false;
    quint32 v4_int = peer_addr.toIPv4Address(&is_v4);
    return is_v4 ? QHostAddress(v4_int).toString() : peer_addr.toString();
}

struct ip_reg_track_t {
    QList<qint64> challenge_req_times;
    QList<qint64> reg_success_times;
};

inline QMap<QString, ip_reg_track_t> ip_registration_tracker;
inline QMutex ip_tracker_mutex;

// Anti-bot & registration rate limit configuration
constexpr uint BASE_POW_DIFFICULTY = 20;              // Base SHA-256 difficulty (20 bits = ~1M hashes, ~0.4s)
constexpr int MAX_REGISTRATIONS_PER_WINDOW = 2;       // Max accounts allowed per IP in window
constexpr int REGISTRATION_WINDOW_SECONDS = 300;      // 5-minute rolling window
constexpr int MIN_REGISTRATION_COOLDOWN_SECONDS = 30; // Minimum 30s cooldown between creations from same IP
constexpr int MAX_CHALLENGES_PER_MINUTE = 5;          // Max challenge requests per minute

inline bool check_and_track_ip_registration_limit(const QString &ip, QString &err_msg, uint &difficulty_out) {
    if (ip.isEmpty()) {
        difficulty_out = BASE_POW_DIFFICULTY;
        return true;
    }

    QMutexLocker locker(&ip_tracker_mutex);
    qint64 now = QDateTime::currentSecsSinceEpoch();
    ip_reg_track_t &record = ip_registration_tracker[ip];

    // Clean up expired timestamps
    while (!record.challenge_req_times.isEmpty() && record.challenge_req_times.first() < now - 60) {
        record.challenge_req_times.removeFirst();
    }
    while (!record.reg_success_times.isEmpty() && record.reg_success_times.first() < now - REGISTRATION_WINDOW_SECONDS) {
        record.reg_success_times.removeFirst();
    }

    // Check challenge request flood
    if (record.challenge_req_times.size() >= MAX_CHALLENGES_PER_MINUTE) {
        err_msg = "Too many registration attempts. Please wait 30 seconds.";
        return false;
    }

    // Check cooldown between recent registrations from same IP
    if (!record.reg_success_times.isEmpty()) {
        qint64 elapsed_since_last = now - record.reg_success_times.last();
        if (elapsed_since_last < MIN_REGISTRATION_COOLDOWN_SECONDS) {
            qint64 wait = MIN_REGISTRATION_COOLDOWN_SECONDS - elapsed_since_last;
            err_msg = QString("Please wait %1s before creating another account.").arg(wait > 0 ? wait : 1);
            return false;
        }
    }

    // Check max registrations per window
    if (record.reg_success_times.size() >= MAX_REGISTRATIONS_PER_WINDOW) {
        qint64 wait = REGISTRATION_WINDOW_SECONDS - (now - record.reg_success_times.first());
        err_msg = QString("Account creation limit reached for this IP. Please wait %1s.").arg(wait > 0 ? wait : 1);
        return false;
    }

    record.challenge_req_times.append(now);
    // Dynamic difficulty: base is 20; if they already created 1 account in window, scale to 21
    difficulty_out = BASE_POW_DIFFICULTY + static_cast<uint>(record.reg_success_times.size());
    return true;
}

inline void record_ip_registration_success(const QString &ip) {
    if (ip.isEmpty()) return;
    QMutexLocker locker(&ip_tracker_mutex);
    ip_registration_tracker[ip].reg_success_times.append(QDateTime::currentSecsSinceEpoch());
}

void check_user_id(QTcpSocket* client_socket, asn1_node element);

void start_existing_user_handshake(QTcpSocket* client_socket, client_state_t &client_state, QString &uuid);

void start_new_user_handshake(QTcpSocket* client_socket, client_state_t &client_state);
void send_new_user_challenge(QTcpSocket* client_socket, client_state_t &client_state);
void check_new_user_proof(QTcpSocket *client_socket, asn1_node element);
bool verify_new_user_proof(client_state_t &client_state, uint64_t solution);
bool check_pow_difficulty(const QByteArray &hash, uint difficulty);

void claim_admin_privilege(QTcpSocket* client_socket, asn1_node element);
void send_member_list_packet(QTcpSocket* client_socket);
void broadcast_member_list();

// implemment
inline void check_user_id(QTcpSocket* client_socket, asn1_node element){
    client_state_t &client_state = client_state_map[client_socket];
    if (client_state.state != WAITTING_INIT) {
        // qDebug() << "Rejected: client state is not WAITTING_INIT:" << client_state.state;
        client_state_map.remove(client_socket);
        client_socket->disconnectFromHost();
        return;
    }

    // asn1_print_structure(stdout, element, "", ASN1_PRINT_ALL);
    QString server_pwd = db_scalar(db, "SELECT value FROM server_settings WHERE key = 'server_password'").toString();
    QString client_pwd = asn1_read_string(element, "client-check-id.password");
    if (!server_pwd.isEmpty() && client_pwd != server_pwd) {
        // qDebug() << "Server password required / incorrect from" << client_socket;
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_CHECK_ID, PASSWORD_REQUIRED, "Server password required");
        return;
    }

    QString uuid = asn1_read_string(element, "client-check-id.uuid");
    QString name = asn1_read_string(element, "client-check-id.name");
    client_state.pending_name = name;
    // qDebug() << "Server check_user_id from client:" << client_socket << "uuid:" << uuid << "name:" << name;

    if (uuid.isEmpty()) {
        start_new_user_handshake(client_socket, client_state);
    }else{
        start_existing_user_handshake(client_socket, client_state, uuid);
    }
}

inline void start_existing_user_handshake(QTcpSocket* client_socket, client_state_t &client_state, QString &uuid){
    bool kicked_old_voice = false;
    for (auto it = client_state_map.begin(); it != client_state_map.end(); ) {
        if (it.key() != client_socket && it.value().pending_uuid == uuid) {
            QTcpSocket *old_socket = it.key();
            uint64_t old_uid = it.value().id;
            if (it.value().current_voice_room_id > 0) kicked_old_voice = true;
            it = client_state_map.erase(it);
            if (old_uid > 0) voice_room_remove_user(old_uid);
            old_socket->abort();
            old_socket->deleteLater();
        } else {
            ++it;
        }
    }
    if (kicked_old_voice) {
        broadcast_room_list();
    }

    bool exists = db_scalar(db, "SELECT EXISTS(SELECT 1 FROM users WHERE uuid = ?)", {uuid}).toBool();
    if (!exists){
        start_new_user_handshake(client_socket, client_state);
        return;
    }

    QSqlQuery ban_q(db);
    ban_q.prepare("SELECT reason FROM bans WHERE uuid = ? LIMIT 1");
    ban_q.addBindValue(uuid);
    if (ban_q.exec() && ban_q.next()) {
        QString reason = ban_q.value(0).toString().trimmed();
        QString msg = reason.isEmpty()
            ? "You are banned from this server."
            : QString("You are banned from this server: %1").arg(reason);
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_CHECK_ID, FAILED, msg);
        QTimer::singleShot(300, client_socket, [client_socket]() {
            if (client_socket) {
                client_state_map.remove(client_socket);
                client_socket->disconnectFromHost();
            }
        });
        return;
    }

    uint64_t id = db_scalar(db, "SELECT id FROM users WHERE uuid = ? LIMIT 1", {uuid}).toULongLong();
    QString avt = db_scalar(db, "SELECT avatar_path FROM users WHERE id = ?", {qulonglong(id)}).toString();
    bool is_admin = db_scalar(db, "SELECT is_admin FROM users WHERE id = ?", {qulonglong(id)}).toBool();
    bool can_kick = is_admin || user_has_permission(id, "u_can_kick_users");
    bool can_ban = is_admin || user_has_permission(id, "u_can_ban_users");
    bool name_changed = db_update( db, "UPDATE users SET name = ? WHERE uuid = ? AND name != ?", {client_state.pending_name, uuid, client_state.pending_name});
    if (name_changed){
        // todo: send change name event for other client to update
    }
    client_state.state = SUCCESS;
    client_state.id = id;
    client_state.pending_uuid = uuid;
    client_state.avatar_path = avt;
    QString srv_name = db_scalar(db, "SELECT value FROM server_settings WHERE key = 'server_name'").toString();
    if (srv_name.isEmpty()) srv_name = "Echo Server";
    send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_CHECK_ID, SUCCESS,
                            QString("%1:%2:%3:%4:%5:%6").arg(id).arg(avt).arg(srv_name)
                                .arg(is_admin ? 1 : 0).arg(can_kick ? 1 : 0).arg(can_ban ? 1 : 0));
    send_room_list_packet(client_socket);
    broadcast_member_list();
}

inline void start_new_user_handshake(QTcpSocket* client_socket, client_state_t &client_state){
    QString ip = get_client_ip_str(client_socket);
    QString err_msg;
    uint difficulty = BASE_POW_DIFFICULTY;

    if (!check_and_track_ip_registration_limit(ip, err_msg, difficulty)) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_CHECK_ID, FAILED, err_msg);
        QTimer::singleShot(300, client_socket, [client_socket]() {
            if (client_socket) {
                client_state_map.remove(client_socket);
                client_socket->disconnectFromHost();
            }
        });
        return;
    }

    QString uuid = QUuid::createUuid().toString(QUuid::WithoutBraces);
    QByteArray challenge(32, Qt::Uninitialized);
    QRandomGenerator::system()->fillRange(
        reinterpret_cast<quint32 *>(challenge.data()),
        challenge.size() / sizeof(quint32)
        );

    client_state.pending_uuid = uuid;
    client_state.challenge = challenge;
    client_state.challenge_expire = QDateTime::currentSecsSinceEpoch() + 60;
    client_state.difficulty = difficulty;
    client_state.state = WAITTING_PROOF;

    send_new_user_challenge(client_socket, client_state);
}

inline void send_new_user_challenge(QTcpSocket* client_socket, client_state_t &client_state){
    asn1_node element;
    int ret = asn1_create_element(def.definitions, "ChatProtocol.ProtocolMessage", &element);
    if (ret != ASN1_SUCCESS) {
        // printf("Failed to create ASN.1 element!\n");
        return;
    }
    asn1_write_value(element, "", "new-user-challenge", 1);
    asn1_write_string(element, "new-user-challenge.uuid", client_state.pending_uuid);
    asn1_write_byte_array(element, "new-user-challenge.challenge",client_state.challenge);
    asn1_write_unsigned64(element, "new-user-challenge.difficulty", client_state.difficulty);
    asn1_server_send_packet(client_socket, element);
}

inline void check_new_user_proof(QTcpSocket *client_socket, asn1_node element){
    client_state_t &client_state = client_state_map[client_socket];
    // asn1_print_structure(stdout, element, "", ASN1_PRINT_ALL);

    if (client_state.state != WAITTING_PROOF) {
        // qDebug() << "Proof rejected: state is not WAITTING_PROOF (" << client_state.state << ")";
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_CHECK_ID, FAILED, "Invalid registration state");
        client_state_map.remove(client_socket);
        client_socket->disconnectFromHost();
        return;
    }

    if (QDateTime::currentSecsSinceEpoch() > client_state.challenge_expire){
        // qDebug() << "Proof rejected: challenge expired";
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_CHECK_ID, FAILED, "Registration challenge expired. Please retry.");
        client_state_map.remove(client_socket);
        client_socket->disconnectFromHost();
        return;
    }

    QString uuid = asn1_read_string(element, "new-user-proof.uuid");

    if (uuid != client_state.pending_uuid) {
        // qDebug() << "Proof rejected: uuid mismatch (" << uuid << "!=" << client_state.pending_uuid << ")";
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_CHECK_ID, FAILED, "Registration UUID mismatch");
        client_state_map.remove(client_socket);
        client_socket->disconnectFromHost();
        return;
    }

    uint64_t solution = asn1_read_int(element, "new-user-proof.solution");
    // qDebug() << "Server received proof solution:" << solution;

    if (!verify_new_user_proof(client_state, solution)) {
        // qDebug() << "Proof rejected: verify_new_user_proof failed for solution:" << solution;
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_CHECK_ID, FAILED, "Invalid proof-of-work solution");
        client_state_map.remove(client_socket);
        client_socket->disconnectFromHost();
        return;
    }

    QVariant result = db_scalar(db, "INSERT INTO users(uuid, name) VALUES(?, ?) RETURNING id", {client_state.pending_uuid, client_state.pending_name});
    if (!result.isValid()) {
        // qDebug() << "Proof rejected: db insert failed";
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_CHECK_ID, FAILED, "Database error during registration");
        client_state_map.remove(client_socket);
        client_socket->disconnectFromHost();
        return;
    }

    record_ip_registration_success(get_client_ip_str(client_socket));

    client_state.id = result.toULongLong();
    client_state.state = SUCCESS;
    // qDebug() << "New user registered successfully! ID:" << client_state.id << "UUID:" << client_state.pending_uuid;
    QString srv_name = db_scalar(db, "SELECT value FROM server_settings WHERE key = 'server_name'").toString();
    if (srv_name.isEmpty()) srv_name = "Echo Server";
    bool can_kick = user_has_permission(client_state.id, "u_can_kick_users");
    send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_CHECK_ID, SUCCESS, QString("%1::%2:0:%3").arg(client_state.id).arg(srv_name).arg(can_kick ? 1 : 0));
    send_room_list_packet(client_socket);
    broadcast_member_list();
}

inline bool verify_new_user_proof(client_state_t &client_state, uint64_t solution){
    QByteArray data = client_state.pending_uuid.toUtf8() + client_state.challenge + QByteArray::number(solution);
    QByteArray hash = QCryptographicHash::hash(data, QCryptographicHash::Sha256);

    return check_pow_difficulty(hash, client_state.difficulty);
}

inline bool check_pow_difficulty(const QByteArray &hash, uint difficulty){
    if (difficulty > static_cast<uint>(hash.size() * 8)) return false;

    uint full_bytes = difficulty / 8;
    uint remaining_bits = difficulty % 8;

    for (uint i = 0; i < full_bytes; i++) {
        if (static_cast<quint8>(hash[i]) != 0) return false;
    }

    if (remaining_bits > 0) {
        quint8 value = static_cast<quint8>(hash[full_bytes]);
        quint8 mask = static_cast<quint8>(0xFF << (8 - remaining_bits));

        if ((value & mask) != 0) return false;
    }

    return true;
}

void claim_admin_privilege(QTcpSocket* client_socket, asn1_node element){
    client_state_t &client_state = client_state_map[client_socket];
    QString key = asn1_read_string(element, "claim-admin-privilege.key");
    QString value = db_scalar(db,
                              "SELECT value FROM server_settings WHERE key = ? AND value = ? AND value != ''",
                              {"initial_admin_token", key}).toString();
    if (!value.isEmpty()){
        db_update( db, "UPDATE users SET is_admin = 1 WHERE id = ?", {qulonglong(client_state.id)});
        db_update( db, "UPDATE server_settings SET value = '' WHERE key = ?", {"initial_admin_token"});
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_CLAIM_ADMIN_PRIVILEGE, SUCCESS);
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_PERMS_UPDATED, SUCCESS, "1:1");
        recheck_active_user_permissions(client_state.id, 0);
    }else{
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_CLAIM_ADMIN_PRIVILEGE, FAILED);
    }

}

extern qint64 server_start_timestamp;

inline void handle_get_my_info(QTcpSocket* client_socket, asn1_node element) {
    Q_UNUSED(element);
    client_state_t &client_state = client_state_map[client_socket];
    if (client_state.state != SUCCESS) return;

    QSqlQuery q(db);
    q.prepare("SELECT uuid, name, avatar_path, created_at FROM users WHERE id = ?");
    q.addBindValue(qulonglong(client_state.id));
    if (!q.exec() || !q.next()) return;

    QString uuid = q.value(0).toString();
    QString name = q.value(1).toString();
    QString avatar = q.value(2).toString();
    uint64_t created_at = q.value(3).toULongLong();
    uint64_t uptime = (uint64_t)qMax((qint64)0, QDateTime::currentSecsSinceEpoch() - server_start_timestamp);

    asn1_node resp_elem = NULL;
    if (asn1_create_element(def.definitions, "ChatProtocol.ProtocolMessage", &resp_elem) == ASN1_SUCCESS) {
        asn1_write_value(resp_elem, "", "my-info", 1);
        asn1_write_unsigned64(resp_elem, "my-info.id", client_state.id);
        asn1_write_string(resp_elem, "my-info.uuid", uuid);
        asn1_write_string(resp_elem, "my-info.name", name);
        asn1_write_string(resp_elem, "my-info.avatar", avatar);
        asn1_write_unsigned64(resp_elem, "my-info.created-at", created_at);
        asn1_write_unsigned64(resp_elem, "my-info.server-uptime", uptime);
        asn1_server_send_packet(client_socket, resp_elem);
        asn1_delete_structure(&resp_elem);
    }
}

inline void handle_poke_user(QTcpSocket* client_socket, asn1_node element) {
    client_state_t &client_state = client_state_map[client_socket];
    if (client_state.state != SUCCESS) return;

    uint64_t target_user_id = asn1_read_int(element, "poke-user.target-user-id");
    QString msg = asn1_read_string(element, "poke-user.message").trimmed();

    if (target_user_id == 0 || target_user_id == client_state.id) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_POKE_USER, FAILED, "Cannot poke yourself");
        return;
    }

    static QMap<uint64_t, qint64> last_poke_timestamps;
    qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
    if (last_poke_timestamps.contains(client_state.id)) {
        qint64 diff = now_ms - last_poke_timestamps[client_state.id];
        if (diff < 5000) {
            int remain_sec = qCeil((5000 - diff) / 1000.0);
            send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_POKE_USER, FAILED,
                                    QString("Poke on cooldown (%1s)").arg(remain_sec));
            return;
        }
    }

    QTcpSocket *target_socket = nullptr;
    QString target_name;
    for (auto it = client_state_map.begin(); it != client_state_map.end(); ++it) {
        if (it.value().id == target_user_id && it.value().state == SUCCESS && it.key() && it.key()->isOpen()) {
            target_socket = it.key();
            target_name = it.value().pending_name;
            break;
        }
    }

    if (!target_socket) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_POKE_USER, FAILED, "User is not online");
        return;
    }

    last_poke_timestamps[client_state.id] = now_ms;

    QString poke_payload = QString("%1:%2:%3").arg(client_state.pending_name).arg(client_state.id).arg(msg);
    send_tcp_response_event(target_socket, ASN1_RESPONE_EVENT::RESPONSE_POKED, SUCCESS, poke_payload);
    send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_POKE_USER, SUCCESS, QString("Poked %1!").arg(target_name));
}

inline void send_member_list_packet(QTcpSocket* client_socket) {
    if (!client_socket || !client_socket->isOpen()) return;

    QSet<uint64_t> online_ids;
    for (const auto &st : client_state_map) {
        if (st.state == SUCCESS) online_ids.insert(st.id);
    }

    QSqlQuery q(db);
    if (!q.exec("SELECT id, name, COALESCE(avatar_path, ''), is_admin FROM users ORDER BY id ASC;")) {
        return;
    }

    struct temp_member_item_t {
        uint64_t id = 0;
        QString name;
        QString avatar;
        bool is_online = false;
        bool is_admin = false;
    };

    QList<temp_member_item_t> member_rows;
    while (q.next()) {
        temp_member_item_t m;
        m.id = q.value(0).toULongLong();
        m.name = q.value(1).toString();
        m.avatar = q.value(2).toString();
        m.is_admin = q.value(3).toInt() == 1;
        m.is_online = online_ids.contains(m.id);
        member_rows.append(m);
    }

    // Sort: Online first, then natural alphabetical
    std::sort(member_rows.begin(), member_rows.end(), [](const temp_member_item_t &a, const temp_member_item_t &b) {
        if (a.is_online != b.is_online) {
            return a.is_online > b.is_online;
        }
        return natural_sort_less_than(a.name, b.name);
    });

    asn1_node resp_elem = NULL;
    if (asn1_create_element(def.definitions, "ChatProtocol.ProtocolMessage", &resp_elem) != ASN1_SUCCESS) return;
    asn1_write_value(resp_elem, "", "member_list", 1);

    int idx = 1;
    for (const auto &m : member_rows) {
        asn1_write_value(resp_elem, "member_list", "NEW", 1);
        QString prefix = QString("member_list.?%1").arg(idx);
        asn1_write_unsigned64(resp_elem, (prefix + ".id").toUtf8().constData(), m.id);
        asn1_write_string(resp_elem, (prefix + ".name").toUtf8().constData(), m.name);
        asn1_write_string(resp_elem, (prefix + ".avatar").toUtf8().constData(), m.avatar);
        asn1_write_bool(resp_elem, (prefix + ".is-online").toUtf8().constData(), m.is_online);
        asn1_write_bool(resp_elem, (prefix + ".is-admin").toUtf8().constData(), m.is_admin);
        idx++;
    }

    asn1_server_send_packet(client_socket, resp_elem);
    asn1_delete_structure(&resp_elem);
}

inline void broadcast_member_list() {
    for (auto it = client_state_map.begin(); it != client_state_map.end(); ++it) {
        if (it.value().state == SUCCESS && it.key() && it.key()->isOpen()) {
            send_member_list_packet(it.key());
        }
    }
}

inline void handle_get_members(QTcpSocket* client_socket, asn1_node element) {
    Q_UNUSED(element);
    client_state_t &client_state = client_state_map[client_socket];
    if (client_state.state != SUCCESS) return;
    send_member_list_packet(client_socket);
}

inline void handle_get_member_detail(QTcpSocket* client_socket, asn1_node element) {
    client_state_t &client_state = client_state_map[client_socket];
    if (client_state.state != SUCCESS) return;

    uint64_t target_user_id = asn1_read_int(element, "get-member-detail-req.user-id");
    if (target_user_id == 0) return;

    QSqlQuery q(db);
    q.prepare("SELECT id, name, COALESCE(avatar_path, ''), created_at, is_admin FROM users WHERE id = ?");
    q.addBindValue(qulonglong(target_user_id));
    if (!q.exec() || !q.next()) return;

    uint64_t uid = q.value(0).toULongLong();
    QString name = q.value(1).toString();
    QString avatar = q.value(2).toString();
    uint64_t created_at = q.value(3).toULongLong();
    bool is_admin = q.value(4).toInt() == 1;

    bool is_online = false;
    for (const auto &st : client_state_map) {
        if (st.state == SUCCESS && st.id == uid) {
            is_online = true;
            break;
        }
    }

    QSqlQuery rq(db);
    rq.prepare("SELECT r.name FROM roles r JOIN user_roles ur ON r.id = ur.role_id WHERE ur.user_id = ? ORDER BY r.id ASC");
    rq.addBindValue(qulonglong(uid));
    QStringList role_names;
    if (rq.exec()) {
        while (rq.next()) {
            role_names.append(rq.value(0).toString());
        }
    }
    QString roles_csv = role_names.join(",");

    asn1_node resp_elem = NULL;
    if (asn1_create_element(def.definitions, "ChatProtocol.ProtocolMessage", &resp_elem) == ASN1_SUCCESS) {
        asn1_write_value(resp_elem, "", "member_detail", 1);
        asn1_write_unsigned64(resp_elem, "member_detail.id", uid);
        asn1_write_string(resp_elem, "member_detail.name", name);
        asn1_write_string(resp_elem, "member_detail.avatar", avatar);
        asn1_write_unsigned64(resp_elem, "member_detail.created-at", created_at);
        asn1_write_unsigned64(resp_elem, "member_detail.last-seen", is_admin ? 1 : 0);
        asn1_write_unsigned64(resp_elem, "member_detail.status", is_online ? 1 : 0);
        if (roles_csv.isEmpty()) {
            asn1_write_value(resp_elem, "member_detail.roles", NULL, 0);
        } else {
            QByteArray utf8 = roles_csv.toUtf8();
            asn1_write_value(resp_elem, "member_detail.roles", utf8.data(), utf8.size());
        }
        asn1_server_send_packet(client_socket, resp_elem);
        asn1_delete_structure(&resp_elem);
    }
}

inline void send_ban_list_packet(QTcpSocket* client_socket) {
    if (!client_socket || !client_socket->isOpen()) return;
    asn1_node elem = NULL;
    if (asn1_create_element(def.definitions, "ChatProtocol.ProtocolMessage", &elem) != ASN1_SUCCESS) return;
    asn1_write_value(elem, "", "ban-list", 1);

    QSqlQuery q(db);
    if (q.exec("SELECT user_id, name, COALESCE(reason, ''), banned_at FROM bans ORDER BY banned_at DESC")) {
        int idx = 1;
        while (q.next()) {
            asn1_write_value(elem, "ban-list", "NEW", 1);
            QString prefix = QString("ban-list.?%1").arg(idx);
            asn1_write_unsigned64(elem, (prefix + ".user-id").toUtf8().constData(), q.value(0).toULongLong());
            asn1_write_string(elem, (prefix + ".name").toUtf8().constData(), q.value(1).toString());
            asn1_write_string(elem, (prefix + ".reason").toUtf8().constData(), q.value(2).toString());
            asn1_write_unsigned64(elem, (prefix + ".banned-at").toUtf8().constData(), q.value(3).toULongLong());
            idx++;
        }
    }
    asn1_server_send_packet(client_socket, elem);
    asn1_delete_structure(&elem);
}

inline void handle_get_ban_list(QTcpSocket* client_socket, asn1_node element) {
    Q_UNUSED(element);
    if (!client_state_map.contains(client_socket)) return;
    client_state_t &client_state = client_state_map[client_socket];
    if (client_state.state != SUCCESS) return;
    if (!user_is_admin(client_state.id) && !user_has_permission(client_state.id, "u_can_ban_users")) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_BAN_USER, FAILED, "No permission to view ban list");
        return;
    }
    send_ban_list_packet(client_socket);
}

inline void handle_ban_user(QTcpSocket* client_socket, asn1_node element) {
    if (!client_state_map.contains(client_socket)) return;
    client_state_t &client_state = client_state_map[client_socket];
    if (client_state.state != SUCCESS) return;

    if (!user_is_admin(client_state.id) && !user_has_permission(client_state.id, "u_can_ban_users")) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_BAN_USER, FAILED, "No permission to ban users");
        return;
    }

    uint64_t target_user_id = asn1_read_int(element, "ban-user.user-id");
    QString reason = asn1_read_string(element, "ban-user.reason").trimmed();
    if (target_user_id == 0 || target_user_id == client_state.id) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_BAN_USER, FAILED, "Cannot ban yourself");
        return;
    }
    if (user_is_admin(target_user_id)) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_BAN_USER, FAILED, "Cannot ban an administrator");
        return;
    }

    QSqlQuery uq(db);
    uq.prepare("SELECT uuid, name FROM users WHERE id = ? LIMIT 1");
    uq.addBindValue(qulonglong(target_user_id));
    if (!uq.exec() || !uq.next()) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_BAN_USER, FAILED, "User not found");
        return;
    }
    QString target_uuid = uq.value(0).toString();
    QString target_name = uq.value(1).toString();

    QTcpSocket *target_socket = nullptr;
    QString target_ip;
    for (auto it = client_state_map.begin(); it != client_state_map.end(); ++it) {
        if (it.value().state == SUCCESS && it.value().id == target_user_id) {
            target_socket = it.key();
            target_ip = get_client_ip_str(target_socket);
            break;
        }
    }

    QSqlQuery bq(db);
    bq.prepare("INSERT INTO bans (user_id, uuid, name, ip, reason, banned_by, banned_at) "
               "VALUES (?, ?, ?, ?, ?, ?, ?) "
               "ON CONFLICT(user_id) DO UPDATE SET uuid=excluded.uuid, name=excluded.name, ip=excluded.ip, "
               "reason=excluded.reason, banned_by=excluded.banned_by, banned_at=excluded.banned_at");
    bq.addBindValue(qulonglong(target_user_id));
    bq.addBindValue(target_uuid);
    bq.addBindValue(target_name);
    bq.addBindValue(target_ip);
    bq.addBindValue(reason);
    bq.addBindValue(qulonglong(client_state.id));
    bq.addBindValue(QDateTime::currentSecsSinceEpoch());
    if (!bq.exec()) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_BAN_USER, FAILED, "Failed to save ban");
        return;
    }

    // Immediately disconnect banned user if online
    voice_room_remove_user(target_user_id);
    if (target_socket) {
        QString ban_msg = reason.isEmpty()
            ? "You have been banned from this server."
            : QString("You have been banned from this server: %1").arg(reason);
        send_tcp_response_event(target_socket, ASN1_RESPONE_EVENT::RESPONSE_BANNED, SUCCESS, ban_msg);
        client_state_map.remove(target_socket);
        QTimer::singleShot(200, target_socket, [target_socket]() {
            if (target_socket) target_socket->disconnectFromHost();
        });
    }

    broadcast_room_list();
    broadcast_member_list();
    send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_BAN_USER, SUCCESS,
                            QString("Banned %1").arg(target_name));
    send_ban_list_packet(client_socket);
}

inline void handle_unban_user(QTcpSocket* client_socket, asn1_node element) {
    if (!client_state_map.contains(client_socket)) return;
    client_state_t &client_state = client_state_map[client_socket];
    if (client_state.state != SUCCESS) return;

    if (!user_is_admin(client_state.id) && !user_has_permission(client_state.id, "u_can_ban_users")) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_UNBAN_USER, FAILED, "No permission to unban users");
        return;
    }

    uint64_t target_user_id = asn1_read_int(element, "unban-user.user-id");
    db_update(db, "DELETE FROM bans WHERE user_id = ?", {qulonglong(target_user_id)});

    send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_UNBAN_USER, SUCCESS, "Ban lifted");
    send_ban_list_packet(client_socket);
}

inline void handle_delete_user(QTcpSocket* client_socket, asn1_node element) {
    if (!client_state_map.contains(client_socket)) return;
    client_state_t &client_state = client_state_map[client_socket];
    if (client_state.state != SUCCESS) return;

    if (!user_is_admin(client_state.id)) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_DELETE_USER, FAILED, "Administrator privileges required");
        return;
    }

    uint64_t target_user_id = asn1_read_int(element, "delete-user.user-id");
    if (target_user_id == 0 || target_user_id == client_state.id) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_DELETE_USER, FAILED, "Cannot delete your own account");
        return;
    }
    if (user_is_admin(target_user_id)) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_DELETE_USER, FAILED, "Cannot delete an administrator");
        return;
    }

    QSqlQuery uq(db);
    uq.prepare("SELECT name, COALESCE(avatar_path, '') FROM users WHERE id = ? LIMIT 1");
    uq.addBindValue(qulonglong(target_user_id));
    if (!uq.exec() || !uq.next()) {
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_DELETE_USER, FAILED, "User not found");
        return;
    }
    QString target_name = uq.value(0).toString();
    QString avatar_path = uq.value(1).toString().trimmed();

    // Collect all uploaded files (images, videos, attachments) and message IDs before deleting from DB
    QStringList files_to_remove;
    if (!avatar_path.isEmpty()) {
        files_to_remove.append(avatar_path);
    }

    QList<QPair<uint64_t, uint64_t>> deleted_msgs; // (room_id, msg_id)
    QSqlQuery mq(db);
    mq.prepare("SELECT id, room_id, type, payload FROM messages WHERE sender_id = ?");
    mq.addBindValue(qulonglong(target_user_id));
    if (mq.exec()) {
        while (mq.next()) {
            uint64_t mid = mq.value(0).toULongLong();
            uint64_t rid = mq.value(1).toULongLong();
            int mtype = mq.value(2).toInt();
            deleted_msgs.append(qMakePair(rid, mid));
            if (mtype != MESSAGE_TYPE::TEXT) {
                QString rel = QString::fromUtf8(mq.value(3).toByteArray()).trimmed();
                if (!rel.isEmpty()) {
                    files_to_remove.append(rel);
                }
            }
        }
    }

    // Cascade delete in a single transaction
    db.transaction();
    bool ok = true;
    {
        QSqlQuery dq(db);
        dq.prepare("DELETE FROM messages WHERE sender_id = ?");
        dq.addBindValue(qulonglong(target_user_id));
        if (!dq.exec()) ok = false;
    }
    if (ok) {
        QSqlQuery dq(db);
        dq.prepare("DELETE FROM user_roles WHERE user_id = ?");
        dq.addBindValue(qulonglong(target_user_id));
        if (!dq.exec()) ok = false;
    }
    if (ok) {
        QSqlQuery dq(db);
        dq.prepare("DELETE FROM bans WHERE user_id = ?");
        dq.addBindValue(qulonglong(target_user_id));
        if (!dq.exec()) ok = false;
    }
    if (ok) {
        QSqlQuery dq(db);
        dq.prepare("DELETE FROM users WHERE id = ?");
        dq.addBindValue(qulonglong(target_user_id));
        if (!dq.exec()) ok = false;
    }

    if (!ok || !db.commit()) {
        db.rollback();
        send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_DELETE_USER, FAILED, "Database error while deleting user");
        return;
    }

    // Safely remove user's avatar and uploaded files from disk (strict path traversal guard)
    const QString base_dir = QCoreApplication::applicationDirPath();
    for (QString rel : files_to_remove) {
        rel.replace("\\", "/");
        if (rel.contains("..")) continue;
        if (!rel.startsWith("files/room/") && !rel.startsWith("files/avt/")) continue;
        QString abs_path = base_dir + "/" + rel;
        if (QFile::exists(abs_path)) {
            QFile::remove(abs_path);
        }
    }

    // Disconnect target user immediately if online
    voice_room_remove_user(target_user_id);
    QTcpSocket *target_socket = nullptr;
    for (auto it = client_state_map.begin(); it != client_state_map.end(); ++it) {
        if (it.value().state == SUCCESS && it.value().id == target_user_id) {
            target_socket = it.key();
            break;
        }
    }
    if (target_socket) {
        send_tcp_response_event(target_socket, ASN1_RESPONE_EVENT::RESPONSE_USER_DELETED, SUCCESS,
                                "Your account has been deleted by an administrator.");
        client_state_map.remove(target_socket);
        QTimer::singleShot(200, target_socket, [target_socket]() {
            if (target_socket) target_socket->disconnectFromHost();
        });
    }

    // Notify online clients currently viewing affected chat rooms to remove deleted messages
    for (const auto &pair : deleted_msgs) {
        uint64_t rid = pair.first;
        uint64_t mid = pair.second;
        asn1_node del_elem = NULL;
        if (asn1_create_element(def.definitions, "ChatProtocol.ProtocolMessage", &del_elem) == ASN1_SUCCESS) {
            asn1_write_value(del_elem, "", "delete-msg", 1);
            asn1_write_unsigned64(del_elem, "delete-msg.room-id", rid);
            asn1_write_unsigned64(del_elem, "delete-msg.msg-id", mid);
            for (auto it = client_state_map.begin(); it != client_state_map.end(); ++it) {
                if (it.value().state == SUCCESS && it.value().current_chat_room_id == rid &&
                    it.key() && it.key()->isOpen()) {
                    asn1_server_send_packet(it.key(), del_elem);
                }
            }
            asn1_delete_structure(&del_elem);
        }
    }

    broadcast_room_list();
    broadcast_member_list();
    send_tcp_response_event(client_socket, ASN1_RESPONE_EVENT::RESPONSE_DELETE_USER, SUCCESS,
                            QString("Deleted %1 and all associated data").arg(target_name));
    send_ban_list_packet(client_socket);
}


#endif // USER_H
