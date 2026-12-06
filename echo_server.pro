QT = core network sql

CONFIG += c++20 cmdline
VERSION = 1.0.4
DEFINES += ECHO_SERVER_VERSION=\\\"$$VERSION\\\"

# Release build size optimizations (strip symbols + dead-code elimination)
CONFIG(release, debug|release) {
    QMAKE_CXXFLAGS_RELEASE += -Os -ffunction-sections -fdata-sections
    QMAKE_CFLAGS_RELEASE   += -Os -ffunction-sections -fdata-sections
    QMAKE_LFLAGS_RELEASE   += -Wl,--gc-sections -s
}

# You can make your code fail to compile if it uses deprecated APIs.
# In order to do so, uncomment the following line.
#DEFINES += QT_DISABLE_DEPRECATED_BEFORE=0x060000    # disables all the APIs deprecated before Qt 6.0.0
win32 {
    QMAKE_LIBS += -ltasn1 -lz -lbcrypt -lcrypt32
}
unix {
    QMAKE_LIBS += -ltasn1 -lz
    QMAKE_LFLAGS += -Wl,-rpath,\'\$\$ORIGIN/lib\'
}

SOURCE_SQL_DIR = $$PWD/sql
SOURCE_ASN1_DEF = $$PWD/ChatProtocol.asn
win32 {
    CONFIG(debug, debug|release) {
        DEST_SQL_DIR = $$OUT_PWD/debug/sql
        DEST_DIR = $$OUT_PWD/debug
    } else {
        DEST_SQL_DIR = $$OUT_PWD/release/sql
        DEST_DIR = $$OUT_PWD/release
    }
    SOURCE_SQL_DIR ~= s,/,\\,g
    DEST_SQL_DIR   ~= s,/,\\,g
    DEST_DIR ~= s,/,\\,g
    SOURCE_ASN1_DEF ~= s,/,\\,g
} else {
    DEST_SQL_DIR = $$OUT_PWD/sql
    DEST_DIR = $$OUT_PWD
}


copy_sql.commands = $(COPY_DIR) $$SOURCE_SQL_DIR $$DEST_SQL_DIR
copy_asn1.commands = $(COPY_FILE) $$SOURCE_ASN1_DEF $$DEST_DIR

QMAKE_EXTRA_TARGETS += copy_asn1 copy_sql
POST_TARGETDEPS += copy_asn1 copy_sql

SOURCES += \
        main.cpp

# Default rules for deployment.
qnx: target.path = /tmp/$${TARGET}/bin
else: unix:!android: target.path = /opt/$${TARGET}/bin
!isEmpty(target.path): INSTALLS += target

HEADERS += \
    common/functions.h \
    db/db.h \
    common/types.h \
    db/user.h \
    functions/file.h \
    functions/role.h \
    functions/room.h \
    functions/stream.h \
    functions/user.h \
    functions/voice.h \
    utils/asn1_parser.h \
    utils/udp_crypto.h \
    utils/zlib_helper.h \
