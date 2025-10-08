#pragma once

#include <stdint.h>
#include <stddef.h>

// #define MAVLINK_ENCRYPT_DEBUG
#define ENCRYPT_ALL_TRAFFIC 1
#define ENCRYPTION_MARKER 0xAAAABBBB



//include tiny_aes
extern "C" {
	#include <tiny_aes/aes.h>
	}


class MAVLinkCrypto {
public:
    MAVLinkCrypto();
    ~MAVLinkCrypto() = default;

    bool init(const uint8_t key[16]);
    bool encrypt_message(uint8_t *buffer, size_t length, uint8_t msgid);
    bool decrypt_message(uint8_t *buffer, size_t length, uint8_t msgid);

    bool encrypt_buffer(uint8_t *buffer, size_t length);
    bool decrypt_buffer(uint8_t *buffer, size_t length);

    // New stream-based functions
    bool encrypt_buffer_stream(uint8_t *buffer, size_t length);
    bool decrypt_buffer_stream(uint8_t *buffer, size_t length);

    // Stream management
    void reset_stream_position();
    uint64_t get_stream_position() const { return _stream_position; }

    static bool should_encrypt_message(uint8_t msgid);
    void increment_boot_count();
    uint32_t get_boot_count() const { return _boot_count; }
    void set_remote_boot_count(uint32_t count);

private:
    struct AES_ctx _aes_ctx;
    uint8_t _counter[16];
    uint64_t _packet_counter;
    bool _initialized;

    // New stream positioning
    uint64_t _stream_position;
    uint64_t _current_block_size;

    void update_counter();
    void update_counter_for_position(uint64_t position);
    uint32_t _boot_count;
    uint32_t _remote_boot_count;
};

// Message types that should be encrypted
enum class EncryptedMsgTypes : uint8_t {
    HEARTBEAT = 0,
    COMMAND_LONG = 76,
    COMMAND_INT = 75,
    MISSION_ITEM = 39,
    MISSION_ITEM_INT = 73,
    PARAM_SET = 23,
    PARAM_REQUEST_WRITE = 32,
    SYSTEM_TIME = 2,            // Time synchronization
    PING = 4,                   // Connection testing
    SYSTEM_STATUS = 1,          // System health status
    AUTOPILOT_VERSION = 148,    // Capability announcement
};
