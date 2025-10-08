#include "mavlink_crypto.h"
#include <string.h>
#include <px4_platform_common/log.h>

MAVLinkCrypto::MAVLinkCrypto() :
	_packet_counter(0),
	_initialized(false),
	_stream_position(0),
	_current_block_size(0),
	_boot_count(1),           // Start at 1
	_remote_boot_count(0)     // Initialize to 0
{
	memset(&_aes_ctx, 0, sizeof(_aes_ctx));
	memset(_counter, 0, sizeof(_counter));
}

void MAVLinkCrypto::increment_boot_count()
{
	_boot_count++;
	// Reset stream position when boot count changes
	reset_stream_position();
}

void MAVLinkCrypto::set_remote_boot_count(uint32_t count)
{
	// If remote side has restarted, reset our encryption state
	if (count != _remote_boot_count) {
		_remote_boot_count = count;
		reset_stream_position();
		// Log the reset for debugging
#ifdef MAVLINK_CRYPTO_DEBUG
		PX4_INFO("Remote system restarted (boot count: %u) - Resetting encryption state", count);
#endif
	}
}

bool MAVLinkCrypto::init(const uint8_t key[16])
{
	if (!key) {
		return false;
	}

	// Initialize AES context with key
	AES_init_ctx(&_aes_ctx, key);

	// Initialize counter (first 8 bytes can be random/fixed, last 8 bytes will be packet counter)
	memset(_counter, 0, 16);
	_packet_counter = 0;
	_initialized = true;

	return true;
}


void MAVLinkCrypto::update_counter()
{
	// Increment packet counter and update counter block
	_packet_counter++;
	memcpy(_counter + 8, &_packet_counter, 8);		//1 byte update
}


void MAVLinkCrypto::update_counter_for_position(uint64_t position)
{
	// New method: Use absolute byte position as counter
	memset(_counter, 0, 16);
	memcpy(_counter + 8, &position, 8);
}

bool MAVLinkCrypto::encrypt_message(uint8_t *buffer, size_t length, uint8_t msgid)
{
	if (!_initialized || !buffer || length == 0) {
		return false;
	}

	if (!should_encrypt_message(msgid)) {
		return true; // Not an error, just don't encrypt
	}

	// Update counter for CTR mode
	update_counter();

	// Set IV for this encryption
	AES_ctx_set_iv(&_aes_ctx, _counter);

	// Encrypt using CTR mode (no padding needed)
	AES_CTR_xcrypt_buffer(&_aes_ctx, buffer, length);

	return true;
}


bool MAVLinkCrypto::decrypt_message(uint8_t *buffer, size_t length, uint8_t msgid)
{
	// IN CTR mode decryption is identical to encryption
	return encrypt_message(buffer, length, msgid);
}


bool MAVLinkCrypto::encrypt_buffer(uint8_t *buffer, size_t length)
{
	if (!_initialized || !buffer || length == 0) {
		return false;
	}

	// Update counter for CTR mode
	update_counter();

	// Set IV for this encryption
	AES_ctx_set_iv(&_aes_ctx, _counter);

	// Encrypt using CTR mode (no padding required for this mode of operation)
	AES_CTR_xcrypt_buffer(&_aes_ctx, buffer, length);

	return true;
}


// NEW STREAM-BASED FUNCTIONS (for fragmented data)
bool MAVLinkCrypto::encrypt_buffer_stream(uint8_t *buffer, size_t length)
{
	if (!_initialized || !buffer || length == 0) {
		return false;
	}


	// Process each chunk of 16 bytes (AES block size)
	size_t processed = 0;

	while (processed < length) {
		// Calculate how many bytes to process in this iteration
		size_t chunk_size = (length - processed > 16) ? 16 : (length - processed);

		// Set counter based on current stream position
		uint64_t current_position = _stream_position + processed;
		update_counter_for_position(current_position / 16); // Block number

		// Set IV and encrypt this chunk
		AES_ctx_set_iv(&_aes_ctx, _counter);
		AES_CTR_xcrypt_buffer(&_aes_ctx, buffer + processed, chunk_size);

		processed += chunk_size;
	}


	// Update stream position
	_stream_position += length;
	_current_block_size += length;

	return true;
}


bool MAVLinkCrypto::decrypt_buffer_stream(uint8_t *buffer, size_t length)
{
	// In CTR mode, decryption is identical to encryption
	return encrypt_buffer_stream(buffer, length);
}


void MAVLinkCrypto::reset_stream_position()
{
	_stream_position = 0;
	_current_block_size = 0;
}


bool MAVLinkCrypto::should_encrypt_message(uint8_t msgid)
{
	switch (msgid) {
	case 0:   	// HEARTBEAT
	case 1:   	// SYS_STATUS
	case 2:   	// SYSTEM_TIME
	case 4:   	// PING
	case 30:  	// ATTITUDE
	case 33:  	// GLOBAL_POSITION_INT
	case 74:	// VFR_HUD
	case 76:  	// COMMAND_LONG
	case 77:  	// COMMAND_ACK
		return true;

	default:
		return false;
	}
}
