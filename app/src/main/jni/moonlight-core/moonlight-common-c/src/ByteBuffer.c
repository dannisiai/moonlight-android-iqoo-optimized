#include "ByteBuffer.h"

void BbInitializeWrappedBuffer(PBYTE_BUFFER buff, char* data, int offset, int length, int byteOrder) {
    buff->buffer = data + offset;
    buff->length = length > 0 ? length : 0;
    buff->position = 0;
    buff->byteOrder = byteOrder;
}

static inline bool bbHasRemaining(const BYTE_BUFFER* buff, int needed) {
    if (buff->position > buff->length) {
        return false;
    }
    if (needed < 0 || (unsigned int)needed > buff->length - buff->position) {
        return false;
    }
    return true;
}

// Get the long long in the correct byte order
static uint64_t byteSwap64(PBYTE_BUFFER buff, uint64_t l) {
    if (buff->byteOrder == BYTE_ORDER_BIG) {
        return BE64(l);
    }
    else {
        return LE64(l);
    }
}

// Get the int in the correct byte order
static uint32_t byteSwap32(PBYTE_BUFFER buff, uint32_t i) {
    if (buff->byteOrder == BYTE_ORDER_BIG) {
        return BE32(i);
    }
    else {
        return LE32(i);
    }
}

// Get the short in the correct byte order
static uint16_t byteSwap16(PBYTE_BUFFER buff, uint16_t s) {
    if (buff->byteOrder == BYTE_ORDER_BIG) {
        return BE16(s);
    }
    else {
        return LE16(s);
    }
}

bool BbAdvanceBuffer(PBYTE_BUFFER buff, int offset) {
    if (buff->position > buff->length) {
        return false;
    }
    int64_t nextPos = (int64_t)buff->position + (int64_t)offset;
    if (nextPos < 0 || nextPos > (int64_t)buff->length) {
        return false;
    }

    buff->position = (unsigned int)nextPos;

    return true;
}

// Get a variable number of bytes from the byte buffer (all or nothing though)
bool BbGetBytes(PBYTE_BUFFER buff, uint8_t* data, int length) {
    if (length < 0) {
        return false;
    }
    if (!bbHasRemaining(buff, length)) {
        memset(data, 0, (size_t)length);
        return false;
    }

    memcpy(data, &buff->buffer[buff->position], (size_t)length);
    buff->position += length;

    return true;
}

// Get a byte from the byte buffer
bool BbGet8(PBYTE_BUFFER buff, uint8_t* c) {
    return BbGetBytes(buff, c, (int)sizeof(*c));
}

// Get a short from the byte buffer
bool BbGet16(PBYTE_BUFFER buff, uint16_t* s) {
    if (!bbHasRemaining(buff, (int)sizeof(*s))) {
        *s = 0;
        return false;
    }

    memcpy(s, &buff->buffer[buff->position], sizeof(*s));
    buff->position += (int)sizeof(*s);

    *s = byteSwap16(buff, *s);

    return true;
}

// Get an int from the byte buffer
bool BbGet32(PBYTE_BUFFER buff, uint32_t* i) {
    if (!bbHasRemaining(buff, (int)sizeof(*i))) {
        *i = 0;
        return false;
    }

    memcpy(i, &buff->buffer[buff->position], sizeof(*i));
    buff->position += (int)sizeof(*i);

    *i = byteSwap32(buff, *i);

    return true;
}

// Put an int into the byte buffer
bool BbPut32(PBYTE_BUFFER buff, uint32_t i) {
    if (!bbHasRemaining(buff, (int)sizeof(i))) {
        return false;
    }

    i = byteSwap32(buff, i);

    memcpy(&buff->buffer[buff->position], &i, sizeof(i));
    buff->position += (int)sizeof(i);

    return true;
}

// Put a long into the byte buffer
bool BbPut64(PBYTE_BUFFER buff, uint64_t l) {
    if (!bbHasRemaining(buff, (int)sizeof(l))) {
        return false;
    }

    l = byteSwap64(buff, l);

    memcpy(&buff->buffer[buff->position], &l, sizeof(l));
    buff->position += (int)sizeof(l);

    return true;
}
