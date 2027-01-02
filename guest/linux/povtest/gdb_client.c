/// S2E Selective Symbolic Execution Platform
///
/// Copyright (c) 2026 Vitaly Chipounov
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in all
/// copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.

/// This is a minimal client for the gdb remote protocol. It has just enough
/// functionality to get the registers of a program that crashes.

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "gdb_client.h"

// Signal numbers of the gdb remote protocol. They do not depend on the target.
#define GDB_SIGNAL_TRAP 5
#define GDB_SIGNAL_BUS  10
#define GDB_SIGNAL_SEGV 11

#define CONNECT_TIMEOUT_MS  10000
#define CONNECT_INTERVAL_MS 50

int gdb_connect(const char *path) {
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "Socket path %s is too long\n", path);
        return -1;
    }
    strcpy(addr.sun_path, path);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "Could not create gdb socket: %s\n", strerror(errno));
        return -1;
    }

    for (int elapsed = 0; elapsed < CONNECT_TIMEOUT_MS; elapsed += CONNECT_INTERVAL_MS) {
        if (connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == 0) {
            return fd;
        }
        usleep(CONNECT_INTERVAL_MS * 1000);
    }

    fprintf(stderr, "Could not connect to the gdb server on %s: %s\n", path, strerror(errno));
    close(fd);
    return -1;
}

static int read_char(int fd) {
    unsigned char c;
    ssize_t ret;
    do {
        ret = read(fd, &c, 1);
    } while (ret < 0 && errno == EINTR);
    return ret == 1 ? c : -1;
}

static int write_all(int fd, const char *data, size_t size) {
    while (size > 0) {
        ssize_t ret = send(fd, data, size, MSG_NOSIGNAL);
        if (ret < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        data += ret;
        size -= ret;
    }
    return 0;
}

static int send_packet(int fd, const char *data) {
    uint8_t checksum = 0;
    for (const char *c = data; *c; ++c) {
        checksum += *c;
    }

    char packet[32];
    int size = snprintf(packet, sizeof(packet), "$%s#%02x", data, checksum);
    if (size < 0 || size >= (int) sizeof(packet)) {
        return -1;
    }

    return write_all(fd, packet, size);
}

/// Receives a packet and acknowledges it. The transport is reliable, so there is no need to
/// verify the checksum. Data that does not fit in the buffer is dropped.
static int receive_packet(int fd, char *data, size_t size) {
    int c;

    // Skip acknowledgments
    do {
        c = read_char(fd);
        if (c < 0) {
            return -1;
        }
    } while (c != '$');

    size_t count = 0;
    while ((c = read_char(fd)) != '#') {
        if (c < 0) {
            return -1;
        }
        if (count + 1 < size) {
            data[count++] = c;
        }
    }
    data[count] = 0;

    if (read_char(fd) < 0 || read_char(fd) < 0) {
        return -1;
    }

    return write_all(fd, "+", 1);
}

static int read_registers(int fd, uint32_t regs[GDB_REG_COUNT]) {
    char reply[GDB_REG_COUNT * 8 + 1];
    if (send_packet(fd, "g") < 0 || receive_packet(fd, reply, sizeof(reply)) < 0) {
        return -1;
    }

    for (int i = 0; i < GDB_REG_COUNT; ++i) {
        uint32_t value;
        if (sscanf(reply + i * 8, "%8x", &value) != 1) {
            return -1;
        }
        // Registers are encoded in the byte order of the target
        regs[i] = __builtin_bswap32(value);
    }

    return 0;
}

int gdb_run_until_segfault(int fd, uint32_t regs[GDB_REG_COUNT]) {
    char packet[256] = "c";

    while (1) {
        if (send_packet(fd, packet) < 0 || receive_packet(fd, packet, sizeof(packet)) < 0) {
            fprintf(stderr, "Lost connection to the gdb server\n");
            return -1;
        }

        switch (packet[0]) {
            case 'S':
            case 'T':
                break;

            case 'W':
            case 'X':
                return 0;

            default:
                fprintf(stderr, "Unexpected gdb packet: %s\n", packet);
                return -1;
        }

        unsigned sig;
        if (sscanf(packet + 1, "%2x", &sig) != 1) {
            fprintf(stderr, "Unexpected gdb packet: %s\n", packet);
            return -1;
        }

        if (sig == GDB_SIGNAL_SEGV || sig == GDB_SIGNAL_BUS) {
            if (read_registers(fd, regs) < 0) {
                fprintf(stderr, "Could not read registers from the gdb server\n");
                return -1;
            }
            return 1;
        }

        // Pass the signal to the program, except for debugger traps
        if (sig == GDB_SIGNAL_TRAP) {
            strcpy(packet, "c");
        } else {
            snprintf(packet, sizeof(packet), "C%02x", sig);
        }
    }
}
