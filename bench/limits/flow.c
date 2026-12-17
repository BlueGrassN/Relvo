// Inherited socket pairs only. No address input, socket creation or connect.
// Every TCP block and UDP datagram is verified, including its stream and sequence.
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

enum { MAX_STREAMS = 256, BLOCK = 131072, PACKET = 1200, TICK = 200000 };
static const uint64_t NS = 1000000000;
static uint64_t start_ns, duration_ns, packet_ns;
static pthread_barrier_t ready;

struct flow {
    int writer, reader;
    uint64_t id, sent, received, last_tx, last_rx, reordered, largest;
    pthread_t tx, rx;
};

static void check(int success, const char *message) {
    if (!success) {
        fprintf(stderr, "flow integrity or I/O failure (%s)\n", message);
        _exit(2);
    }
}

static int integer(const char *s, int low, int high) {
    char *end;
    long n = strtol(s, &end, 10);
    check(*s && !*end && low <= n && n <= high, "argument");
    return (int)n;
}

static uint64_t now(void) {
    struct timespec t;
    check(clock_gettime(CLOCK_MONOTONIC, &t) == 0, "clock");
    return t.tv_sec * NS + t.tv_nsec;
}

static void wait_until(uint64_t target) {
    struct timespec t = {target / NS, target % NS};
    int err;
    do {
        err = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL);
    } while (err == EINTR);
    check(!err, "sleep");
}

static void prepare(struct flow *f, unsigned char *buffer) {
    uint64_t state = f->id;
    size_t length = packet_ns ? PACKET : BLOCK;
    for (size_t i = 0; i < length; ++i) {
        state = state * 6364136223846793005ULL + 1;
        buffer[i] = state >> 56;
    }
    pthread_barrier_wait(&ready);
    pthread_barrier_wait(&ready);
    wait_until(start_ns);
}

static void *send_blocks(void *arg) {
    struct flow *f = arg;
    unsigned char buffer[BLOCK];
    prepare(f, buffer);
    const size_t length = packet_ns ? PACKET : BLOCK;
    const uint64_t end = start_ns + duration_ns;
    while (now() < end) {
        // Small paced batches per socket. Never compensate after the deadline.
        if (packet_ns && f->sent * packet_ns >= now() - start_ns) {
            uint64_t slot = (f->sent * packet_ns / TICK + 1) * TICK;
            if (slot >= duration_ns) break;
            wait_until(start_ns + slot);
            continue;
        }
        memcpy(buffer, &f->sent, sizeof(f->sent));
        size_t off = 0;
        while (off < length) {
            ssize_t n = send(f->writer, buffer + off, length - off, MSG_NOSIGNAL);
            check(n > 0 && (!packet_ns || n == PACKET), "send");
            off += n;
        }
        ++f->sent;
    }
    f->last_tx = now();
    if (!packet_ns) check(shutdown(f->writer, SHUT_WR) == 0, "shutdown");
    return NULL;
}

static void *read_blocks(void *arg) {
    struct flow *f = arg;
    unsigned char expected[BLOCK], buffer[BLOCK];
    prepare(f, expected);
    const int length = packet_ns ? PACKET : BLOCK;
    size_t slots = packet_ns ? duration_ns / packet_ns + 2 : 1;
    unsigned char *seen = calloc(slots, 1);
    check(seen != NULL, "sequence tracking");
    while (1) {
        ssize_t n = recv(f->reader, buffer, length, packet_ns ? MSG_TRUNC : MSG_WAITALL);
        uint64_t timestamp = now();
        if (packet_ns && n < 0 && errno == EAGAIN) {
            if (timestamp >= start_ns + duration_ns + NS / 10) break;
            continue;
        }
        if (!n && !packet_ns) break;
        check(n == length, "read exact block");
        uint64_t seq = f->received;
        if (packet_ns) {
            memcpy(&seq, buffer, sizeof(seq));
            check(seq < slots && !seen[seq], "packet duplicate or out of range");
            seen[seq] = 1;
            if (seq < f->largest) ++f->reordered;
            else f->largest = seq;
        }
        memcpy(expected, &seq, sizeof(seq));
#ifdef SAMPLE_EDGES
        check(memcmp(expected, buffer, 32) == 0 &&
              memcmp(expected + length - 32, buffer + length - 32, 32) == 0, "edges");
#else
        check(memcmp(expected, buffer, length) == 0, "payload");
#endif
        ++f->received;
        f->last_rx = timestamp;
        check(timestamp < start_ns + duration_ns + NS * 5, "drain timeout");
    }
    free(seen);
    return NULL;
}

static void ready_socket(int fd) {
    int type;
    socklen_t len = sizeof(type);
    struct timeval t = packet_ns ? (struct timeval){0, 100000} : (struct timeval){5, 0};
    check(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0, "socket type");
    check(type == (packet_ns ? SOCK_DGRAM : SOCK_STREAM), "protocol");
    check(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof(t)) == 0, "rcv timeout");
    check(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof(t)) == 0, "snd timeout");
}

int main(int argc, char **argv) {
    check(argc >= 5 && argc <= 3 + 2 * MAX_STREAMS && argc % 2 == 1, "args");
    int streams = (argc - 3) / 2;
    duration_ns = integer(argv[1], 100, 30000) * (NS / 1000);
    int mbps = integer(argv[2], 0, 20000);
    packet_ns = mbps ? ((uint64_t)PACKET * 8 * streams * 1000 + mbps - 1) / mbps : 0;
    struct flow flows[MAX_STREAMS] = {0};
    check(!pthread_barrier_init(&ready, NULL, 2 * streams + 1), "barrier");
    for (int i = 0; i < streams; ++i) {
        struct flow *f = &flows[i];
        f->id = i + 1;
        f->writer = integer(argv[3 + i * 2], 3, 1048576);
        f->reader = integer(argv[4 + i * 2], 3, 1048576);
        ready_socket(f->writer);
        ready_socket(f->reader);
        check(!pthread_create(&f->rx, NULL, read_blocks, f), "reader");
        check(!pthread_create(&f->tx, NULL, send_blocks, f), "writer");
    }
    pthread_barrier_wait(&ready);
    start_ns = now() + NS / 200;
    pthread_barrier_wait(&ready);
    uint64_t tx = 0, rx = 0, reordered = 0, last_tx = start_ns, last_rx = start_ns;
#ifdef SAMPLE_EDGES
    printf("{\"validation\":\"edges\",\"stream_units\":[");
#else
    printf("{\"validation\":\"full\",\"stream_units\":[");
#endif
    for (int i = 0; i < streams; ++i) {
        struct flow *f = &flows[i];
        check(!pthread_join(f->tx, NULL) && !pthread_join(f->rx, NULL), "join");
        check(f->sent >= f->received && f->received && f->largest < f->sent, "counters");
        check(packet_ns || f->sent == f->received, "TCP loss");
        printf("%s[%" PRIu64 ",%" PRIu64 "]", i ? "," : "", f->sent, f->received);
        tx += f->sent;
        rx += f->received;
        reordered += f->reordered;
        if (last_tx < f->last_tx) last_tx = f->last_tx;
        if (last_rx < f->last_rx) last_rx = f->last_rx;
    }
    printf("],\"tx_units\":%" PRIu64 ",\"rx_units\":%" PRIu64 ",\"reordered\":%" PRIu64
           ",\"unit_bytes\":%d,\"tx_ns\":%" PRIu64 ",\"rx_ns\":%" PRIu64 "}\n",
           tx, rx, reordered, packet_ns ? PACKET : BLOCK, last_tx - start_ns, last_rx - start_ns);
    return 0;
}
