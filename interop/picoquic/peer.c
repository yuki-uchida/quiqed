/* The program `peer` of docs/endpoint.md on picoquic, a partner that has several paths and was written by others.
 * `build.py` builds it. picoquic keeps its own defaults. It chooses its suite and group itself, so it has no
 * `--suite` and `--group`, and it cannot claim that a ticket is older than it is. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "picoquic.h"
#include "picoquic_internal.h"
#include "picoquic_packet_loop.h"
#include "picoquic_utils.h"
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <picotls.h>
#include <picotls/openssl.h>

#define ALPN "hq-interop"
#define PERIOD 251
#define BLOCK 65536
#define MAX_REQUEST 1024
#define MAX_LOCALS 8

/* Byte `i` of every answer is `i` modulo 251. */
static uint8_t pattern[PERIOD + BLOCK];

static void fail(const char* what, uint64_t code)
{
    fprintf(stderr, "%s (0x%llx)\n", what, (unsigned long long)code);
    exit(1);
}

static ptls_iovec_t read_file(const char* path)
{
    ptls_iovec_t data = { NULL, 0 };
    FILE* file = picoquic_file_open(path, "rb");
    if (file == NULL || fseek(file, 0, SEEK_END) != 0) {
        fail(path, 0);
    }
    data.len = (size_t)ftell(file);
    data.base = malloc(data.len + 1);
    if (data.base == NULL || fseek(file, 0, SEEK_SET) != 0 || fread(data.base, 1, data.len, file) != data.len) {
        fail(path, 0);
    }
    fclose(file);
    return data;
}

static void address_of(const char* text, struct sockaddr_storage* address)
{
    char host[64];
    const char* colon = strrchr(text, ':');
    int named = 0;
    if (colon == NULL || (size_t)(colon - text) >= sizeof(host)) {
        fail("no address", 0);
    }
    memcpy(host, text, (size_t)(colon - text));
    host[colon - text] = 0;
    if (picoquic_get_server_address(host, atoi(colon + 1), address, &named) != 0 || named) {
        fail("no address", 0);
    }
    if (address->ss_family != AF_INET) {
        fail("not an IPv4 address", 0);
    }
}

static void set_paths(picoquic_quic_t* quic, int paths)
{
    if (paths > 1) {
        picoquic_set_default_multipath_option(quic, 1);
        picoquic_set_default_tp_value(quic, picoquic_tp_initial_max_path_id, (uint64_t)paths - 1);
    }
}

/* The server */

typedef struct {
    char request[MAX_REQUEST + 1];
    size_t length;
    uint64_t size, sent;
} answer_t;

static int serve(picoquic_cnx_t* cnx, uint64_t stream_id, uint8_t* bytes, size_t length,
    picoquic_call_back_event_t event, void* context, void* stream_context)
{
    answer_t* answer = (answer_t*)stream_context;
    (void)context;
    switch (event) {
    case picoquic_callback_stream_data:
    case picoquic_callback_stream_fin:
        /* Only the client's bidirectional streams carry requests. */
        if (stream_id % 4 != 0) {
            return -1;
        }
        if (answer == NULL) {
            answer = calloc(1, sizeof(answer_t));
            if (answer == NULL || picoquic_set_app_stream_ctx(cnx, stream_id, answer) != 0) {
                return -1;
            }
        }
        if (answer->length + length > MAX_REQUEST) {
            return picoquic_reset_stream(cnx, stream_id, 1);
        }
        if (length > 0) {
            memcpy(answer->request + answer->length, bytes, length);
            answer->length += length;
        }
        if (event == picoquic_callback_stream_fin) {
            unsigned long long size;
            if (sscanf(answer->request, "GET /%llu", &size) != 1) {
                return picoquic_reset_stream(cnx, stream_id, 1);
            }
            answer->size = size;
            return picoquic_mark_active_stream(cnx, stream_id, 1, answer);
        }
        break;
    case picoquic_callback_prepare_to_send: {
        uint64_t left = answer->size - answer->sent;
        size_t now = left < length ? (size_t)left : length;
        uint8_t* out;
        if (now > BLOCK) {
            now = BLOCK;
        }
        out = picoquic_provide_stream_data_buffer(bytes, now, now == left, now < left);
        if (out == NULL) {
            return -1;
        }
        memcpy(out, pattern + answer->sent % PERIOD, now);
        answer->sent += now;
        break;
    }
    case picoquic_callback_stream_released:
        free(answer);
        break;
    case picoquic_callback_close:
    case picoquic_callback_application_close: {
        uint64_t error = picoquic_get_local_error(cnx);
        if (error == 0) {
            error = picoquic_get_remote_error(cnx);
        }
        if (error == 0) {
            error = picoquic_get_application_error(cnx);
        }
        if (error != 0) {
            fprintf(stderr, "connection closed: 0x%llx\n", (unsigned long long)error);
        }
        break;
    }
    default:
        break;
    }
    return 0;
}

static picoquic_thread_return_t until_input_ends(void* unused)
{
    (void)unused;
    while (getchar() != EOF) {
    }
    /* Not `exit`, which cleans up while the main thread is still inside the library. */
    _Exit(0);
}

/* The port of `picoquic_packet_loop_port_update`. picoquic puts it into the address as the number that it is,
 * not in the order of the network. */
static uint16_t own_port(const void* address)
{
    return (uint16_t)((const struct sockaddr_in*)address)->sin_port;
}

static int listening(picoquic_quic_t* quic, picoquic_packet_loop_cb_enum event, void* context, void* argument)
{
    (void)quic;
    (void)context;
    if (event == picoquic_packet_loop_port_update) {
        printf("listening 127.0.0.1:%d\n", own_port(argument));
        fflush(stdout);
    }
    return 0;
}

static void server(const char* address, char* certificates, const char* key_file, int paths, int retry, int early)
{
    static ptls_openssl_sign_certificate_t signer;
    picoquic_packet_loop_param_t param = { 0 };
    picoquic_thread_t thread;
    struct sockaddr_storage local;
    ptls_iovec_t key = read_file(key_file);
    const uint8_t* at = key.base;
    ptls_iovec_t chain[8];
    ptls_iovec_t* certs;
    size_t count = 0;
    EVP_PKEY* pkey = d2i_AutoPrivateKey(NULL, &at, (long)key.len);
    picoquic_quic_t* quic = picoquic_create(64, NULL, NULL, NULL, ALPN, serve, NULL, NULL, NULL, NULL,
        picoquic_current_time(), NULL, NULL, NULL, 0);

    if (quic == NULL || pkey == NULL || ptls_openssl_init_sign_certificate(&signer, pkey) != 0) {
        fail("cannot start a server", 0);
    }
    ((ptls_context_t*)quic->tls_master_ctx)->sign_certificate = &signer.super;
    for (char* path = strtok(certificates, ","); path != NULL && count < 8; path = strtok(NULL, ",")) {
        chain[count++] = read_file(path);
    }
    certs = malloc(count * sizeof(ptls_iovec_t));
    memcpy(certs, chain, count * sizeof(ptls_iovec_t));
    picoquic_set_tls_certificate_chain(quic, certs, count);
    /* A context that got no files for them takes itself for a client's. */
    picoquic_enforce_client_only(quic, 0);
    picoquic_set_accept_0rtt(quic, early);
    picoquic_set_cookie_mode(quic, retry);
    set_paths(quic, paths);

    address_of(address, &local);
    if (picoquic_create_thread(&thread, until_input_ends, NULL) != 0) {
        fail("no thread", 0);
    }
    param.local_af = AF_INET;
    param.local_port = ntohs(((struct sockaddr_in*)&local)->sin_port);
    picoquic_packet_loop_v2(quic, &param, listening, NULL);
    fail("the socket failed", 0);
}

/* The client */

typedef struct {
    picoquic_quic_t* quic;
    picoquic_cnx_t* cnx;
    struct sockaddr_storage server;
    struct sockaddr_storage locals[MAX_LOCALS];
    const char* name;
    int nb_locals, opened;
    int streams, times, resume, early, hoped;
    int time, ready, finished, closed;
    uint64_t size, started;
    uint64_t* got;
    uint16_t port;
} client_t;

static int receive(picoquic_cnx_t* cnx, uint64_t stream_id, uint8_t* bytes, size_t length,
    picoquic_call_back_event_t event, void* context, void* stream_context);

static void connect_once(client_t* client)
{
    char request[64];
    int size = snprintf(request, sizeof(request), "GET /%llu\r\n", (unsigned long long)client->size);

    if (!client->resume) {
        /* Nothing is remembered about the connections before. */
        picoquic_free_tickets(&client->quic->p_first_ticket);
        picoquic_free_tokens(&client->quic->p_first_token);
    }
    client->cnx = picoquic_create_cnx(client->quic, picoquic_null_connection_id, picoquic_null_connection_id,
        (struct sockaddr*)&client->server, picoquic_current_time(), 0, client->name, ALPN, 1);
    if (client->cnx == NULL) {
        fail("no connection", 0);
    }
    picoquic_set_callback(client->cnx, receive, client);
    client->opened = 0;
    client->ready = 0;
    client->finished = 0;
    client->closed = 0;
    memset(client->got, 0, (size_t)client->streams * sizeof(uint64_t));
    if (picoquic_start_client_cnx(client->cnx) != 0) {
        fail("cannot start", 0);
    }
    /* Only after the start, which takes from the ticket how many streams the server allows. A request on a
     * stream that is not allowed yet waits for 1-RTT. */
    for (int i = 0; i < client->streams; i++) {
        if (picoquic_add_to_stream(client->cnx, 4 * (uint64_t)i, (uint8_t*)request, (size_t)size, 1) != 0) {
            fail("cannot send a request", 0);
        }
    }
}

/* Opens a path from each further address, as far as the server allows. */
static void open_paths(client_t* client, picoquic_cnx_t* cnx)
{
    while (cnx->is_multipath_enabled && client->opened < client->nb_locals) {
        struct sockaddr_storage local = client->locals[client->opened];
        int ret;
        ((struct sockaddr_in*)&local)->sin_port = htons(client->port);
        ret = picoquic_probe_new_path(cnx, (struct sockaddr*)&client->server, (struct sockaddr*)&local,
            picoquic_current_time());
        if (ret == 0) {
            client->opened++;
        }
        else if (ret == PICOQUIC_ERROR_PATH_ID_BLOCKED || ret == PICOQUIC_ERROR_PATH_CID_BLOCKED ||
            ret == PICOQUIC_ERROR_PATH_NOT_READY) {
            /* picoquic checks the same in both calls, so it cannot say here that it is allowed: a callback comes. */
            int allowed;
            if (picoquic_subscribe_new_path_allowed(cnx, &allowed) != 0) {
                fail("cannot wait for a path", 0);
            }
            break;
        }
        else {
            fail("cannot open a path", (uint64_t)ret);
        }
    }
}

static int receive(picoquic_cnx_t* cnx, uint64_t stream_id, uint8_t* bytes, size_t length,
    picoquic_call_back_event_t event, void* context, void* stream_context)
{
    client_t* client = (client_t*)context;
    (void)stream_context;
    if (cnx != client->cnx) {
        return 0;
    }
    switch (event) {
    case picoquic_callback_stream_data:
    case picoquic_callback_stream_fin: {
        uint64_t i = stream_id / 4;
        if (stream_id % 4 != 0 || i >= (uint64_t)client->streams) {
            fail("unknown stream", stream_id);
        }
        for (size_t at = 0; at < length;) {
            size_t now = length - at < BLOCK ? length - at : BLOCK;
            if (memcmp(bytes + at, pattern + client->got[i] % PERIOD, now) != 0) {
                fail("wrong data", client->got[i]);
            }
            client->got[i] += now;
            at += now;
        }
        if (event == picoquic_callback_stream_fin) {
            if (client->got[i] != client->size) {
                fail("an answer of the wrong size", client->got[i]);
            }
            client->finished++;
        }
        break;
    }
    case picoquic_callback_ready:
        if (client->resume && client->time > 0 && !picoquic_tls_is_psk_handshake(cnx)) {
            fail("the server did not resume", 0);
        }
        if (client->early && client->time > 0) {
            if (cnx->nb_zero_rtt_sent == 0) {
                fail("the ticket allows no early data", 0);
            }
            if ((int)cnx->zero_rtt_data_accepted != client->hoped) {
                fail("early data", cnx->zero_rtt_data_accepted);
            }
        }
        open_paths(client, cnx);
        client->ready = 1;
        break;
    case picoquic_callback_next_path_allowed:
        open_paths(client, cnx);
        break;
    case picoquic_callback_stream_reset:
    case picoquic_callback_stop_sending:
        fail("the server reset a stream", stream_id);
        break;
    case picoquic_callback_close:
    case picoquic_callback_application_close:
    case picoquic_callback_stateless_reset:
        if (!client->closed) {
            fail("the connection closed",
                picoquic_get_local_error(cnx) != 0 ? picoquic_get_local_error(cnx) : picoquic_get_remote_error(cnx));
        }
        break;
    default:
        break;
    }
    return 0;
}

/* After what has arrived is handled and after what is due is sent. */
static int drive(picoquic_quic_t* quic, picoquic_packet_loop_cb_enum event, void* context, void* argument)
{
    client_t* client = (client_t*)context;
    (void)quic;
    if (event == picoquic_packet_loop_port_update) {
        client->port = own_port(argument);
        return 0;
    }
    if (event != picoquic_packet_loop_after_receive && event != picoquic_packet_loop_after_send) {
        return 0;
    }
    if (client->closed) {
        /* The last connection: what says that it is closed goes out before this program ends. */
        return picoquic_get_cnx_state(client->cnx) >= picoquic_state_closing_received ?
            PICOQUIC_NO_ERROR_TERMINATE_PACKET_LOOP : 0;
    }
    /* Only after `picoquic_callback_ready`, which checks resumption and 0-RTT. The next connection resumes with
     * the ticket of this one, which may arrive after the data. picoquic then notes it in `issued_ticket_id`,
     * forgets the older ones and takes it for the next connection. */
    if (client->ready && client->finished == client->streams &&
        (!client->resume || client->time + 1 == client->times || client->cnx->issued_ticket_id != 0)) {
        if (client->time + 1 == client->times) {
            printf("ok %llu %llu\n", (unsigned long long)(client->size * client->streams * client->times),
                (unsigned long long)((picoquic_current_time() - client->started) / 1000));
            fflush(stdout);
            client->closed = 1;
            picoquic_close(client->cnx, 0);
        }
        else {
            picoquic_close(client->cnx, 0);
            client->time++;
            connect_once(client);
        }
    }
    return 0;
}

static void client(client_t* client, const char* root_file)
{
    picoquic_packet_loop_param_t param = { 0 };
    ptls_iovec_t root = read_file(root_file);

    /* Tickets are only kept by a context that has a file for them. Nothing is read from it or written to it. */
    client->quic = picoquic_create(8, NULL, NULL, NULL, ALPN, NULL, NULL, NULL, NULL, NULL,
        picoquic_current_time(), NULL, client->resume ? "no-such-ticket-file" : NULL, NULL, 0);
    client->got = calloc((size_t)client->streams, sizeof(uint64_t));
    if (client->quic == NULL || client->got == NULL ||
        picoquic_set_tls_root_certificates(client->quic, &root, 1) != 0) {
        fail("cannot start a client", 0);
    }
    set_paths(client->quic, 1 + client->nb_locals);
    client->started = picoquic_current_time();
    connect_once(client);
    param.local_af = AF_INET;
    if (picoquic_packet_loop_v2(client->quic, &param, drive, client) != 0 || !client->closed) {
        fail("the socket failed", 0);
    }
}

static int usage(void)
{
    fprintf(stderr, "wrong arguments, see docs/endpoint.md\n");
    return 1;
}

int main(int argc, char** argv)
{
    static client_t wanted;
    int paths = 1, retry = 0, early = 0;

#ifdef _WINDOWS
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fail("no network", 0);
    }
#endif
    for (size_t i = 0; i < sizeof(pattern); i++) {
        pattern[i] = (uint8_t)(i % PERIOD);
    }
    picoquic_register_all_congestion_control_algorithms();
    if (argc >= 5 && strcmp(argv[1], "server") == 0) {
        for (int i = 5; i < argc; i++) {
            if (strcmp(argv[i], "--paths") == 0 && i + 1 < argc) {
                paths = atoi(argv[++i]);
            }
            else if (strcmp(argv[i], "--retry") == 0) {
                retry = 1;
            }
            else if (strcmp(argv[i], "--early") == 0) {
                /* Also what run.py gives it for "0-RTT refused": picoquic takes early data and then sees that the
                 * ticket is not as old as the client says. */
                early = 1;
            }
            else {
                return usage();
            }
        }
        server(argv[2], argv[3], argv[4], paths, retry, early);
        return 0;
    }
    if (argc >= 7 && strcmp(argv[1], "client") == 0) {
        address_of(argv[2], &wanted.server);
        wanted.name = argv[3];
        wanted.streams = atoi(argv[5]);
        wanted.size = strtoull(argv[6], NULL, 10);
        wanted.times = 1;
        for (int i = 7; i < argc; i++) {
            if (strcmp(argv[i], "--local") == 0 && i + 1 < argc && wanted.nb_locals < MAX_LOCALS) {
                address_of(argv[++i], &wanted.locals[wanted.nb_locals++]);
            }
            else if (strcmp(argv[i], "--times") == 0 && i + 1 < argc) {
                wanted.times = atoi(argv[++i]);
            }
            else if (strcmp(argv[i], "--resume") == 0) {
                wanted.resume = 1;
            }
            else if (strcmp(argv[i], "--early") == 0) {
                wanted.resume = wanted.early = wanted.hoped = 1;
            }
            else if (strcmp(argv[i], "--early-refused") == 0) {
                wanted.resume = wanted.early = 1;
            }
            else {
                return usage();
            }
        }
        if (wanted.streams < 1 || wanted.times < 1) {
            return usage();
        }
        client(&wanted, argv[4]);
        return 0;
    }
    return usage();
}
