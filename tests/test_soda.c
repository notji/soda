#define main soda_main
#include "../src/soda.c"
#undef main
#include <assert.h>

#define TYPE_A     1
#define TYPE_MX    15
#define TYPE_AAAA  28
#define TYPE_HTTPS 65
#define CLASS_IN   1
#define CLASS_CH   3

struct packet {
    uint8_t data[BUF_SIZE];
    int     len;
};

static const uint8_t EDNS_OPT[] = { 0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0 };

static struct packet make_query(const char *name, uint16_t qtype, uint16_t qclass) {
    struct packet p = { .data = { 0x12, 0x34, 0x01, 0x00, 0, 1 }, .len = 12 };
    while (*name) {
        size_t label_len = strcspn(name, ".");
        p.data[p.len++] = (uint8_t)label_len;
        memcpy(p.data + p.len, name, label_len);
        p.len += (int)label_len;
        name += label_len;
        if (*name == '.') name++;
    }
    p.data[p.len++] = 0;
    put_u16(p.data + p.len, qtype);
    put_u16(p.data + p.len + 2, qclass);
    p.len += 4;
    return p;
}

static struct packet with_edns(struct packet p) {
    put_u16(p.data + 10, 1);
    memcpy(p.data + p.len, EDNS_OPT, sizeof(EDNS_OPT));
    p.len += sizeof(EDNS_OPT);
    return p;
}

static int parsed_end(struct packet p) {
    return dns_parse_question(p.data, p.len).wire_end;
}

static SOCKET open_loopback_socket(struct sockaddr_in *addr) {
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, 0);
    *addr = (struct sockaddr_in){ .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int addr_len = sizeof(*addr);
    assert(bind(sock, (struct sockaddr *)addr, addr_len) == 0);
    assert(getsockname(sock, (struct sockaddr *)addr, &addr_len) == 0);
    DWORD timeout_ms = 2000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout_ms, sizeof(timeout_ms));
    return sock;
}

static void test_parse_question(void) {
    struct packet query = make_query("foo.test", TYPE_HTTPS, CLASS_IN);
    struct dns_question q = dns_parse_question(query.data, query.len);
    assert(strcmp(q.name, "foo.test") == 0);
    assert(q.qtype == TYPE_HTTPS);
    assert(q.qclass == CLASS_IN);
    assert(q.wire_end == query.len);
    assert(parsed_end(with_edns(query)) == query.len);
}

static void test_parse_rejects_malformed_packets(void) {
    struct packet query = make_query("foo.test", TYPE_A, CLASS_IN);
    for (int len = 0; len < query.len; len++)
        assert(dns_parse_question(query.data, len).wire_end == 0);

    struct packet response = query;
    response.data[2] |= 0x80;
    assert(parsed_end(response) == 0);

    struct packet two_questions = query;
    put_u16(two_questions.data + 4, 2);
    assert(parsed_end(two_questions) == 0);

    struct packet compressed = query;
    compressed.data[12] = 0xC0;
    assert(parsed_end(compressed) == 0);

    char long_name[300];
    for (int i = 0; i < 299; i++) long_name[i] = i % 50 == 49 ? '.' : 'a';
    long_name[299] = '\0';
    assert(parsed_end(make_query(long_name, TYPE_A, CLASS_IN)) == 0);
}

static void test_match_tlds(void) {
    const char tlds[][MAX_TLD_LEN] = { "test", "dev" };
    assert(dns_match_tlds("foo.test", tlds, 2));
    assert(dns_match_tlds("a.b.dev", tlds, 2));
    assert(dns_match_tlds("FOO.TEST", tlds, 2));
    assert(!dns_match_tlds("foo.com", tlds, 2));
    assert(!dns_match_tlds("footest", tlds, 2));
    assert(!dns_match_tlds("test.com", tlds, 2));
    assert(!dns_match_tlds("", tlds, 2));
}

static void test_valid_tld(void) {
    char longest[MAX_TLD_LEN] = {0};
    char too_long[MAX_TLD_LEN + 1] = {0};
    memset(longest, 'a', MAX_TLD_LEN - 1);
    memset(too_long, 'a', MAX_TLD_LEN);
    assert(valid_tld("test"));
    assert(valid_tld("foo.test"));
    assert(valid_tld(longest));
    assert(!valid_tld(too_long));
    assert(!valid_tld(""));
    assert(!valid_tld(".test"));
}

static void test_response_must_fit_buffer(void) {
    struct packet query = make_query("foo.test", TYPE_A, CLASS_IN);
    struct dns_question q = dns_parse_question(query.data, query.len);
    uint8_t rdata[4] = { 127, 0, 0, 1 };
    uint8_t out[BUF_SIZE];
    int full_len = query.len + 12 + 4;
    assert(dns_build_response(query.data, query.len, &q, RCODE_NOERROR, rdata, 4, out, full_len) == full_len);
    assert(dns_build_response(query.data, query.len, &q, RCODE_NOERROR, rdata, 4, out, full_len - 1) == 0);
}

static void test_replies(void) {
    static const struct {
        const char *name;
        uint16_t    qtype, qclass, rcode, rdlen;
    } cases[] = {
        { "foo.test", TYPE_A,     CLASS_IN, RCODE_NOERROR,  4  },
        { "foo.test", TYPE_AAAA,  CLASS_IN, RCODE_NOERROR,  16 },
        { "foo.test", TYPE_HTTPS, CLASS_IN, RCODE_NOERROR,  0  },
        { "foo.test", TYPE_MX,    CLASS_IN, RCODE_NOERROR,  0  },
        { "foo.com",  TYPE_A,     CLASS_IN, RCODE_NXDOMAIN, 0  },
        { "foo.test", TYPE_A,     CLASS_CH, RCODE_NXDOMAIN, 0  },
    };
    const struct config cfg = {
        .tlds = { "test" }, .tld_count = 1,
        .rdata4 = { 127, 0, 0, 1 }, .rdata6 = { [15] = 1 },
    };
    struct sockaddr_in server_addr, client_addr;
    SOCKET server = open_loopback_socket(&server_addr);
    SOCKET client = open_loopback_socket(&client_addr);

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        for (int edns = 0; edns < 2; edns++) {
            struct packet plain = make_query(cases[i].name, cases[i].qtype, cases[i].qclass);
            struct packet query = edns ? with_edns(plain) : plain;
            proxy_handle_packet(server, query.data, query.len,
                                (struct sockaddr *)&client_addr, sizeof(client_addr), &cfg);

            uint8_t reply[BUF_SIZE];
            int len = recv(client, (char *)reply, sizeof(reply), 0);
            int has_answer = cases[i].rdlen > 0;
            assert(len == plain.len + (has_answer ? 12 + cases[i].rdlen : 0));
            assert(memcmp(reply, query.data, 2) == 0);
            assert(get_u16(reply + 2) == (0x8400 | cases[i].rcode));
            assert(get_u16(reply + 4) == 1);
            assert(get_u16(reply + 6) == has_answer);
            assert(get_u16(reply + 8) == 0);
            assert(get_u16(reply + 10) == 0);
            assert(memcmp(reply + 12, plain.data + 12, plain.len - 12) == 0);
            if (has_answer) {
                const uint8_t *answer = reply + plain.len;
                const uint8_t *rdata = cases[i].qtype == TYPE_A ? cfg.rdata4 : cfg.rdata6;
                assert(get_u16(answer) == 0xC00C);
                assert(get_u16(answer + 2) == cases[i].qtype);
                assert(get_u16(answer + 4) == CLASS_IN);
                assert(get_u16(answer + 10) == cases[i].rdlen);
                assert(memcmp(answer + 12, rdata, cases[i].rdlen) == 0);
            }
        }
    }
    closesocket(server);
    closesocket(client);
}

int main(void) {
    WSADATA wsa;
    assert(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    test_parse_question();
    test_parse_rejects_malformed_packets();
    test_match_tlds();
    test_valid_tld();
    test_response_must_fit_buffer();
    test_replies();
    WSACleanup();
    printf("All tests passed\n");
    return 0;
}
