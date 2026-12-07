#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "putty.h"
#include "ssh.h"
#include "ssh/channel.h"
#include "pageant.h"
#include "test.h"

/* Stubs required when linking sshclient without GUI/backend */
void modalfatalbox(const char *p, ...)
{
    va_list ap;
    fprintf(stderr, "FATAL ERROR: ");
    va_start(ap, p);
    vfprintf(stderr, p, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

const char *const appname = "test_session_bind";

char *platform_default_s(const char *name) { return NULL; }
bool platform_default_b(const char *name, bool def) { return def; }
int platform_default_i(const char *name, int def) { return def; }
FontSpec *platform_default_fontspec(const char *name)
{ return fontspec_new_default(); }
Filename *platform_default_filename(const char *name)
{ return filename_from_str(""); }
char *platform_get_x_display(void) { return NULL; }
void old_keyfile_warning(void) {}

void ssh_check_frozen(Ssh *ssh) {}
void ssh_conn_processed_data(Ssh *ssh) {}
void ssh_sendbuffer_changed(Ssh *ssh) {}
void ssh_remote_error(Ssh *ssh, const char *fmt, ...) {}
void ssh_proto_error(Ssh *ssh, const char *fmt, ...) {}
void ssh_remote_eof(Ssh *ssh, const char *fmt, ...) {}
void ssh_sw_abort(Ssh *ssh, const char *fmt, ...) {}
void ssh_user_close(Ssh *ssh, const char *fmt, ...) {}

char *get_remote_username(Conf *conf) { return NULL; }
const bool share_can_be_upstream = false;
const bool share_can_be_downstream = false;

/* ----------------------------------------------------------------------
 * Mock Socket
 */
typedef struct MockSocket {
    Socket sock;
    Plug *plug;
    const char *error_str;
    bool closed;
    bool eof_written;
    bool frozen;
    strbuf *written;
} MockSocket;

static Plug *mock_plug(Socket *s, Plug *p)
{
    MockSocket *ms = container_of(s, MockSocket, sock);
    Plug *old = ms->plug;
    if (p)
        ms->plug = p;
    return old;
}

static void mock_close(Socket *s)
{
    MockSocket *ms = container_of(s, MockSocket, sock);
    ms->closed = true;
}

static size_t mock_write(Socket *s, const void *data, size_t len)
{
    MockSocket *ms = container_of(s, MockSocket, sock);
    if (data && len)
        put_data(ms->written, data, len);
    return 0;
}

static size_t mock_write_oob(Socket *s, const void *data, size_t len)
{ return 0; }

static void mock_write_eof(Socket *s)
{
    MockSocket *ms = container_of(s, MockSocket, sock);
    ms->eof_written = true;
}

static void mock_set_frozen(Socket *s, bool is_frozen)
{
    MockSocket *ms = container_of(s, MockSocket, sock);
    ms->frozen = is_frozen;
}

static const char *mock_socket_error(Socket *s)
{
    MockSocket *ms = container_of(s, MockSocket, sock);
    return ms->error_str;
}

static SocketEndpointInfo *mock_endpoint_info(Socket *s, bool peer)
{ return NULL; }

static const SocketVtable mock_sockvt = {
    .plug = mock_plug,
    .close = mock_close,
    .write = mock_write,
    .write_oob = mock_write_oob,
    .write_eof = mock_write_eof,
    .set_frozen = mock_set_frozen,
    .socket_error = mock_socket_error,
    .endpoint_info = mock_endpoint_info,
};

static MockSocket mock_sock;

static void mock_sock_reset(const char *err)
{
    if (mock_sock.written)
        strbuf_free(mock_sock.written);
    memset(&mock_sock, 0, sizeof(mock_sock));
    mock_sock.sock.vt = &mock_sockvt;
    mock_sock.error_str = err;
    mock_sock.written = strbuf_new();
}

/* ----------------------------------------------------------------------
 * Mock SshChannel
 */
typedef struct MockSshChannel {
    SshChannel sc;
    Channel *chan;
    strbuf *received;
    bool eof_sent;
    bool close_initiated;
    bool free_on_close;
    char *close_reason;
    int unthrottle_calls;
} MockSshChannel;

static size_t mock_sc_write(SshChannel *c, bool is_stderr,
                            const void *data, size_t len)
{
    MockSshChannel *msc = container_of(c, MockSshChannel, sc);
    assert(!is_stderr);
    put_data(msc->received, data, len);
    return 0;
}

static void mock_sc_write_eof(SshChannel *c)
{
    MockSshChannel *msc = container_of(c, MockSshChannel, sc);
    msc->eof_sent = true;
}

static void mock_sc_initiate_close(SshChannel *c, const char *err)
{
    MockSshChannel *msc = container_of(c, MockSshChannel, sc);
    msc->close_initiated = true;
    sfree(msc->close_reason);
    msc->close_reason = err ? dupstr(err) : NULL;
    if (msc->free_on_close && msc->chan) {
        Channel *ch = msc->chan;
        msc->chan = NULL;
        chan_free(ch);
    }
}

static void mock_sc_unthrottle(SshChannel *c, size_t bufsize)
{
    MockSshChannel *msc = container_of(c, MockSshChannel, sc);
    msc->unthrottle_calls++;
}

static Conf *mock_sc_get_conf(SshChannel *c) { return NULL; }
static void mock_sc_window_override_removed(SshChannel *c) {}

static const SshChannelVtable mock_sc_vt = {
    .write = mock_sc_write,
    .write_eof = mock_sc_write_eof,
    .initiate_close = mock_sc_initiate_close,
    .unthrottle = mock_sc_unthrottle,
    .get_conf = mock_sc_get_conf,
    .window_override_removed = mock_sc_window_override_removed,
};

static MockSshChannel *mock_sc_new(bool free_on_close)
{
    MockSshChannel *msc = snew(MockSshChannel);
    memset(msc, 0, sizeof(*msc));
    msc->sc.vt = &mock_sc_vt;
    msc->received = strbuf_new();
    msc->free_on_close = free_on_close;
    return msc;
}

static void mock_sc_free(MockSshChannel *msc)
{
    if (msc->chan)
        chan_free(msc->chan);
    strbuf_free(msc->received);
    sfree(msc->close_reason);
    sfree(msc);
}

/* ----------------------------------------------------------------------
 * Mock agent_* API
 */
typedef struct MockQueryRecord {
    strbuf *queries[8];
    size_t nqueries;
    uint32_t reply_msglen[8];
    unsigned char reply_codes[8];
    bool reply_trailing[8];
    size_t reply_idx;
} MockQueryRecord;

static MockQueryRecord mock_queries;

static void mock_queries_reset(void)
{
    for (size_t i = 0; i < mock_queries.nqueries; i++)
        strbuf_free(mock_queries.queries[i]);
    memset(&mock_queries, 0, sizeof(mock_queries));
}

bool agent_exists(void) { return true; }

Socket *agent_connect(Plug *plug)
{
    mock_sock.plug = plug;
    return &mock_sock.sock;
}

void agent_cancel_query(agent_pending_query *pq) {}

agent_pending_query *agent_query(
    strbuf *query, void **out, int *outlen,
    void (*callback)(void *, void *, int), void *callback_ctx)
{
    strbuf_finalise_agent_query(query);
    assert(mock_queries.nqueries < lenof(mock_queries.queries));
    mock_queries.queries[mock_queries.nqueries++] =
        strbuf_dup(ptrlen_from_strbuf(query));

    uint32_t msglen = 1;
    unsigned char code = SSH_AGENT_FAILURE;
    bool trailing = false;
    if (mock_queries.reply_idx < lenof(mock_queries.reply_codes)) {
        size_t idx = mock_queries.reply_idx++;
        if (mock_queries.reply_msglen[idx] != 0)
            msglen = mock_queries.reply_msglen[idx];
        code = mock_queries.reply_codes[idx];
        trailing = mock_queries.reply_trailing[idx];
    }

    int len = trailing ? 6 : 5;
    unsigned char *buf = snewn((size_t)len, unsigned char);
    PUT_32BIT_MSB_FIRST(buf, msglen);
    buf[4] = code;
    if (trailing)
        buf[5] = 0xff;
    *out = buf;
    *outlen = len;
    return NULL;
}

/* ----------------------------------------------------------------------
 * Helpers & Tests
 */
#define TEST_HOSTKEY "ssh-ed25519-hostkey-blob"
#define TEST_SESSID  "0123456789abcdef0123456789abcdef"
#define TEST_SIG     "server-kex-signature-blob"

static void assert_is_session_bind_frame(
    ptrlen frame, ptrlen exp_hostkey, ptrlen exp_sessid, ptrlen exp_sig,
    bool exp_forwarding)
{
    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, frame);

    uint32_t msglen = get_uint32(src);
    assert(!get_err(src));
    assert(msglen == frame.len - 4);
    assert(get_byte(src) == SSH2_AGENTC_EXTENSION);
    assert(ptrlen_eq_string(get_string(src), "session-bind@openssh.com"));
    assert(ptrlen_eq_ptrlen(get_string(src), exp_hostkey));
    assert(ptrlen_eq_ptrlen(get_string(src), exp_sessid));
    assert(ptrlen_eq_ptrlen(get_string(src), exp_sig));
    assert(get_bool(src) == exp_forwarding);
    assert(!get_err(src));
    assert(get_avail(src) == 0);
}

static void test_build_session_bind(void)
{
    ptrlen hk = PTRLEN_LITERAL(TEST_HOSTKEY);
    ptrlen sid = PTRLEN_LITERAL(TEST_SESSID);
    ptrlen sig = PTRLEN_LITERAL(TEST_SIG);

    strbuf *auth_msg = ssh2_agent_build_session_bind(hk, sid, sig, false);
    assert_is_session_bind_frame(
        ptrlen_from_strbuf(auth_msg), hk, sid, sig, false);
    strbuf_free(auth_msg);

    strbuf *fwd_msg = ssh2_agent_build_session_bind(hk, sid, sig, true);
    assert_is_session_bind_frame(
        ptrlen_from_strbuf(fwd_msg), hk, sid, sig, true);
    strbuf_free(fwd_msg);
}

static void test_stream_bind_success(void)
{
    mock_sock_reset(NULL);
    MockSshChannel *msc = mock_sc_new(true);

    ptrlen hk = PTRLEN_LITERAL(TEST_HOSTKEY);
    ptrlen sid = PTRLEN_LITERAL(TEST_SESSID);
    ptrlen sig = PTRLEN_LITERAL(TEST_SIG);

    msc->chan = agentf_new_bound(&msc->sc, NULL, hk, sid, sig);
    assert(!mock_sock.closed);
    size_t bind_len = mock_sock.written->len;
    assert_is_session_bind_frame(
        ptrlen_from_strbuf(mock_sock.written), hk, sid, sig, true);

    /* Remote sends a request while bind reply is still pending */
    const unsigned char req[] = { 0, 0, 0, 1, SSH2_AGENTC_REQUEST_IDENTITIES };
    size_t backpressure = chan_send(msc->chan, false, req, sizeof(req));
    assert(backpressure == sizeof(req));
    assert(mock_sock.written->len == bind_len);

    /* Agent replies with SSH_AGENT_SUCCESS */
    const unsigned char ack[] = { 0, 0, 0, 1, SSH_AGENT_SUCCESS };
    plug_receive(mock_sock.plug, 0, (const char *)ack, sizeof(ack));

    /* Bind ACK must NOT leak to remote; buffered request must flush */
    assert(msc->received->len == 0);
    assert(!msc->close_initiated);
    assert(msc->unthrottle_calls == 1);
    assert(mock_sock.written->len == bind_len + sizeof(req));
    assert(memcmp(mock_sock.written->u + bind_len, req, sizeof(req)) == 0);

    /* Subsequent traffic flows transparently */
    const unsigned char ans[] = {
        0, 0, 0, 5, SSH2_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0
    };
    plug_receive(mock_sock.plug, 0, (const char *)ans, sizeof(ans));
    assert(msc->received->len == sizeof(ans));
    assert(memcmp(msc->received->u, ans, sizeof(ans)) == 0);

    mock_sc_free(msc);
}

static void test_stream_bind_legacy_failure(void)
{
    mock_sock_reset(NULL);
    MockSshChannel *msc = mock_sc_new(true);

    msc->chan = agentf_new_bound(
        &msc->sc, NULL, PTRLEN_LITERAL(TEST_HOSTKEY),
        PTRLEN_LITERAL(TEST_SESSID), PTRLEN_LITERAL(TEST_SIG));
    size_t bind_len = mock_sock.written->len;

    const unsigned char req[] = { 0, 0, 0, 1, SSH2_AGENTC_REQUEST_IDENTITIES };
    chan_send(msc->chan, false, req, sizeof(req));

    /* Legacy Pageant returns SSH_AGENT_FAILURE for unknown extension */
    const unsigned char nak[] = { 0, 0, 0, 1, SSH_AGENT_FAILURE };
    plug_receive(mock_sock.plug, 0, (const char *)nak, sizeof(nak));

    assert(!msc->close_initiated);
    assert(msc->received->len == 0);
    assert(mock_sock.written->len == bind_len + sizeof(req));

    mock_sc_free(msc);
}

static void test_stream_bind_ext_failure(void)
{
    mock_sock_reset(NULL);
    MockSshChannel *msc = mock_sc_new(true);

    msc->chan = agentf_new_bound(
        &msc->sc, NULL, PTRLEN_LITERAL(TEST_HOSTKEY),
        PTRLEN_LITERAL(TEST_SESSID), PTRLEN_LITERAL(TEST_SIG));
    size_t bind_len = mock_sock.written->len;

    const unsigned char req[] = { 0, 0, 0, 1, SSH2_AGENTC_REQUEST_IDENTITIES };
    chan_send(msc->chan, false, req, sizeof(req));

    /* Agent rejects session-bind with SSH_AGENT_EXTENSION_FAILURE */
    const unsigned char ext_fail[] = {
        0, 0, 0, 1, SSH_AGENT_EXTENSION_FAILURE
    };
    plug_receive(mock_sock.plug, 0, (const char *)ext_fail, sizeof(ext_fail));

    assert(msc->close_initiated);
    assert(mock_sock.closed);
    assert(mock_sock.written->len == bind_len);
    assert(msc->received->len == 0);

    mock_sc_free(msc);
}

static void test_stream_bind_edge_cases(void)
{
    /* 1. Fragmented 1-byte receipt + coalesced trailing reply + deferred EOF */
    mock_sock_reset(NULL);
    MockSshChannel *msc = mock_sc_new(true);
    msc->chan = agentf_new_bound(
        &msc->sc, NULL, PTRLEN_LITERAL(TEST_HOSTKEY),
        PTRLEN_LITERAL(TEST_SESSID), PTRLEN_LITERAL(TEST_SIG));

    const unsigned char req[] = { 0, 0, 0, 1, SSH2_AGENTC_REQUEST_IDENTITIES };
    chan_send(msc->chan, false, req, sizeof(req));
    chan_send_eof(msc->chan);
    assert(!mock_sock.eof_written);

    const unsigned char combined[] = {
        0, 0, 0, 1, SSH_AGENT_SUCCESS,
        0, 0, 0, 5, SSH2_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0
    };
    /* Feed first 4 bytes one by one */
    for (int i = 0; i < 4; i++) {
        plug_receive(mock_sock.plug, 0, (const char *)&combined[i], 1);
        assert(!mock_sock.eof_written);
    }
    /* Feed the ACK byte + coalesced next response */
    plug_receive(mock_sock.plug, 0,
                 (const char *)&combined[4], sizeof(combined) - 4);
    assert(!msc->close_initiated);
    assert(mock_sock.eof_written);
    assert(msc->received->len == sizeof(combined) - 5);
    assert(memcmp(msc->received->u, combined + 5, sizeof(combined) - 5) == 0);
    mock_sc_free(msc);

    /* 2. Malformed length (0) -> fail closed */
    mock_sock_reset(NULL);
    msc = mock_sc_new(true);
    msc->chan = agentf_new_bound(
        &msc->sc, NULL, PTRLEN_LITERAL(TEST_HOSTKEY),
        PTRLEN_LITERAL(TEST_SESSID), PTRLEN_LITERAL(TEST_SIG));
    const unsigned char zero_len[] = { 0, 0, 0, 0 };
    plug_receive(mock_sock.plug, 0, (const char *)zero_len, sizeof(zero_len));
    assert(msc->close_initiated);
    assert(mock_sock.closed);
    mock_sc_free(msc);

    /* 3. Overlong frame length -> fail closed */
    mock_sock_reset(NULL);
    msc = mock_sc_new(true);
    msc->chan = agentf_new_bound(
        &msc->sc, NULL, PTRLEN_LITERAL(TEST_HOSTKEY),
        PTRLEN_LITERAL(TEST_SESSID), PTRLEN_LITERAL(TEST_SIG));
    unsigned char huge_len[4];
    PUT_32BIT_MSB_FIRST(huge_len, AGENT_MAX_MSGLEN);
    plug_receive(mock_sock.plug, 0, (const char *)huge_len, sizeof(huge_len));
    assert(msc->close_initiated);
    assert(mock_sock.closed);
    mock_sc_free(msc);

    /* 4. Oversized chunk with invalid frame length -> fail closed before body copy */
    mock_sock_reset(NULL);
    msc = mock_sc_new(true);
    msc->chan = agentf_new_bound(
        &msc->sc, NULL, PTRLEN_LITERAL(TEST_HOSTKEY),
        PTRLEN_LITERAL(TEST_SESSID), PTRLEN_LITERAL(TEST_SIG));
    unsigned char bad_chunk[16];
    memset(bad_chunk, 0, sizeof(bad_chunk));
    PUT_32BIT_MSB_FIRST(bad_chunk, AGENT_MAX_MSGLEN);
    bad_chunk[4] = SSH_AGENT_SUCCESS;
    plug_receive(mock_sock.plug, 0,
                 (const char *)bad_chunk, sizeof(bad_chunk));
    assert(msc->close_initiated);
    assert(mock_sock.closed);
    mock_sc_free(msc);

    /* 5. Socket closes while bind reply is pending -> fail closed */
    mock_sock_reset(NULL);
    msc = mock_sc_new(true);
    msc->chan = agentf_new_bound(
        &msc->sc, NULL, PTRLEN_LITERAL(TEST_HOSTKEY),
        PTRLEN_LITERAL(TEST_SESSID), PTRLEN_LITERAL(TEST_SIG));
    plug_closing_normal(mock_sock.plug);
    assert(msc->close_initiated);
    assert(mock_sock.closed);
    mock_sc_free(msc);
}

static void test_fallback_query_mode(void)
{
    /* 1. Fallback succeeds: lazy bind before remote request */
    mock_sock_reset("no named pipe");
    mock_queries_reset();
    mock_queries.reply_codes[0] = SSH_AGENT_SUCCESS;
    mock_queries.reply_codes[1] = SSH2_AGENT_IDENTITIES_ANSWER;

    MockSshChannel *msc = mock_sc_new(true);
    ptrlen hk = PTRLEN_LITERAL(TEST_HOSTKEY);
    ptrlen sid = PTRLEN_LITERAL(TEST_SESSID);
    ptrlen sig = PTRLEN_LITERAL(TEST_SIG);

    msc->chan = agentf_new_bound(&msc->sc, NULL, hk, sid, sig);
    assert(mock_sock.closed);
    assert(mock_queries.nqueries == 0);
    assert(!msc->close_initiated);

    const unsigned char req[] = { 0, 0, 0, 1, SSH2_AGENTC_REQUEST_IDENTITIES };
    chan_send(msc->chan, false, req, sizeof(req));
    assert(!msc->close_initiated);
    assert(mock_queries.nqueries == 2);
    assert_is_session_bind_frame(
        ptrlen_from_strbuf(mock_queries.queries[0]), hk, sid, sig, true);
    assert(mock_queries.queries[1]->len == sizeof(req));
    assert(memcmp(mock_queries.queries[1]->u, req, sizeof(req)) == 0);
    assert(msc->received->len == 5);
    assert(msc->received->u[4] == SSH2_AGENT_IDENTITIES_ANSWER);
    mock_sc_free(msc);

    /* 2. Fallback rejected synchronously -> fail closed without UAF */
    mock_sock_reset("no named pipe");
    mock_queries_reset();
    mock_queries.reply_codes[0] = SSH_AGENT_EXTENSION_FAILURE;

    msc = mock_sc_new(true);
    msc->chan = agentf_new_bound(&msc->sc, NULL, hk, sid, sig);
    size_t bp = chan_send(msc->chan, false, req, sizeof(req));
    assert(bp == 0);
    assert(msc->close_initiated);
    assert(mock_queries.nqueries == 1);
    assert(msc->received->len == 0);
    mock_sc_free(msc);

    /* 3. Fallback returns truncated frame (declared msglen=100, replylen=5) -> fail closed */
    mock_sock_reset("no named pipe");
    mock_queries_reset();
    mock_queries.reply_msglen[0] = 100;
    mock_queries.reply_codes[0] = SSH_AGENT_SUCCESS;

    msc = mock_sc_new(true);
    msc->chan = agentf_new_bound(&msc->sc, NULL, hk, sid, sig);
    bp = chan_send(msc->chan, false, req, sizeof(req));
    assert(bp == 0);
    assert(msc->close_initiated);
    assert(mock_queries.nqueries == 1);
    assert(msc->received->len == 0);
    mock_sc_free(msc);

    /* 4. Fallback returns trailing bytes (declared msglen=1, replylen=6) -> fail closed */
    mock_sock_reset("no named pipe");
    mock_queries_reset();
    mock_queries.reply_msglen[0] = 1;
    mock_queries.reply_codes[0] = SSH_AGENT_SUCCESS;
    mock_queries.reply_trailing[0] = true;

    msc = mock_sc_new(true);
    msc->chan = agentf_new_bound(&msc->sc, NULL, hk, sid, sig);
    bp = chan_send(msc->chan, false, req, sizeof(req));
    assert(bp == 0);
    assert(msc->close_initiated);
    assert(mock_queries.nqueries == 1);
    assert(msc->received->len == 0);
    mock_sc_free(msc);

    mock_queries_reset();
}

int main(void)
{
    testrandom_init();

    test_build_session_bind();
    test_stream_bind_success();
    test_stream_bind_legacy_failure();
    test_stream_bind_ext_failure();
    test_stream_bind_edge_cases();
    test_fallback_query_mode();

    if (mock_sock.written)
        strbuf_free(mock_sock.written);

    printf("All session-bind tests passed\n");
    return 0;
}
