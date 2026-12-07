/*
 * SSH agent forwarding.
 */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

#include "putty.h"
#include "ssh.h"
#include "pageant.h"
#include "channel.h"

#ifdef PUTTY_CAC
typedef enum {
    AF_BIND_NONE = 0,
    AF_BIND_UNSENT,
    AF_BIND_PENDING,
    AF_BIND_DONE,
    AF_BIND_FAILED
} AgentfBindState;
#endif

typedef struct agentf {
    SshChannel *c;
#ifdef PUTTY_CAC
    LogContext *logctx;
#endif
    bufchain inbuffer;
    agent_pending_query *pending;
    bool input_wanted;
    bool rcvd_eof;

#ifdef PUTTY_CAC
    bool stream_mode;
    Socket *s;
    Plug plug;
    AgentfBindState bind_state;
    strbuf *bind_reply;
    strbuf *bind_hostkey;
    strbuf *bind_session_id;
    strbuf *bind_sig;
#endif

    Channel chan;
} agentf;

#ifdef PUTTY_CAC
static void agentf_free_bind_params(agentf *af)
{
    if (af->bind_hostkey) {
        strbuf_free(af->bind_hostkey);
        af->bind_hostkey = NULL;
    }
    if (af->bind_session_id) {
        strbuf_free(af->bind_session_id);
        af->bind_session_id = NULL;
    }
    if (af->bind_sig) {
        strbuf_free(af->bind_sig);
        af->bind_sig = NULL;
    }
}

/*
 * Close the channel due to a session-bind failure. Callers must not
 * dereference 'af' after this returns because sshfwd_initiate_close()
 * may free the channel synchronously.
 */
static void agentf_fail_close(agentf *af, const char *reason)
{
    af->bind_state = AF_BIND_FAILED;
    if (af->s) {
        sk_close(af->s);
        af->s = NULL;
    }
    if (af->bind_reply) {
        strbuf_free(af->bind_reply);
        af->bind_reply = NULL;
    }
    agentf_free_bind_params(af);
    sshfwd_initiate_close(af->c, reason);
}
#endif

static void agentf_got_response(agentf *af, void *reply, int replylen)
{
    af->pending = NULL;

    if (!reply) {
        /* The real agent didn't send any kind of reply at all for
         * some reason, so fake an SSH_AGENT_FAILURE. */
        reply = "\0\0\0\1\5";
        replylen = 5;
    }

    sshfwd_write(af->c, reply, replylen);
}

static void agentf_callback(void *vctx, void *reply, int replylen);
#ifdef PUTTY_CAC
static void agentf_bind_callback(void *vctx, void *reply, int replylen);

static bool agentf_handle_bind_reply(agentf *af, void *reply, int replylen)
{
    af->pending = NULL;
    agentf_free_bind_params(af);

    if (!reply || replylen < 5) {
        logevent(af->logctx,
                 "Agent did not respond to session-bind@openssh.com on "
                 "forwarded channel; closing channel");
        agentf_fail_close(af, "Agent failed to respond to session-bind");
        return false;
    }

    BinarySource src[1];
    BinarySource_BARE_INIT(src, reply, replylen);
    uint32_t msglen = get_uint32(src);
    unsigned char reply_type = get_byte(src);
    if (get_err(src) || msglen < 1 || msglen > AGENT_MAX_MSGLEN - 4 ||
        (size_t)replylen != 4 + (size_t)msglen) {
        logevent(af->logctx,
                 "Agent returned malformed session-bind@openssh.com reply on "
                 "forwarded channel; closing channel");
        agentf_fail_close(af, "Agent session-bind protocol error");
        return false;
    }

    if (reply_type == SSH_AGENT_SUCCESS) {
        logevent(af->logctx,
                 "Bound forwarded SSH agent channel to host key");
        af->bind_state = AF_BIND_DONE;
        return true;
    }
    if (reply_type == SSH_AGENT_FAILURE) {
        logevent(af->logctx,
                 "Agent does not support session-bind@openssh.com on "
                 "forwarded channel; continuing");
        af->bind_state = AF_BIND_DONE;
        return true;
    }

    logeventf(af->logctx,
              "Agent rejected session-bind@openssh.com on forwarded channel "
              "(code %u); closing channel", (unsigned)reply_type);
    agentf_fail_close(af, "Agent rejected session-bind");
    return false;
}

static bool agentf_try_bind(agentf *af)
{
    void *reply;
    int replylen;

    if (af->pending || af->bind_state != AF_BIND_UNSENT)
        return true;

    assert(af->bind_hostkey && af->bind_session_id && af->bind_sig);
    strbuf *req = ssh2_agent_build_session_bind(
        ptrlen_from_strbuf(af->bind_hostkey),
        ptrlen_from_strbuf(af->bind_session_id),
        ptrlen_from_strbuf(af->bind_sig), true);
    af->bind_state = AF_BIND_PENDING;
    af->pending = agent_query(
        req, &reply, &replylen, agentf_bind_callback, af);
    strbuf_free(req);

    if (af->pending)
        return true;

    bool alive = agentf_handle_bind_reply(af, reply, replylen);
    sfree(reply);
    return alive;
}
#endif

static void agentf_try_forward(agentf *af)
{
    size_t datalen, length;
    strbuf *message;
    unsigned char msglen[4];
    void *reply;
    int replylen;

#ifdef PUTTY_CAC
    if (af->bind_state == AF_BIND_FAILED)
        return;
#endif

    /*
     * Don't try to parallelise agent requests. Wait for each one to
     * return before attempting the next.
     */
    if (af->pending)
        return;

    /*
     * If the outgoing side of the channel connection is currently
     * throttled, don't submit any new forwarded requests to the real
     * agent. This causes the input side of the agent forwarding not
     * to be emptied, exerting the required back-pressure on the
     * remote client, and encouraging it to read our responses before
     * sending too many more requests.
     */
    if (!af->input_wanted)
        return;

    while (1) {
        /*
         * Try to extract a complete message from the input buffer.
         */
        datalen = bufchain_size(&af->inbuffer);
        if (datalen < 4)
            break;         /* not even a length field available yet */

        bufchain_fetch(&af->inbuffer, msglen, 4);
        length = GET_32BIT_MSB_FIRST(msglen);

        if (length > AGENT_MAX_MSGLEN-4) {
            /*
             * If the remote has sent a message that's just _too_
             * long, we should reject it in advance of seeing the rest
             * of the incoming message, and also close the connection
             * for good measure (which avoids us having to faff about
             * with carefully ignoring just the right number of bytes
             * from the overlong message).
             */
            agentf_got_response(af, NULL, 0);
            sshfwd_write_eof(af->c);
            return;
        }

        if (length > datalen - 4)
            break;          /* a whole message is not yet available */

        bufchain_consume(&af->inbuffer, 4);

        message = strbuf_new_for_agent_query();
        bufchain_fetch_consume(
            &af->inbuffer, strbuf_append(message, length), length);
        af->pending = agent_query(
            message, &reply, &replylen, agentf_callback, af);
        strbuf_free(message);

        if (af->pending)
            return;   /* agent_query promised to reply in due course */

        /*
         * If the agent gave us an answer immediately, pass it
         * straight on and go round this loop again.
         */
        agentf_got_response(af, reply, replylen);
        sfree(reply);
    }

    /*
     * If we get here (i.e. we left the above while loop via 'break'
     * rather than 'return'), that means we've determined that the
     * input buffer for the agent forwarding connection doesn't
     * contain a complete request.
     *
     * So if there's potentially more data to come, we can return now,
     * and wait for the remote client to send it. But if the remote
     * has sent EOF, it would be a mistake to do that, because we'd be
     * waiting a long time. So this is the moment to check for EOF,
     * and respond appropriately.
     */
    if (af->rcvd_eof)
        sshfwd_write_eof(af->c);
}

static void agentf_callback(void *vctx, void *reply, int replylen)
{
    agentf *af = (agentf *)vctx;

    agentf_got_response(af, reply, replylen);
    sfree(reply);

    /*
     * Now try to extract and send further messages from the channel's
     * input-side buffer.
     */
    agentf_try_forward(af);
}

#ifdef PUTTY_CAC
static void agentf_bind_callback(void *vctx, void *reply, int replylen)
{
    agentf *af = (agentf *)vctx;

    bool alive = agentf_handle_bind_reply(af, reply, replylen);
    sfree(reply);
    if (alive)
        agentf_try_forward(af);
}

static void agentf_plug_closing(Plug *plug, PlugCloseType type,
                                const char *error_msg)
{
    agentf *af = container_of(plug, agentf, plug);

    if (af->bind_state == AF_BIND_FAILED)
        return;

    if (af->bind_state == AF_BIND_PENDING) {
        logeventf(af->logctx,
                  "Agent closed connection during session-bind%s%s",
                  error_msg ? ": " : "", error_msg ? error_msg : "");
        agentf_fail_close(
            af, error_msg ? error_msg :
            "Agent closed connection during session-bind");
        return;
    }

    if (type != PLUGCLOSE_NORMAL) {
        sshfwd_initiate_close(af->c, error_msg);
    } else {
        sshfwd_write_eof(af->c);
    }
}

static void agentf_plug_receive(Plug *plug, int urgent,
                                const char *data, size_t len)
{
    agentf *af = container_of(plug, agentf, plug);

    if (len == 0 || af->bind_state == AF_BIND_FAILED)
        return;

    if (af->bind_state == AF_BIND_DONE) {
        sshfwd_write(af->c, data, len);
        return;
    }

    assert(af->bind_state == AF_BIND_PENDING);
    if (af->bind_reply->len < 4) {
        size_t need = 4 - af->bind_reply->len;
        size_t take = len < need ? len : need;
        put_data(af->bind_reply, data, take);
        data += take;
        len -= take;
        if (af->bind_reply->len < 4)
            return;
    }

    uint32_t msglen = GET_32BIT_MSB_FIRST(af->bind_reply->u);
    if (msglen == 0 || msglen > AGENT_MAX_MSGLEN - 4) {
        logevent(af->logctx,
                 "Agent returned malformed session-bind@openssh.com frame "
                 "length; closing channel");
        agentf_fail_close(af, "Agent session-bind protocol error");
        return;
    }

    size_t frame_len = 4 + (size_t)msglen;
    if (af->bind_reply->len < frame_len) {
        size_t need = frame_len - af->bind_reply->len;
        size_t take = len < need ? len : need;
        put_data(af->bind_reply, data, take);
        data += take;
        len -= take;
        if (af->bind_reply->len < frame_len)
            return;
    }

    unsigned char reply_type = af->bind_reply->u[4];
    if (reply_type != SSH_AGENT_SUCCESS && reply_type != SSH_AGENT_FAILURE) {
        logeventf(af->logctx,
                  "Agent rejected session-bind@openssh.com on forwarded "
                  "channel (code %u); closing channel",
                  (unsigned)reply_type);
        agentf_fail_close(af, "Agent rejected session-bind");
        return;
    }

    if (reply_type == SSH_AGENT_SUCCESS) {
        logevent(af->logctx,
                 "Bound forwarded SSH agent channel to host key");
    } else {
        logevent(af->logctx,
                 "Agent does not support session-bind@openssh.com on "
                 "forwarded channel; continuing");
    }

    af->bind_state = AF_BIND_DONE;
    strbuf_free(af->bind_reply);
    af->bind_reply = NULL;

    size_t backlog = 0;
    while (bufchain_size(&af->inbuffer) > 0 && af->s) {
        ptrlen chunk = bufchain_prefix(&af->inbuffer);
        backlog = sk_write(af->s, chunk.ptr, chunk.len);
        bufchain_consume(&af->inbuffer, chunk.len);
    }
    if (af->rcvd_eof && af->s)
        sk_write_eof(af->s);
    sshfwd_unthrottle(af->c, backlog);
    if (!af->input_wanted && af->s)
        sk_set_frozen(af->s, true);

    if (len > 0)
        sshfwd_write(af->c, data, len);
}

static void agentf_plug_sent(Plug *plug, size_t bufsize)
{
    agentf *af = container_of(plug, agentf, plug);

    if (af->bind_state == AF_BIND_DONE)
        sshfwd_unthrottle(af->c, bufsize);
}

static const PlugVtable agentf_plugvt = {
    .log = nullplug_log,
    .closing = agentf_plug_closing,
    .receive = agentf_plug_receive,
    .sent = agentf_plug_sent,
};
#endif

static void agentf_free(Channel *chan);
static size_t agentf_send(Channel *chan, bool is_stderr, const void *, size_t);
static void agentf_send_eof(Channel *chan);
static char *agentf_log_close_msg(Channel *chan);
static void agentf_set_input_wanted(Channel *chan, bool wanted);

static const ChannelVtable agentf_channelvt = {
    .free = agentf_free,
    .open_confirmation = chan_remotely_opened_confirmation,
    .open_failed = chan_remotely_opened_failure,
    .send = agentf_send,
    .send_eof = agentf_send_eof,
    .set_input_wanted = agentf_set_input_wanted,
    .log_close_msg = agentf_log_close_msg,
    .want_close = chan_default_want_close,
    .rcvd_exit_status = chan_no_exit_status,
    .rcvd_exit_signal = chan_no_exit_signal,
    .rcvd_exit_signal_numeric = chan_no_exit_signal_numeric,
    .run_shell = chan_no_run_shell,
    .run_command = chan_no_run_command,
    .run_subsystem = chan_no_run_subsystem,
    .enable_x11_forwarding = chan_no_enable_x11_forwarding,
    .enable_agent_forwarding = chan_no_enable_agent_forwarding,
    .allocate_pty = chan_no_allocate_pty,
    .set_env = chan_no_set_env,
    .send_break = chan_no_send_break,
    .send_signal = chan_no_send_signal,
    .change_window_size = chan_no_change_window_size,
    .request_response = chan_no_request_response,
};

#ifdef PUTTY_CAC
static agentf *agentf_alloc_base(SshChannel *c, LogContext *logctx)
{
    agentf *af = snew(agentf);
    memset(af, 0, sizeof(*af));
    af->c = c;
    af->logctx = logctx;
    af->chan.vt = &agentf_channelvt;
    af->chan.initial_fixed_window_size = 0;
    af->plug.vt = &agentf_plugvt;
    bufchain_init(&af->inbuffer);
    af->input_wanted = true;
    return af;
}

Channel *agentf_new(SshChannel *c)
{
    agentf *af = agentf_alloc_base(c, NULL);
    af->bind_state = AF_BIND_NONE;
    return &af->chan;
}

Channel *agentf_new_bound(
    SshChannel *c, LogContext *logctx,
    ptrlen hostkey, ptrlen session_id, ptrlen sig)
{
    agentf *af = agentf_alloc_base(c, logctx);
    Socket *skt = agent_connect(&af->plug);

    if (!sk_socket_error(skt)) {
        af->stream_mode = true;
        af->s = skt;
        af->bind_state = AF_BIND_PENDING;
        af->bind_reply = strbuf_new();

        strbuf *req = ssh2_agent_build_session_bind(
            hostkey, session_id, sig, true);
        sk_write(af->s, req->s, req->len);
        strbuf_free(req);
    } else {
        sk_close(skt);
        af->stream_mode = false;
        af->bind_state = AF_BIND_UNSENT;
        af->bind_hostkey = strbuf_dup(hostkey);
        af->bind_session_id = strbuf_dup(session_id);
        af->bind_sig = strbuf_dup(sig);
    }

    return &af->chan;
}
#else
Channel *agentf_new(SshChannel *c)
{
    agentf *af = snew(agentf);
    af->c = c;
    af->chan.vt = &agentf_channelvt;
    af->chan.initial_fixed_window_size = 0;
    af->rcvd_eof = false;
    bufchain_init(&af->inbuffer);
    af->pending = NULL;
    af->input_wanted = true;
    return &af->chan;
}
#endif

static void agentf_free(Channel *chan)
{
    assert(chan->vt == &agentf_channelvt);
    agentf *af = container_of(chan, agentf, chan);

#ifdef PUTTY_CAC
    if (af->s)
        sk_close(af->s);
#endif
    if (af->pending)
        agent_cancel_query(af->pending);
#ifdef PUTTY_CAC
    if (af->bind_reply)
        strbuf_free(af->bind_reply);
    agentf_free_bind_params(af);
#endif
    bufchain_clear(&af->inbuffer);
    sfree(af);
}

static size_t agentf_send(Channel *chan, bool is_stderr,
                          const void *data, size_t length)
{
    assert(chan->vt == &agentf_channelvt);
    agentf *af = container_of(chan, agentf, chan);

#ifdef PUTTY_CAC
    if (af->stream_mode) {
        if (af->bind_state == AF_BIND_FAILED)
            return 0;
        if (af->bind_state == AF_BIND_PENDING) {
            bufchain_add(&af->inbuffer, data, length);
            return bufchain_size(&af->inbuffer);
        }
        return af->s ? sk_write(af->s, data, length) : 0;
    }
#endif

    bufchain_add(&af->inbuffer, data, length);
#ifdef PUTTY_CAC
    if (!agentf_try_bind(af))
        return 0;
#endif
    agentf_try_forward(af);

    /*
     * We exert back-pressure on an agent forwarding client if and
     * only if we're waiting for the response to an asynchronous agent
     * request. This prevents the client running out of window while
     * receiving the _first_ message, but means that if any message
     * takes time to process, the client will be discouraged from
     * sending an endless stream of further ones after it.
     */
    return (af->pending ? bufchain_size(&af->inbuffer) : 0);
}

static void agentf_send_eof(Channel *chan)
{
    assert(chan->vt == &agentf_channelvt);
    agentf *af = container_of(chan, agentf, chan);

    af->rcvd_eof = true;

#ifdef PUTTY_CAC
    if (af->stream_mode) {
        if (af->bind_state == AF_BIND_DONE && af->s)
            sk_write_eof(af->s);
        return;
    }

    if (!agentf_try_bind(af))
        return;
#endif

    /* Call try_forward, which will respond to the EOF now if
     * appropriate, or wait until the queue of outstanding requests is
     * dealt with if not. */
    agentf_try_forward(af);
}

static char *agentf_log_close_msg(Channel *chan)
{
    return dupstr("Agent-forwarding connection closed");
}

static void agentf_set_input_wanted(Channel *chan, bool wanted)
{
    assert(chan->vt == &agentf_channelvt);
    agentf *af = container_of(chan, agentf, chan);

    af->input_wanted = wanted;

#ifdef PUTTY_CAC
    if (af->stream_mode) {
        if (af->bind_state == AF_BIND_DONE && af->s)
            sk_set_frozen(af->s, !wanted);
        return;
    }
#endif

    /* Agent forwarding channels are buffer-managed by not asking the
     * agent questions if the SSH channel isn't accepting input. So if
     * it's started again, we should ask a question if we have one
     * pending.. */
    if (wanted) {
#ifdef PUTTY_CAC
        if (!agentf_try_bind(af))
            return;
#endif
        agentf_try_forward(af);
    }
}
