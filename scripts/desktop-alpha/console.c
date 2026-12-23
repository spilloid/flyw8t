// Private lab adapter. The only upstream is an authenticated console supplied
// by the operator on a private Unix socket. No host, password or URL arguments.
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <rfb/rfbclient.h>
#include <x264.h>
#include <libswscale/swscale.h>

enum { WIDTH = 1280, HEIGHT = 800, FPS = 15 };
static char ticket[9];
static int connected;
static int modified;
static char *password(rfbClient *client) {
    (void)client;
    char *copy = strdup(ticket);
    memset(ticket, 0, sizeof(ticket));
    return copy;
}

static void received(rfbClient *client) {
    (void)client;
    connected = modified = 1;
}

static rfbBool allocate(rfbClient *client) {
    if (client->width != WIDTH || client->height != HEIGHT ||
        client->format.bitsPerPixel != 32) return FALSE;
    free(client->frameBuffer);
    client->frameBuffer = calloc(WIDTH * HEIGHT, 4);
    return client->frameBuffer != NULL;
}

static uint64_t micros(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

static int read_all(int fd, unsigned char *out, size_t count) {
    while (count) {
        ssize_t n = read(fd, out, count);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        out += n;
        count -= n;
    }
    return 1;
}

static int video(rfbClient *client) {
    x264_param_t param;
    if (x264_param_default_preset(&param, "ultrafast", "zerolatency") < 0) return 1;
    param.i_width = WIDTH;
    param.i_height = HEIGHT;
    param.i_csp = X264_CSP_I420;
    param.i_threads = 2;
    param.i_fps_num = FPS;
    param.i_fps_den = 1;
    param.i_timebase_num = 1;
    param.i_timebase_den = FPS;
    param.i_keyint_max = FPS * 2;
    param.i_level_idc = 31;
    param.b_repeat_headers = 1;
    param.b_annexb = 1;
    param.b_aud = 1;
    param.i_log_level = X264_LOG_ERROR;
    param.rc.i_rc_method = X264_RC_CRF;
    param.rc.f_rf_constant = 19;
    param.rc.i_vbv_buffer_size = 3000;
    param.rc.i_vbv_max_bitrate = 5000;
    if (x264_param_apply_profile(&param, "baseline") < 0) return 1;
    x264_t *encoder = x264_encoder_open(&param);
    if (!encoder) return 1;
    x264_picture_t image, encoded;
    if (x264_picture_alloc(&image, X264_CSP_I420, WIDTH, HEIGHT) < 0) return 1;
    struct SwsContext *scale = sws_getContext(WIDTH, HEIGHT,
        client->format.redShift == 0 ? AV_PIX_FMT_RGBA : AV_PIX_FMT_BGRA,
        WIDTH, HEIGHT, AV_PIX_FMT_YUV420P, SWS_FAST_BILINEAR, NULL, NULL, NULL);
    if (!scale) return 1;
    uint64_t next = 0;
    int64_t pts = 0;
    int result = 1;
    for (;;) {
        // Input is a fixed five-byte record. Only the broker can write stdin.
        struct pollfd in = { .fd = STDIN_FILENO, .events = POLLIN };
        int pending = poll(&in, 1, 0);
        if (pending < 0) break;
        if (pending) {
            unsigned char cmd[5];
            if (!read_all(STDIN_FILENO, cmd, sizeof(cmd))) { result = 0; break; }
            uint32_t arg;
            memcpy(&arg, cmd + 1, 4);
            arg = ntohl(arg);
            if (cmd[0] == 0xff) {
                // Releasing edges precede this fence. Acknowledge the clean shutdown.
                result = 0;
                break;
            }
            if (cmd[0] <= 1) {
                if (!SendKeyEvent(client, arg, cmd[0])) break;
            } else if ((cmd[0] & 0xe0) == 0x80) {
                if (arg >> 16 >= WIDTH || (arg & 0xffff) >= HEIGHT ||
                    !SendPointerEvent(client, arg >> 16, arg & 0xffff, cmd[0] & 31)) break;
            } else break;
            continue;
        }
        int ready = WaitForMessage(client, 3000);
        if (ready < 0 || (ready && !HandleRFBServerMessage(client))) break;
        uint64_t now = micros();
        if (!connected || now < next) continue;
        next = now + 1000000 / FPS;
        if (modified) {
            const uint8_t *src[] = { client->frameBuffer };
            int stride[] = { WIDTH * 4 };
            if (sws_scale(scale, src, stride, 0, HEIGHT, image.img.plane, image.img.i_stride) != HEIGHT) break;
            modified = 0;
        }
        image.i_pts = pts++;
        x264_nal_t *nal;
        int count;
        int size = x264_encoder_encode(encoder, &nal, &count, &image, &encoded);
        if (size < 0 || size > 2097152) break;
        if (size == 0) continue;
        uint32_t network_size = htonl((uint32_t)size);
        if (fwrite(&network_size, 4, 1, stdout) != 1 ||
            fwrite(nal[0].p_payload, (size_t)size, 1, stdout) != 1 ||
            fflush(stdout) != 0) break;
    }
    sws_freeContext(scale);
    x264_picture_clean(&image);
    x264_encoder_close(encoder);
    return result;
}

int main(void) {
    const struct sockaddr_un endpoint = { .sun_family = AF_UNIX,
        .sun_path = "/check/pilot/console.sock" };
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (const struct sockaddr *)&endpoint, sizeof(endpoint)) ||
        !read_all(fd, (unsigned char *)ticket, 8)) return 2;
    rfbClient *client = rfbGetClient(8, 3, 4);
    if (!client) return 3;
    client->sock = fd;
    client->listenSpecified = TRUE;
    client->GetPassword = password;
    client->MallocFrameBuffer = allocate;
    client->FinishedFrameBufferUpdate = received;
    client->canHandleNewFBSize = TRUE;
    client->appData.encodingsString = "tight zrle hextile raw";
    client->appData.enableJPEG = FALSE;
    uint32_t auth[] = { rfbVncAuth };
    SetClientAuthSchemes(client, auth, 1);
    if (!rfbInitClient(client, NULL, NULL)) return 4;
    int result = video(client);
    free(client->frameBuffer);
    client->frameBuffer = NULL;
    rfbClientCleanup(client);
    return result;
}
