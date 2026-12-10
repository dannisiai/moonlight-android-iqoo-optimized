#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "Limelight-internal.h"
#if defined(__linux__)
#include <errno.h>
#endif

#define FIRST_FRAME_MAX 1500
#define FIRST_FRAME_TIMEOUT_SEC 10

#define FIRST_FRAME_PORT 47996

static RTP_VIDEO_QUEUE rtpQueue;

static SOCKET rtpSocket = INVALID_SOCKET;
static SOCKET firstFrameSocket = INVALID_SOCKET;

static PPLT_CRYPTO_CONTEXT decryptionCtx;

static PLT_THREAD udpPingThread;
static PLT_THREAD receiveThread;
static PLT_THREAD decoderThread;

static atomic_bool receivedDataFromPeer; // Read by stopVideoStream()
static uint64_t firstDataTimeMs;
static bool receivedFullFrame;

// We can't request an IDR frame until the depacketizer knows
// that a packet was lost. This timeout bounds the time that
// the RTP queue will wait for missing/reordered packets.
#define RTP_QUEUE_DELAY 10

// This is the desired number of video packets that can be
// stored in the socket's receive buffer. 2048 is chosen
// because it should be large enough for all reasonable
// frame sizes (probably 2 or 3 frames) without using too
// much kernel memory with larger packet sizes. It also
// can smooth over transient pauses in network traffic
// and subsequent packet/frame bursts that follow.
#define RTP_RECV_PACKETS_BUFFERED 2048

// Initialize the video stream
void initializeVideoStream(void) {
    initializeVideoDepacketizer(StreamConfig.packetSize);
    RtpvInitializeQueue(&rtpQueue);
    decryptionCtx = PltCreateCryptoContext(0);
    atomic_store_explicit(&receivedDataFromPeer, false, memory_order_relaxed);
    firstDataTimeMs = 0;
    receivedFullFrame = false;
}

// Clean up the video stream
void destroyVideoStream(void) {
    PltDestroyCryptoContext(decryptionCtx);
    destroyVideoDepacketizer();
    RtpvCleanupQueue(&rtpQueue);
}

// UDP Ping proc
static void VideoPingThreadProc(void* context) {
    char legacyPingData[] = { 0x50, 0x49, 0x4E, 0x47 };
    LC_SOCKADDR saddr;

    LC_ASSERT(VideoPortNumber != 0);

    memcpy(&saddr, &RemoteAddr, sizeof(saddr));
    SET_PORT(&saddr, VideoPortNumber);

    // We do not check for errors here. Socket errors will be handled
    // on the read-side in ReceiveThreadProc(). This avoids potential
    // issues related to receiving ICMP port unreachable messages due
    // to sending a packet prior to the host PC binding to that port.
    int pingCount = 0;
    while (!PltIsThreadInterrupted(&udpPingThread)) {
        if (VideoPingPayload.payload[0] != 0) {
            pingCount++;
            VideoPingPayload.sequenceNumber = BE32(pingCount);

            sendto(rtpSocket, (char*)&VideoPingPayload, sizeof(VideoPingPayload), 0, (struct sockaddr*)&saddr, AddrLen);
        }
        else {
            sendto(rtpSocket, legacyPingData, sizeof(legacyPingData), 0, (struct sockaddr*)&saddr, AddrLen);
        }

        PltSleepMsInterruptible(&udpPingThread, 500);
    }
}

// Receive thread proc
static void VideoReceiveThreadProc(void* context) {
    int err;
    int bufferSize, receiveSize, decryptedSize, minSize;
    char* buffer;
    char* encryptedBuffer;
    int queueStatus;
    bool useSelect;
    int waitingForVideoMs;
    bool encrypted;

    encrypted = !!(EncryptionFeaturesEnabled & SS_ENC_VIDEO);
    decryptedSize = StreamConfig.packetSize + MAX_RTP_HEADER_SIZE;
    minSize = sizeof(RTP_PACKET) + ((EncryptionFeaturesEnabled & SS_ENC_VIDEO) ? sizeof(ENC_VIDEO_HEADER) : 0);
    receiveSize = decryptedSize + ((EncryptionFeaturesEnabled & SS_ENC_VIDEO) ? sizeof(ENC_VIDEO_HEADER) : 0);
    bufferSize = decryptedSize + sizeof(RTPV_QUEUE_ENTRY);
    buffer = NULL;

    if (setNonFatalRecvTimeoutMs(rtpSocket, UDP_RECV_POLL_TIMEOUT_MS) < 0) {
        // SO_RCVTIMEO failed, so use select() to wait
        useSelect = true;
    }
    else {
        // SO_RCVTIMEO timeout set for recv()
        useSelect = false;
    }

#if defined(__linux__) && defined(MSG_WAITFORONE) && !defined(LC_FUZZING)
    // Batch up to 32 UDP video packets per syscall with MSG_WAITFORONE (zero added wait latency)
    #define VIDEO_RECV_BATCH_SIZE 32
    bool useRecvmmsg = !useSelect;
    char* batchBuffers[VIDEO_RECV_BATCH_SIZE];
    struct mmsghdr msgs[VIDEO_RECV_BATCH_SIZE];
    struct iovec iovs[VIDEO_RECV_BATCH_SIZE];
    memset(batchBuffers, 0, sizeof(batchBuffers));
    memset(msgs, 0, sizeof(msgs));
    memset(iovs, 0, sizeof(iovs));
#else
    #define VIDEO_RECV_BATCH_SIZE 1
    bool useRecvmmsg = false;
#endif

    // Allocate staging buffer(s) to use for received packets
    if (encrypted) {
        encryptedBuffer = (char*)malloc((size_t)receiveSize * (useRecvmmsg ? VIDEO_RECV_BATCH_SIZE : 1));
        if (encryptedBuffer == NULL) {
            Limelog("Video Receive: malloc() failed\n");
            ListenerCallbacks.connectionTerminated(-1);
            return;
        }
    }
    else {
        encryptedBuffer = NULL;
    }

    waitingForVideoMs = 0;
    while (!PltIsThreadInterrupted(&receiveThread)) {
        int batchCount = 0;

#if defined(__linux__) && defined(MSG_WAITFORONE) && !defined(LC_FUZZING)
        if (useRecvmmsg) {
            bool allocFailed = false;
            for (int i = 0; i < VIDEO_RECV_BATCH_SIZE; i++) {
                if (!encrypted) {
                    if (batchBuffers[i] == NULL) {
                        batchBuffers[i] = (char*)malloc(bufferSize);
                        if (batchBuffers[i] == NULL) {
                            allocFailed = true;
                            break;
                        }
                    }
                    iovs[i].iov_base = batchBuffers[i];
                }
                else {
                    iovs[i].iov_base = encryptedBuffer + (size_t)i * (size_t)receiveSize;
                }
                iovs[i].iov_len = (size_t)receiveSize;
                msgs[i].msg_hdr.msg_iov = &iovs[i];
                msgs[i].msg_hdr.msg_iovlen = 1;
                msgs[i].msg_hdr.msg_name = NULL;
                msgs[i].msg_hdr.msg_namelen = 0;
                msgs[i].msg_hdr.msg_control = NULL;
                msgs[i].msg_hdr.msg_controllen = 0;
                msgs[i].msg_hdr.msg_flags = 0;
                msgs[i].msg_len = 0;
            }
            if (allocFailed) {
                Limelog("Video Receive: malloc() failed\n");
                ListenerCallbacks.connectionTerminated(-1);
                break;
            }

            int n = recvmmsg(rtpSocket, msgs, VIDEO_RECV_BATCH_SIZE, MSG_WAITFORONE, NULL);
            if (n < 0) {
                int errNo = errno;
                if (errNo == EAGAIN || errNo == EWOULDBLOCK || errNo == EINTR) {
                    n = 0;
                }
                else {
                    Limelog("Video Receive: recvmmsg() failed: %d\n", errNo);
                    ListenerCallbacks.connectionTerminated(LastSocketFail());
                    break;
                }
            }
            if (n == 0) {
                if (!atomic_load_explicit(&receivedDataFromPeer, memory_order_relaxed)) {
                    waitingForVideoMs += UDP_RECV_POLL_TIMEOUT_MS;
                    if (waitingForVideoMs >= FIRST_FRAME_TIMEOUT_SEC * 1000) {
                        Limelog("Terminating connection due to lack of video traffic\n");
                        ListenerCallbacks.connectionTerminated(ML_ERROR_NO_VIDEO_TRAFFIC);
                        break;
                    }
                }
                continue;
            }
            batchCount = n;
        }
        else
#endif
        {
            if (buffer == NULL) {
                buffer = (char*)malloc(bufferSize);
                if (buffer == NULL) {
                    Limelog("Video Receive: malloc() failed\n");
                    ListenerCallbacks.connectionTerminated(-1);
                    break;
                }
            }

            err = recvUdpSocket(rtpSocket,
                                encrypted ? encryptedBuffer : buffer,
                                receiveSize,
                                useSelect,
                                NULL,
                                NULL);
            if (err < 0) {
                Limelog("Video Receive: recvUdpSocket() failed: %d\n", (int)LastSocketError());
                ListenerCallbacks.connectionTerminated(LastSocketFail());
                break;
            }
            else if (err == 0) {
                if (!atomic_load_explicit(&receivedDataFromPeer, memory_order_relaxed)) {
                    waitingForVideoMs += UDP_RECV_POLL_TIMEOUT_MS;
                    if (waitingForVideoMs >= FIRST_FRAME_TIMEOUT_SEC * 1000) {
                        Limelog("Terminating connection due to lack of video traffic\n");
                        ListenerCallbacks.connectionTerminated(ML_ERROR_NO_VIDEO_TRAFFIC);
                        break;
                    }
                }
                continue;
            }
            batchCount = 1;
        }

        if (!atomic_exchange_explicit(&receivedDataFromPeer, true, memory_order_relaxed)) {
            Limelog("Received first video packet after %d ms\n", waitingForVideoMs);
            firstDataTimeMs = PltGetMillis();
        }

#ifndef LC_FUZZING
        if (!receivedFullFrame) {
            if (PltGetMillis() - firstDataTimeMs >= FIRST_FRAME_TIMEOUT_SEC * 1000) {
                Limelog("Terminating connection due to lack of a successful video frame\n");
                ListenerCallbacks.connectionTerminated(ML_ERROR_NO_VIDEO_FRAME);
                break;
            }
        }
#endif

        bool fatalError = false;
        for (int bi = 0; bi < batchCount; bi++) {
            PRTP_PACKET packet;
            char* pktBuf;
            char* encSrc;
            int pktLen;

#if defined(__linux__) && defined(MSG_WAITFORONE) && !defined(LC_FUZZING)
            if (useRecvmmsg) {
                pktLen = (int)msgs[bi].msg_len;
                encSrc = encrypted ? (encryptedBuffer + (size_t)bi * (size_t)receiveSize) : NULL;
                if (encrypted) {
                    if (buffer == NULL) {
                        buffer = (char*)malloc(bufferSize);
                        if (buffer == NULL) {
                            Limelog("Video Receive: malloc() failed\n");
                            ListenerCallbacks.connectionTerminated(-1);
                            fatalError = true;
                            break;
                        }
                    }
                    pktBuf = buffer;
                }
                else {
                    pktBuf = batchBuffers[bi];
                }
            }
            else
#endif
            {
                pktLen = err;
                encSrc = encryptedBuffer;
                pktBuf = buffer;
            }

            if (pktLen < minSize) {
                // Runt packet
                continue;
            }

            // Decrypt the packet into pktBuf if encryption is enabled
            if (encrypted) {
                PENC_VIDEO_HEADER encHeader = (PENC_VIDEO_HEADER)encSrc;

                if (encHeader->frameNumber && LE32(encHeader->frameNumber) < RtpvGetCurrentFrameNumber(&rtpQueue)) {
                    continue;
                }

                if (!PltDecryptMessage(decryptionCtx, ALGORITHM_AES_GCM, CIPHER_FLAG_NO_REPLAY_CHECK, 0, 0,
                                       (unsigned char*)StreamConfig.remoteInputAesKey, sizeof(StreamConfig.remoteInputAesKey),
                                       encHeader->iv, sizeof(encHeader->iv),
                                       encHeader->tag, sizeof(encHeader->tag),
                                       ((unsigned char*)(encHeader + 1)), pktLen - sizeof(ENC_VIDEO_HEADER),
                                       (unsigned char*)pktBuf, &pktLen)) {
                    Limelog("Failed to decrypt video packet!\n");
                    continue;
                }
            }

            // Convert fields to host byte-order
            packet = (PRTP_PACKET)&pktBuf[0];
            packet->sequenceNumber = BE16(packet->sequenceNumber);
            packet->timestamp = BE32(packet->timestamp);
            packet->ssrc = BE32(packet->ssrc);

            queueStatus = RtpvAddPacket(&rtpQueue, packet, pktLen, (PRTPV_QUEUE_ENTRY)&pktBuf[decryptedSize]);

            if (queueStatus == RTPF_RET_QUEUED) {
                // The queue owns the buffer
#if defined(__linux__) && defined(MSG_WAITFORONE) && !defined(LC_FUZZING)
                if (useRecvmmsg && !encrypted) {
                    batchBuffers[bi] = NULL;
                }
                else
#endif
                {
                    buffer = NULL;
                }
            }
        }

        if (fatalError) {
            break;
        }
    }

#if defined(__linux__) && defined(MSG_WAITFORONE) && !defined(LC_FUZZING)
    for (int i = 0; i < VIDEO_RECV_BATCH_SIZE; i++) {
        if (batchBuffers[i] != NULL) {
            free(batchBuffers[i]);
        }
    }
#endif

    if (buffer != NULL) {
        free(buffer);
    }

    if (encryptedBuffer != NULL) {
        free(encryptedBuffer);
    }
}

void notifyKeyFrameReceived(void) {
    // Remember that we got a full frame successfully
    receivedFullFrame = true;
}

// Decoder thread proc
static void VideoDecoderThreadProc(void* context) {
    while (!PltIsThreadInterrupted(&decoderThread)) {
        VIDEO_FRAME_HANDLE frameHandle;
        PDECODE_UNIT decodeUnit;

        if (!LiWaitForNextVideoFrame(&frameHandle, &decodeUnit)) {
            return;
        }

        LiCompleteVideoFrame(frameHandle, VideoCallbacks.submitDecodeUnit(decodeUnit));
    }
}

// Read the first frame of the video stream
int readFirstFrame(void) {
    // All that matters is that we close this socket.
    // This starts the flow of video on Gen 3 servers.

    closeSocket(firstFrameSocket);
    firstFrameSocket = INVALID_SOCKET;

    return 0;
}

// Terminate the video stream
void stopVideoStream(void) {
    if (!atomic_load_explicit(&receivedDataFromPeer, memory_order_relaxed)) {
        Limelog("No video traffic was ever received from the host!\n");
    }

    VideoCallbacks.stop();

    // Wake up client code that may be waiting on the decode unit queue
    stopVideoDepacketizer();

    PltInterruptThread(&udpPingThread);
    PltInterruptThread(&receiveThread);
    if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
        PltInterruptThread(&decoderThread);
    }

    if (firstFrameSocket != INVALID_SOCKET) {
        shutdownTcpSocket(firstFrameSocket);
    }

    PltJoinThread(&udpPingThread);
    PltJoinThread(&receiveThread);
    if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
        PltJoinThread(&decoderThread);
    }

    if (firstFrameSocket != INVALID_SOCKET) {
        closeSocket(firstFrameSocket);
        firstFrameSocket = INVALID_SOCKET;
    }
    if (rtpSocket != INVALID_SOCKET) {
        closeSocket(rtpSocket);
        rtpSocket = INVALID_SOCKET;
    }

    VideoCallbacks.cleanup();
}

// Start the video stream
int startVideoStream(void* rendererContext, int drFlags) {
    int err;

    firstFrameSocket = INVALID_SOCKET;

    // This must be called before the decoder thread starts submitting
    // decode units
    LC_ASSERT(NegotiatedVideoFormat != 0);
    err = VideoCallbacks.setup(NegotiatedVideoFormat, StreamConfig.width,
        StreamConfig.height, StreamConfig.fps, rendererContext, drFlags);
    if (err != 0) {
        return err;
    }

    rtpSocket = bindUdpSocket(RemoteAddr.ss_family, &LocalAddr, AddrLen,
                              RTP_RECV_PACKETS_BUFFERED * (StreamConfig.packetSize + MAX_RTP_HEADER_SIZE),
                              SOCK_QOS_TYPE_VIDEO);
    if (rtpSocket == INVALID_SOCKET) {
        VideoCallbacks.cleanup();
        return LastSocketError();
    }

    VideoCallbacks.start();

    err = PltCreateThread("VideoRecv", VideoReceiveThreadProc, NULL, &receiveThread);
    if (err != 0) {
        VideoCallbacks.stop();
        closeSocket(rtpSocket);
        VideoCallbacks.cleanup();
        return err;
    }

    if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
        err = PltCreateThread("VideoDec", VideoDecoderThreadProc, NULL, &decoderThread);
        if (err != 0) {
            VideoCallbacks.stop();
            PltInterruptThread(&receiveThread);
            PltJoinThread(&receiveThread);
            closeSocket(rtpSocket);
            VideoCallbacks.cleanup();
            return err;
        }
    }

    if (AppVersionQuad[0] == 3) {
        // Connect this socket to open port 47998 for our ping thread
        firstFrameSocket = connectTcpSocket(&RemoteAddr, AddrLen,
                                            FIRST_FRAME_PORT, FIRST_FRAME_TIMEOUT_SEC);
        if (firstFrameSocket == INVALID_SOCKET) {
            VideoCallbacks.stop();
            stopVideoDepacketizer();
            PltInterruptThread(&receiveThread);
            if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
                PltInterruptThread(&decoderThread);
            }
            PltJoinThread(&receiveThread);
            if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
                PltJoinThread(&decoderThread);
            }
            closeSocket(rtpSocket);
            VideoCallbacks.cleanup();
            return LastSocketError();
        }
    }

    // Start pinging before reading the first frame so GFE knows where
    // to send UDP data
    err = PltCreateThread("VideoPing", VideoPingThreadProc, NULL, &udpPingThread);
    if (err != 0) {
        VideoCallbacks.stop();
        stopVideoDepacketizer();
        PltInterruptThread(&receiveThread);
        if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
            PltInterruptThread(&decoderThread);
        }
        PltJoinThread(&receiveThread);
        if ((VideoCallbacks.capabilities & (CAPABILITY_DIRECT_SUBMIT | CAPABILITY_PULL_RENDERER)) == 0) {
            PltJoinThread(&decoderThread);
        }
        closeSocket(rtpSocket);
        if (firstFrameSocket != INVALID_SOCKET) {
            closeSocket(firstFrameSocket);
            firstFrameSocket = INVALID_SOCKET;
        }
        VideoCallbacks.cleanup();
        return err;
    }

    if (AppVersionQuad[0] == 3) {
        // Read the first frame to start the flow of video
        err = readFirstFrame();
        if (err != 0) {
            stopVideoStream();
            return err;
        }
    }

    return 0;
}

void LiGetRTPVideoStats(PRTP_VIDEO_STATS stats) {
    RtpvGetStats(&rtpQueue, stats);
}
