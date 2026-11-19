package org.ratlines.app.play

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Handler
import android.os.HandlerThread
import android.util.Log
import android.view.Surface
import java.nio.ByteBuffer
import java.nio.ByteOrder

private const val TAG = "RatPlay"

/** Codecs this phone decodes in hardware, best first (offered to the host). */
fun playCodecs(): List<String> {
    val list = MediaCodecList(MediaCodecList.REGULAR_CODECS).codecInfos.filter { !it.isEncoder }
    fun hw(mime: String) = list.any { info -> info.supportedTypes.any { it.equals(mime, true) } && info.isHardwareAccelerated }
    fun any(mime: String) = list.any { info -> info.supportedTypes.any { it.equals(mime, true) } }
    val out = mutableListOf<String>()
    if (hw(MediaFormat.MIMETYPE_VIDEO_AV1)) out += "av1"
    if (any(MediaFormat.MIMETYPE_VIDEO_AVC)) out += "h264"
    if (out.isEmpty() && any(MediaFormat.MIMETYPE_VIDEO_AV1)) out += "av1" // software AV1 as a last resort
    return out
}

/**
 * Decodes the session's video straight onto [surface]. Frames come from the
 * network thread; the codec runs on its own thread. Until a keyframe (and
 * after falling behind) other frames are skipped.
 */
class VideoDecoder(surface: Surface, codecName: String, width: Int, height: Int) {
    private val thread = HandlerThread("play-video").apply { start() }
    private val handler = Handler(thread.looper)
    private val mime = if (codecName == "av1") MediaFormat.MIMETYPE_VIDEO_AV1 else MediaFormat.MIMETYPE_VIDEO_AVC
    private val codec = MediaCodec.createDecoderByType(mime)
    private val pending = ArrayDeque<ByteArray>()
    private val freeInputs = ArrayDeque<Int>()
    private var waitingForKey = true
    private var released = false

    init {
        val format = MediaFormat.createVideoFormat(mime, width, height).apply {
            setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
            setInteger(MediaFormat.KEY_PRIORITY, 0)
        }
        codec.setCallback(object : MediaCodec.Callback() {
            override fun onInputBufferAvailable(c: MediaCodec, index: Int) { freeInputs.addLast(index); pump() }
            override fun onOutputBufferAvailable(c: MediaCodec, index: Int, info: MediaCodec.BufferInfo) {
                if (!released) c.releaseOutputBuffer(index, true)
            }
            override fun onError(c: MediaCodec, e: MediaCodec.CodecException) { Log.w(TAG, "video", e); waitingForKey = true }
            override fun onOutputFormatChanged(c: MediaCodec, format: MediaFormat) {}
        }, handler)
        codec.configure(format, surface, null, 0)
        codec.start()
    }

    fun feed(frame: ByteArray, key: Boolean) = handler.post {
        if (released || (waitingForKey && !key)) return@post
        if (pending.size >= 6) { // too far behind: resync on a keyframe
            pending.clear()
            if (!key) { waitingForKey = true; return@post }
        }
        waitingForKey = false
        pending.addLast(frame)
        pump()
    }

    private fun pump() {
        while (!released && pending.isNotEmpty() && freeInputs.isNotEmpty()) {
            val frame = pending.removeFirst()
            val index = freeInputs.removeFirst()
            try {
                val buf = codec.getInputBuffer(index) ?: continue
                buf.clear()
                buf.put(frame, 0, minOf(frame.size, buf.capacity()))
                codec.queueInputBuffer(index, 0, minOf(frame.size, buf.capacity()), System.nanoTime() / 1000, 0)
            } catch (e: IllegalStateException) {
                Log.w(TAG, "video queue", e); waitingForKey = true
            }
        }
    }

    fun release() = handler.post {
        released = true
        runCatching { codec.stop() }
        runCatching { codec.release() }
        thread.quitSafely()
    }
}

/** Decodes the session's Opus packets (48 kHz stereo) and plays them. */
class AudioPlayer {
    private val thread = HandlerThread("play-audio").apply { start() }
    private val handler = Handler(thread.looper)
    private val codec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
    private val track: AudioTrack
    private val pending = ArrayDeque<ByteArray>()
    private val freeInputs = ArrayDeque<Int>()
    private var released = false

    init {
        // The decoder wants the Opus header and pre-skip/pre-roll up front.
        val head = ByteBuffer.allocate(19).order(ByteOrder.LITTLE_ENDIAN).apply {
            put("OpusHead".toByteArray()); put(1); put(2); putShort(312); putInt(48000); putShort(0); put(0)
        }.array()
        fun nanos(v: Long) = ByteBuffer.allocate(8).order(ByteOrder.nativeOrder()).putLong(v).array()
        val format = MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, 48000, 2).apply {
            setByteBuffer("csd-0", ByteBuffer.wrap(head))
            setByteBuffer("csd-1", ByteBuffer.wrap(nanos(312L * 1_000_000_000 / 48000)))
            setByteBuffer("csd-2", ByteBuffer.wrap(nanos(80_000_000)))
        }
        val minBuf = AudioTrack.getMinBufferSize(48000, AudioFormat.CHANNEL_OUT_STEREO, AudioFormat.ENCODING_PCM_16BIT)
        track = AudioTrack.Builder()
            .setAudioAttributes(AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_GAME).setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build())
            .setAudioFormat(AudioFormat.Builder().setSampleRate(48000).setChannelMask(AudioFormat.CHANNEL_OUT_STEREO).setEncoding(AudioFormat.ENCODING_PCM_16BIT).build())
            .setBufferSizeInBytes(minBuf * 2)
            .setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
            .build()
        track.play()
        codec.setCallback(object : MediaCodec.Callback() {
            override fun onInputBufferAvailable(c: MediaCodec, index: Int) { freeInputs.addLast(index); pump() }
            override fun onOutputBufferAvailable(c: MediaCodec, index: Int, info: MediaCodec.BufferInfo) {
                if (released) return
                val out = c.getOutputBuffer(index)
                if (out != null && info.size > 0) {
                    val pcm = ByteArray(info.size)
                    out.position(info.offset); out.get(pcm)
                    track.write(pcm, 0, pcm.size, AudioTrack.WRITE_NON_BLOCKING)
                }
                c.releaseOutputBuffer(index, false)
            }
            override fun onError(c: MediaCodec, e: MediaCodec.CodecException) { Log.w(TAG, "audio", e) }
            override fun onOutputFormatChanged(c: MediaCodec, format: MediaFormat) {}
        }, handler)
        codec.configure(format, null, null, 0)
        codec.start()
    }

    fun feed(packet: ByteArray) = handler.post {
        if (released) return@post
        if (pending.size > 20) pending.clear() // behind: drop rather than lag
        pending.addLast(packet)
        pump()
    }

    private fun pump() {
        while (!released && pending.isNotEmpty() && freeInputs.isNotEmpty()) {
            val p = pending.removeFirst()
            val index = freeInputs.removeFirst()
            runCatching {
                codec.getInputBuffer(index)?.apply { clear(); put(p) }
                codec.queueInputBuffer(index, 0, p.size, System.nanoTime() / 1000, 0)
            }
        }
    }

    fun release() = handler.post {
        released = true
        runCatching { codec.stop(); codec.release() }
        runCatching { track.stop(); track.release() }
        thread.quitSafely()
    }
}
