package io.github.yukarikaname.aptxforge;

/**
 * The on-device self-test for libaptxforge_enc.so — run through
 * app_process (no launcher activity: the module has no UI by design).
 *
 * The class name/package match the Rust JNI exports
 * (Java_io_github_yukarikaname_aptxforge_EncoderBridge_*), so the
 * native methods below resolve against the shipped .so directly.
 *
 * Build/run: android/scripts/selftest-device.sh
 *
 * Expected output (the vendor capture packet for the planted ramp):
 *   packet: 00810004208049249200041009249280
 */
public class EncoderBridge {
    static {
        System.load("/data/local/tmp/libaptxforge_enc.so");
    }

    public static native String probe();

    public static native int abiVersion();

    public static native int capabilities();

    public static native long sessionNew();

    public static native void sessionFree(long handle);

    public static native int sessionPush(long handle, short[] pcm, byte[] out);

    public static void main(String[] args) {
        System.out.println("probe: " + probe());
        System.out.println("abi: " + abiVersion() + " caps: 0x"
                + Integer.toHexString(capabilities()));

        // The planted ramp: hw[k] = (k·0x61) & 0xFFFF, 960 stereo
        // samples = one 10 ms slot.
        short[] pcm = new short[960];
        for (int i = 0; i < 960; i++) {
            pcm[i] = (short) ((i * 0x61) & 0xFFFF);
        }

        long handle = sessionNew();
        System.out.println("session: " + (handle != 0));
        if (handle == 0) {
            System.out.println("SELFTEST_FAIL: sessionNew");
            return;
        }

        byte[] out = new byte[16];
        int n = sessionPush(handle, pcm, out);
        System.out.println("packets: " + n);

        StringBuilder sb = new StringBuilder();
        for (byte b : out) {
            sb.append(String.format("%02x", b));
        }
        System.out.println("packet: " + sb);

        // The partial-push staging: a fresh session, 500 samples
        // (no packet), then the remaining 460 (the packet).
        long h2 = sessionNew();
        short[] head = new short[500];
        System.arraycopy(pcm, 0, head, 0, 500);
        short[] tail = new short[460];
        System.arraycopy(pcm, 500, tail, 0, 460);
        int n1 = sessionPush(h2, head, out);
        int n2 = sessionPush(h2, tail, out);
        StringBuilder sb2 = new StringBuilder();
        for (byte b : out) {
            sb2.append(String.format("%02x", b));
        }
        System.out.println("staging: " + n1 + "/" + n2 + " packet: " + sb2);
        sessionFree(h2);

        sessionFree(handle);
        boolean ok = n == 1
                && sb.toString().equals("00810004208049249200041009249280")
                && n1 == 0 && n2 == 1 && sb2.toString()
                        .equals("00810004208049249200041009249280");
        System.out.println(ok ? "SELFTEST_PASS" : "SELFTEST_FAIL");
    }
}