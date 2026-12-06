package io.github.biofotis.nbtuploader;

import android.hardware.usb.UsbAccessory;
import android.hardware.usb.UsbManager;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Serves the downloaded release to the head unit over the USB accessory (src/android_auto/aa_update.c):
 * we send "NBTUPD1 tag", the head unit asks "GET name" (answer: 4-byte big-endian length + bytes),
 * tells progress with "MSG text" and ends with "END OK|ERR text".
 */
final class UsbSender {
    private static final int CHUNK = 16384;   // the Android accessory driver's transfer size

    /** Returns true when the head unit reported "END OK". */
    static boolean serve(UsbManager usb, UsbAccessory accessory, String tag, Payload payload, Release.Log log)
            throws IOException {
        ParcelFileDescriptor fd = usb.openAccessory(accessory);
        if (fd == null) throw new IOException("Could not open the USB connection to the head unit");
        log.line("USB opened, saying hello to the car ...");
        try (FileInputStream in = new FileInputStream(fd.getFileDescriptor());
             FileOutputStream out = new FileOutputStream(fd.getFileDescriptor())) {
            out.write(("NBTUPD1 " + tag + "\n").getBytes(StandardCharsets.US_ASCII));
            log.line("Connected to the car, waiting for it to ask for files ...");
            byte[] buf = new byte[CHUNK];
            StringBuilder pending = new StringBuilder();
            while (true) {
                int n = in.read(buf);
                if (n < 0) throw new IOException("The head unit closed the connection");
                pending.append(new String(buf, 0, n, StandardCharsets.US_ASCII));
                int nl;
                while ((nl = pending.indexOf("\n")) >= 0) {
                    String line = pending.substring(0, nl).trim();
                    pending.delete(0, nl + 1);
                    if (line.startsWith("GET ")) {
                        send(out, payload.files.get(line.substring(4)));
                    } else if (line.startsWith("MSG ")) {
                        log.line("Car: " + line.substring(4));
                    } else if (line.startsWith("END ")) {
                        log.line(line.startsWith("END OK") ? "Done: installed " + line.substring(7).trim()
                                : "The car did not install it: " + line.substring(8).trim());
                        return line.startsWith("END OK");
                    }
                }
            }
        } finally {
            fd.close();
        }
    }

    private static void send(FileOutputStream out, byte[] data) throws IOException {
        int size = data == null ? 0 : data.length;
        byte[] header = {(byte) (size >>> 24), (byte) (size >>> 16), (byte) (size >>> 8), (byte) size};
        byte[] first = new byte[Math.min(CHUNK, 4 + size)];
        System.arraycopy(header, 0, first, 0, 4);
        int at = first.length - 4;
        if (at > 0) System.arraycopy(data, 0, first, 4, at);
        out.write(first);
        while (at < size) {
            int n = Math.min(CHUNK, size - at);
            out.write(data, at, n);
            at += n;
        }
    }
}
