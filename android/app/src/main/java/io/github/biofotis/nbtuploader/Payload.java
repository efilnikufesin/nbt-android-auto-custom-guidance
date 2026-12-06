package io.github.biofotis.nbtuploader;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/** payload/ of a release zip: every file by its name, checked against manifest.json; manifest.json.sig must be there. */
final class Payload {
    String version = "?";
    final Map<String, byte[]> files = new HashMap<>();

    static Payload load(File zip) throws IOException {
        Payload p = new Payload();
        try (ZipInputStream in = new ZipInputStream(new FileInputStream(zip))) {
            ZipEntry e;
            while ((e = in.getNextEntry()) != null) {
                if (e.isDirectory()) continue;
                String name = e.getName();
                int at = name.indexOf("payload/");
                if (at < 0) continue;
                p.files.put(name.substring(at + "payload/".length()), Release.readAll(in, null, 0));
            }
        }
        byte[] manifest = p.files.get("manifest.json");
        if (manifest == null) throw new IOException("No payload/manifest.json in the release zip");
        if (!p.files.containsKey("manifest.json.sig"))
            throw new IOException("This release is not signed for the update from the phone");
        try {
            JSONObject m = new JSONObject(new String(manifest, StandardCharsets.UTF_8));
            p.version = m.optString("version", "?");
            JSONArray list = m.getJSONArray("files");
            for (int i = 0; i < list.length(); ++i) {
                JSONObject f = list.getJSONObject(i);
                byte[] data = p.files.get(f.getString("source"));
                if (data == null || !sha256(data).equals(f.getString("sha256")))
                    throw new IOException("Payload damaged: " + f.getString("source"));
            }
        } catch (org.json.JSONException ex) {
            throw new IOException("Invalid payload manifest: " + ex.getMessage(), ex);
        }
        return p;
    }

    static String sha256(byte[] data) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder s = new StringBuilder();
            for (byte b : d) s.append(String.format("%02x", b & 0xFF));
            return s.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
