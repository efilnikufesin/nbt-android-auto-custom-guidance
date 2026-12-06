package io.github.biofotis.nbtuploader;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/** The newest release of the fork: its Python zip (installer + payload), checked against SHA256SUMS.txt. */
final class Release {
    static final String REPO = "biofotis/nbt-android-auto";

    final String tag;
    final File zip;

    private Release(String tag, File zip) {
        this.tag = tag;
        this.zip = zip;
    }

    /** Downloads the newest release (pre-releases included, drafts not) into dir; log gets progress lines. */
    static Release download(File dir, Log log) throws IOException {
        try {
            JSONArray releases = new JSONArray(new String(get("https://api.github.com/repos/" + REPO + "/releases?per_page=10", log, false),
                    StandardCharsets.UTF_8));
            for (int i = 0; i < releases.length(); ++i) {
                JSONObject r = releases.getJSONObject(i);
                if (r.optBoolean("draft")) continue;
                String zipUrl = null, zipName = null, sumsUrl = null;
                JSONArray assets = r.getJSONArray("assets");
                for (int k = 0; k < assets.length(); ++k) {
                    JSONObject a = assets.getJSONObject(k);
                    String name = a.getString("name");
                    if (name.startsWith("NBT-AndroidAuto-Python-") && name.endsWith(".zip")) {
                        zipName = name;
                        zipUrl = a.getString("browser_download_url");
                    } else if (name.equals("SHA256SUMS.txt")) {
                        sumsUrl = a.getString("browser_download_url");
                    }
                }
                if (zipUrl == null || sumsUrl == null) continue;
                String tag = r.getString("tag_name");
                log.line("Release " + tag + ": " + zipName);
                String sums = new String(get(sumsUrl, log, false), StandardCharsets.UTF_8);
                byte[] data = get(zipUrl, log, true);
                String want = null;
                for (String line : sums.split("\n")) {
                    String[] parts = line.trim().split("\\s+");
                    if (parts.length == 2 && parts[1].replace("*", "").equals(zipName)) want = parts[0].toLowerCase();
                }
                if (want == null || !want.equals(Payload.sha256(data)))
                    throw new IOException("Checksum of " + zipName + " does not match SHA256SUMS.txt");
                File out = new File(dir, "release.zip");
                try (FileOutputStream f = new FileOutputStream(out)) { f.write(data); }
                try (FileOutputStream f = new FileOutputStream(new File(dir, "release.tag"))) {
                    f.write(tag.getBytes(StandardCharsets.UTF_8));
                }
                log.line("Downloaded and checked: " + data.length / 1024 + " KB");
                return new Release(tag, out);
            }
            throw new IOException("No release with an NBT-AndroidAuto-Python zip found on " + REPO);
        } catch (org.json.JSONException e) {
            throw new IOException("GitHub answer not understood: " + e.getMessage(), e);
        }
    }

    /** The release downloaded earlier, or null. */
    static Release cached(File dir) {
        File zip = new File(dir, "release.zip"), tag = new File(dir, "release.tag");
        if (!zip.isFile() || !tag.isFile()) return null;
        try (InputStream in = new java.io.FileInputStream(tag)) {
            return new Release(new String(readAll(in, null, 0), StandardCharsets.UTF_8).trim(), zip);
        } catch (IOException e) {
            return null;
        }
    }

    private static byte[] get(String url, Log log, boolean progress) throws IOException {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setRequestProperty("Accept", url.contains("api.github.com") ? "application/vnd.github+json" : "application/octet-stream");
        c.setRequestProperty("User-Agent", "NbtUploader");
        c.setConnectTimeout(15000);
        c.setReadTimeout(30000);
        c.setInstanceFollowRedirects(true);
        int code = c.getResponseCode();
        if (code != 200) throw new IOException("HTTP " + code + " for " + url);
        try (InputStream in = c.getInputStream()) {
            return readAll(in, progress ? log : null, c.getContentLength());
        } finally {
            c.disconnect();
        }
    }

    static byte[] readAll(InputStream in, Log log, int total) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        int n, step = 0;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
            if (log != null && total > 0 && out.size() * 10L / total > step) {
                step = (int) (out.size() * 10L / total);
                log.line("  " + step * 10 + " %");
            }
        }
        return out.toByteArray();
    }

    interface Log {
        void line(String s);
    }
}
