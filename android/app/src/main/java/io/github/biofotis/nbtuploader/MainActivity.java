package io.github.biofotis.nbtuploader;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.usb.UsbAccessory;
import android.hardware.usb.UsbManager;
import android.os.Build;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Download the newest release at home (internet), then in the car: Android Auto page -> "Install update from phone".
 * The head unit switches the phone to this app over the USB cable and takes the release from it.
 */
public class MainActivity extends Activity {
    private static final String PERMISSION = "io.github.biofotis.nbtuploader.USB_PERMISSION";
    private final AtomicBoolean busy = new AtomicBoolean();
    private Button download;
    private TextView log;
    private ScrollView scroll;
    private UsbManager usb;

    private final BroadcastReceiver permission = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            UsbAccessory a = intent.getParcelableExtra(UsbManager.EXTRA_ACCESSORY);
            if (a != null && intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)) install(a);
            else line("USB access not allowed: tap Install update from phone on the car again.");
        }
    };

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        usb = (UsbManager) getSystemService(USB_SERVICE);
        int pad = (int) (12 * getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);

        TextView intro = new TextView(this);
        intro.setText("1. With internet: tap Download latest.\n"
                + "2. In the car: plug the phone into the USB port, then on iDrive: Android Auto -> "
                + "Install update from phone. This app opens by itself and sends the update.\n"
                + "3. When it says Done: Restart system on the same iDrive page.");
        root.addView(intro);
        download = new Button(this);
        download.setText("Download latest");
        download.setOnClickListener(v -> work());
        root.addView(download);

        scroll = new ScrollView(this);
        log = new TextView(this);
        log.setTextIsSelectable(true);
        log.setTypeface(android.graphics.Typeface.MONOSPACE);
        log.setTextSize(11);
        scroll.addView(log);
        root.addView(scroll, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1));
        setContentView(root);

        IntentFilter filter = new IntentFilter(PERMISSION);
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(permission, filter, Context.RECEIVER_NOT_EXPORTED);
        else registerReceiver(permission, filter);

        Release r = Release.cached(getFilesDir());
        line(r != null ? "Downloaded: " + r.tag : "Nothing downloaded yet: tap Download latest (with internet).");
        handle(getIntent());
    }

    @Override
    protected void onDestroy() {
        unregisterReceiver(permission);
        super.onDestroy();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handle(intent);
    }

    /** Started by the car (accessory attached), or opened by hand while the car is waiting. */
    private void handle(Intent intent) {
        UsbAccessory a = UsbManager.ACTION_USB_ACCESSORY_ATTACHED.equals(intent.getAction())
                ? intent.getParcelableExtra(UsbManager.EXTRA_ACCESSORY) : null;
        if (a == null) {
            UsbAccessory[] list = usb.getAccessoryList();
            if (list != null) for (UsbAccessory x : list) if ("NbtUpdater".equals(x.getModel())) a = x;
        }
        if (a == null) return;
        line("USB: " + a.getManufacturer() + " " + a.getModel() + ", allowed: " + usb.hasPermission(a));
        if (!"NbtUpdater".equals(a.getModel())) return;
        if (usb.hasPermission(a)) {
            install(a);
        } else {
            Intent i = new Intent(PERMISSION).setPackage(getPackageName());
            usb.requestPermission(a, PendingIntent.getBroadcast(this, 0, i,
                    Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0));
        }
    }

    private void install(UsbAccessory a) {
        if (!busy.compareAndSet(false, true)) return;
        download.setEnabled(false);
        line("--- " + time() + " the car asks for the update");
        new Thread(() -> {
            try {
                Release r = Release.cached(getFilesDir());
                if (r == null) throw new IOException("Nothing downloaded: download a release first (needs internet).");
                Payload p = Payload.load(r.zip);
                line("Sending " + r.tag + " (package " + p.version + ") to the car ...");
                UsbSender.serve(usb, a, r.tag, p, this::line);
            } catch (IOException | RuntimeException e) {
                line("Error: " + e.getMessage());
            } finally {
                busy.set(false);
                runOnUiThread(() -> download.setEnabled(true));
            }
        }).start();
    }

    private void work() {
        if (!busy.compareAndSet(false, true)) return;
        download.setEnabled(false);
        line("--- " + time() + " Download");
        new Thread(() -> {
            try {
                Release r = Release.download(getFilesDir(), this::line);
                Payload p = Payload.load(r.zip);
                line("Ready: package " + p.version + ". Now in the car: Android Auto -> Install update from phone.");
            } catch (IOException | RuntimeException e) {
                line("Error: " + e.getMessage());
            } finally {
                busy.set(false);
                runOnUiThread(() -> download.setEnabled(true));
            }
        }).start();
    }

    private static String time() {
        return new SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(new Date());
    }

    private void line(String s) {
        runOnUiThread(() -> {
            log.append(s + "\n");
            scroll.post(() -> scroll.fullScroll(ScrollView.FOCUS_DOWN));
        });
    }
}
