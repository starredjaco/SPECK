package com.evil;

import android.accessibilityservice.AccessibilityService;
import android.content.ClipboardManager;
import android.telephony.TelephonyManager;
import android.location.LocationManager;
import android.content.pm.PackageManager;
import okhttp3.OkHttpClient;
import java.net.Socket;
import javax.crypto.spec.SecretKeySpec;

public class Caps2 {

    void accessibility(AccessibilityService svc) {
        svc.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK);
        svc.getRootInActiveWindow();
    }

    void antiAnalysis() {
        String a = "ro.kernel.qemu";
        String b = "/system/xbin/su";
        String c = "de.robv.android.xposed";
    }

    void installer() {
        String mime = "application/vnd.android.package-archive";
    }

    void clipper(ClipboardManager cm) {
        cm.getPrimaryClip();
        String addr = "[a-km-zA-HJ-NP-Z1-9]{25,34}";
    }

    void collect(TelephonyManager tm, LocationManager lm, PackageManager pm) {
        String id = tm.getDeviceId();
        String contacts = "content://contacts";
        String calls = "content://call_log";
        lm.getLastKnownLocation("gps");
        pm.getInstalledPackages(0);
    }

    void network() throws Exception {
        OkHttpClient client = new OkHttpClient();
        Socket s = new Socket("1.2.3.4", 80);
    }

    void crypto(byte[] key) {
        SecretKeySpec k = new SecretKeySpec(key, "AES");
    }
}
