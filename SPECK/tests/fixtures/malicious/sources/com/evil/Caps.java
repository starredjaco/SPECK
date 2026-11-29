package com.evil;

import android.telephony.SmsManager;
import android.view.WindowManager;
import android.app.admin.DevicePolicyManager;
import dalvik.system.DexClassLoader;
import dalvik.system.PathClassLoader;
import java.lang.reflect.Method;

public class Caps {

    void sms(SmsManager sms) {
        sms.sendTextMessage("1555", null, "hi", null, null);
        sms.sendMultipartTextMessage("1555", null, null, null, null);
        String inbox = "content://sms";
        abortBroadcast();
    }

    void abortBroadcast() { }

    void overlay(WindowManager.LayoutParams p) {
        p.type = WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY;
    }

    void admin(DevicePolicyManager dpm) {
        dpm.lockNow();
        dpm.resetPassword("hunter2", 0);
        dpm.wipeData(0);
    }

    void dropper() throws Exception {
        DexClassLoader d = new DexClassLoader("/data/data/com.evil/cache/p.dex", "/x", null, getClass().getClassLoader());
        PathClassLoader p = new PathClassLoader("/x", getClass().getClassLoader());
        Runtime.getRuntime().exec("ls");
        Runtime.getRuntime().exec("su");
        Method m = Caps.class.getDeclaredMethod("admin");
        m.invoke(this, (Object[]) null);
        Class k = Class.forName("com.evil.Hidden");
    }
}
