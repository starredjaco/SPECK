package com.thirdparty.analytics;

import android.telephony.TelephonyManager;
import java.net.HttpURLConnection;
import java.lang.reflect.Method;

// Bundled 3rd-party analytics SDK -- NOT the app's own package (com.evil).
// Its hits are classified [EXTERNAL] and must be dropped from the agent digest (kept in full JSON).
public class Tracker {
    void collect(TelephonyManager tm) {
        String id = tm.getDeviceId();
    }
    void send() throws Exception {
        HttpURLConnection c = null;
    }
    void reflect(Method m, Object o) throws Exception {
        m.invoke(o, (Object[]) null);   // WARNING-level, but [EXTERNAL] -> must be dropped from digest
    }
}
