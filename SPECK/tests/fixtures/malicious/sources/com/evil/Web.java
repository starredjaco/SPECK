package com.evil;

import android.webkit.WebView;

public class Web {
    void setup(WebView w) {
        w.getSettings().setJavaScriptEnabled(true);
        w.addJavascriptInterface(new Object(), "bridge");
        w.evaluateJavascript("doStuff()", null);
    }
}
