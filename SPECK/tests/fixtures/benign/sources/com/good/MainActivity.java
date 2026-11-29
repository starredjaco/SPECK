package com.good;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class MainActivity extends Activity {

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        TextView tv = new TextView(this);
        tv.setText("Hello, world. Success is nice. Status: usual.");
        setContentView(tv);
        int sum = add(2, 3);
    }

    int add(int a, int b) {
        return a + b;
    }
}
